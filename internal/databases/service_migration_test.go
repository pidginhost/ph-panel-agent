package databases

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	dbprov "github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// chunkSink is a minimal ServerStreamingServer that collects sent chunks.
type chunkSink struct {
	grpc.ServerStream
	ctx    context.Context
	chunks [][]byte
}

func (c *chunkSink) Context() context.Context { return c.ctx }

func (c *chunkSink) Send(chunk *agentv1.ExportDatabaseChunk) error {
	c.chunks = append(c.chunks, append([]byte(nil), chunk.Data...))
	return nil
}

func TestExportDatabaseStreamReassemblesFullDump(t *testing.T) {
	svc := newDatabaseTestService(t)
	// Dump larger than one chunk so the framing is exercised.
	dump := bytes.Repeat([]byte("A"), exportStreamChunkBytes*2+512)
	svc.dump = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database) ([]byte, error) {
		require.Equal(t, "app_db", db.Name)
		return dump, nil
	}

	sink := &chunkSink{ctx: context.Background()}
	err := svc.ExportDatabaseStream(&agentv1.ExportDatabaseStreamRequest{
		TenantId: "tenant-1",
		Database: "app_db",
	}, sink)
	require.NoError(t, err)

	require.Equal(t, 3, len(sink.chunks))
	assert.Equal(t, dump, bytes.Join(sink.chunks, nil))
}

func TestExportDatabaseStreamRejectsForeignDatabase(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.dump = func(context.Context, *tenantcmd.Credential, *agentv1.Database) ([]byte, error) {
		t.Fatal("foreign database should be rejected before dumping")
		return nil, nil
	}
	sink := &chunkSink{ctx: context.Background()}
	err := svc.ExportDatabaseStream(&agentv1.ExportDatabaseStreamRequest{
		TenantId: "tenant-1",
		Database: "other_db",
	}, sink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not accessible")
	assert.Empty(t, sink.chunks)
}

func TestExportDatabaseStreamRejectsOversizedDump(t *testing.T) {
	origLimit := sqlDumpOutputLimitBytes
	sqlDumpOutputLimitBytes = 10
	t.Cleanup(func() { sqlDumpOutputLimitBytes = origLimit })

	svc := newDatabaseTestService(t)
	svc.dump = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database) ([]byte, error) {
		require.Equal(t, "app_db", db.Name)
		return bytes.Repeat([]byte("A"), 11), nil
	}

	sink := &chunkSink{ctx: context.Background()}
	err := svc.ExportDatabaseStream(&agentv1.ExportDatabaseStreamRequest{
		TenantId: "tenant-1",
		Database: "app_db",
	}, sink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dump output exceeded")
	assert.Empty(t, sink.chunks)
}

func TestExportDatabaseCredentialSealsPasswordUnderPanelKey(t *testing.T) {
	svc := newDatabaseTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)

	resp, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		SealKey:  key,
	})
	require.NoError(t, err)
	assert.Equal(t, "alice", resp.Username)
	assert.Equal(t, "mariadb", resp.Engine)

	// The sealed blob must NOT contain the cleartext and must decrypt to it.
	assert.NotContains(t, string(resp.SealedCredential), "secret")
	assert.Equal(t, []byte("secret"), openSealed(t, key, resp.SealedCredential))
}

func TestExportDatabaseCredentialCanonicalizesMySQLAlias(t *testing.T) {
	svc := newDatabaseTestService(t)
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "tenant-1",
			Databases: []*agentv1.Database{{
				Name:     "mysql_db",
				Engine:   "mysql",
				Username: "alice",
				Password: "secret",
			}},
		}},
	}))
	key := bytes.Repeat([]byte("k"), sealKeySize)

	resp, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
		TenantId: "tenant-1",
		Database: "mysql_db",
		SealKey:  key,
	})
	require.NoError(t, err)

	assert.Equal(t, "mariadb", resp.Engine)
	assert.Equal(t, []byte("secret"), openSealed(t, key, resp.SealedCredential))
}

func TestExportDatabaseCredentialRejectsUnsupportedEngine(t *testing.T) {
	svc := newDatabaseTestService(t)
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "tenant-1",
			Databases: []*agentv1.Database{{
				Name:     "legacy_db",
				Engine:   "sqlite",
				Username: "alice",
				Password: "legacy-secret",
			}},
		}},
	}))

	_, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
		TenantId: "tenant-1",
		Database: "legacy_db",
		SealKey:  bytes.Repeat([]byte("k"), sealKeySize),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported engine")
	assert.NotContains(t, err.Error(), "legacy-secret")
}

func TestExportDatabaseCredentialRejectsBadKeySize(t *testing.T) {
	svc := newDatabaseTestService(t)
	tests := []struct {
		name string
		key  []byte
	}{
		{name: "empty", key: nil},
		{name: "short", key: []byte("too-short")},
		{name: "aes128", key: bytes.Repeat([]byte("k"), 16)},
		{name: "aes192", key: bytes.Repeat([]byte("k"), 24)},
		{name: "long", key: bytes.Repeat([]byte("k"), sealKeySize+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
				TenantId: "tenant-1",
				Database: "app_db",
				SealKey:  tt.key,
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "seal_key must be")
		})
	}
}

func TestExportDatabaseCredentialRejectsForeignDatabase(t *testing.T) {
	svc := newDatabaseTestService(t)
	_, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
		TenantId: "tenant-1",
		Database: "other_db",
		SealKey:  bytes.Repeat([]byte("k"), sealKeySize),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not accessible")
}

func TestExportDatabaseCredentialChecksOwnershipBeforeSealKey(t *testing.T) {
	svc := newDatabaseTestService(t)
	_, err := svc.ExportDatabaseCredential(context.Background(), &agentv1.ExportDatabaseCredentialRequest{
		TenantId: "tenant-1",
		Database: "other_db",
		SealKey:  []byte("too-short"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not accessible")
	assert.NotContains(t, err.Error(), "seal_key")
}

func TestSealCredentialRequiresAES256Key(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
	}{
		{name: "empty", key: nil},
		{name: "aes128", key: bytes.Repeat([]byte("k"), 16)},
		{name: "aes192", key: bytes.Repeat([]byte("k"), 24)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sealed, err := sealCredential(tt.key, []byte("secret"))
			require.Error(t, err)
			assert.Nil(t, sealed)
			assert.Contains(t, err.Error(), "seal_key must be")
		})
	}
}

func TestSealCredentialUsesFreshNonce(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	first, err := sealCredential(key, []byte("secret"))
	require.NoError(t, err)
	second, err := sealCredential(key, []byte("secret"))
	require.NoError(t, err)

	assert.NotEqual(t, first, second)
	assert.Equal(t, []byte("secret"), openSealed(t, key, first))
	assert.Equal(t, []byte("secret"), openSealed(t, key, second))
}

func TestCreateMigratedDatabaseUnsealsAndSyncsOnLeader(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	var got provisioner.DatabaseInfo
	svc.createMigrated = func(_ context.Context, info provisioner.DatabaseInfo) error {
		got = info
		return nil
	}

	resp, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId:         "tenant-1",
		Database:         "pg_app",
		Engine:           "postgresql",
		Username:         "app_pg_user",
		SealedCredential: sealed,
		SealKey:          key,
	})
	require.NoError(t, err)
	assert.True(t, resp.Created)
	assert.Equal(t, "pg_app", got.Name)
	assert.Equal(t, "postgresql", got.Engine)
	assert.Equal(t, "app_pg_user", got.Username)
	assert.Equal(t, "tenant-pass", got.Password)
}

func TestCreateMigratedDatabaseReturnsNotCreatedOnReplica(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		return dbprov.ErrReplicaSkip
	}

	resp, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId:         "tenant-1",
		Database:         "pg_app",
		Engine:           "postgresql",
		Username:         "app_pg_user",
		SealedCredential: sealed,
		SealKey:          key,
	})
	require.NoError(t, err)
	assert.False(t, resp.Created)
}

func TestMigratedPostgresEnginePreservesDigestLikeLiteralPassword(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		for _, arg := range args {
			if strings.Contains(arg, "pg_is_in_recovery") {
				return platform.CmdResult{Stdout: "f\n"}, nil
			}
		}
		return platform.CmdResult{}, nil
	})

	engine := newMigratedPostgresEngine(mock)
	_, err := engine.SyncDatabase(context.Background(), provisioner.DatabaseInfo{
		Name:     "pg_app",
		Engine:   "postgresql",
		Username: "app_pg_user",
		Password: "sha256:literal-secret",
	}, nil)
	require.NoError(t, err)

	history := mock.History()
	// leader probe, role probe, role DDL, database probe, CREATE DATABASE, owner/grants
	require.Len(t, history, 6)
	assert.Contains(t, history[0].Args[len(history[0].Args)-1], "pg_is_in_recovery")
	assert.Contains(t, history[1].Args[len(history[1].Args)-1], "SELECT 1 FROM pg_roles WHERE rolname=")
	assert.Contains(t, history[2].Args[len(history[2].Args)-1], "LOGIN PASSWORD $$sha256:literal-secret$$")
}

func TestCreateMigratedDatabaseRejectsNonPostgres(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	called := false
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		called = true
		return nil
	}
	_, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId:         "tenant-1",
		Database:         "maria_app",
		Engine:           "mariadb",
		Username:         "u",
		SealedCredential: []byte("x"),
		SealKey:          bytes.Repeat([]byte("k"), sealKeySize),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "postgresql only")
	assert.False(t, called)
}

func TestCreateMigratedDatabaseRejectsBadKeyAndBlob(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		t.Fatal("must not sync on invalid input")
		return nil
	}
	key := bytes.Repeat([]byte("k"), sealKeySize)

	// Bad key size.
	_, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId: "tenant-1",
		Database: "pg_app", Engine: "postgresql", Username: "u",
		SealedCredential: []byte("whatever"), SealKey: []byte("short"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seal_key must be")

	// Undecryptable blob (wrong key / garbage).
	_, err = svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId: "tenant-1",
		Database: "pg_app", Engine: "postgresql", Username: "u",
		SealedCredential: []byte("not-a-valid-sealed-blob"), SealKey: key,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not be unsealed")

	// Valid GCM shape with failed authentication still reports only the
	// request-level failure.
	wrongKeySealed, err := sealCredential(bytes.Repeat([]byte("z"), sealKeySize), []byte("secret"))
	require.NoError(t, err)
	_, err = svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId: "tenant-1",
		Database: "pg_app", Engine: "postgresql", Username: "u",
		SealedCredential: wrongKeySealed, SealKey: key,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "could not be unsealed")
	assert.NotContains(t, err.Error(), "authentication")
	assert.NotContains(t, err.Error(), "cipher")
}

func TestCreateMigratedDatabaseRejectsInvalidIdentifiersBeforeUnseal(t *testing.T) {
	tests := []struct {
		name     string
		database string
		username string
	}{
		{
			name:     "invalid database",
			database: "bad-db",
			username: "app_pg_user",
		},
		{
			name:     "invalid username",
			database: "pg_app",
			username: "bad-user",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newClusterMigrationTestService(t)
			svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
				t.Fatal("must not sync invalid identifiers")
				return nil
			}

			_, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
				TenantId:         "tenant-1",
				Database:         tt.database,
				Engine:           "postgresql",
				Username:         tt.username,
				SealedCredential: []byte("too-short-to-open"),
				SealKey:          bytes.Repeat([]byte("k"), sealKeySize),
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), "invalid SQL identifier")
			assert.NotContains(t, err.Error(), "sealed_credential")
		})
	}
}

func TestCreateMigratedDatabaseRejectsOversizedSealedCredential(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		t.Fatal("must not sync oversized credential")
		return nil
	}

	_, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId:         "tenant-1",
		Database:         "pg_app",
		Engine:           "postgresql",
		Username:         "app_pg_user",
		SealedCredential: bytes.Repeat([]byte("x"), sealedCredentialMaxBytes+1),
		SealKey:          bytes.Repeat([]byte("k"), sealKeySize),
	})
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Contains(t, err.Error(), "sealed_credential exceeds")
}

func TestCreateMigratedDatabaseReturnsInternalWithoutSecretDetails(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		return errors.New("psql failed near PASSWORD 'tenant-pass' with seal_key material")
	}

	_, err = svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId:         "tenant-1",
		Database:         "pg_app",
		Engine:           "postgresql",
		Username:         "app_pg_user",
		SealedCredential: sealed,
		SealKey:          key,
	})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "create migrated database failed")
	assert.NotContains(t, err.Error(), "tenant-pass")
	assert.NotContains(t, err.Error(), "seal_key")
	assert.NotContains(t, err.Error(), "PASSWORD")
}

func TestUnsealCredentialRoundTripsSeal(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("secret"))
	require.NoError(t, err)
	plain, err := unsealCredential(key, sealed)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret"), plain)

	// Wrong key fails.
	_, err = unsealCredential(bytes.Repeat([]byte("z"), sealKeySize), sealed)
	require.Error(t, err)
}

func TestUnsealCredentialRejectsTooShortBlobBeforeAuth(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonceSize := aead.NonceSize()
	overhead := aead.Overhead()
	tests := []struct {
		name   string
		sealed []byte
	}{
		{name: "empty", sealed: nil},
		{name: "nonce only", sealed: make([]byte, nonceSize)},
		{name: "short tag", sealed: make([]byte, nonceSize+overhead-1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain, err := unsealCredential(key, tt.sealed)
			require.Error(t, err)
			assert.Nil(t, plain)
			assert.Contains(t, err.Error(), "sealed credential too short")
		})
	}
}

// importStream is a fake ClientStreamingServer feeding queued recvs.
type importStream struct {
	grpc.ServerStream
	ctx   context.Context
	recvs []recvResult
	i     int
	resp  *agentv1.ImportMigratedDatabaseResponse
}

type recvResult struct {
	req *agentv1.ImportMigratedDatabaseRequest
	err error
}

func (s *importStream) Context() context.Context { return s.ctx }

func (s *importStream) Recv() (*agentv1.ImportMigratedDatabaseRequest, error) {
	if s.i >= len(s.recvs) {
		return nil, io.EOF
	}
	r := s.recvs[s.i]
	s.i++
	return r.req, r.err
}

func (s *importStream) SendAndClose(resp *agentv1.ImportMigratedDatabaseResponse) error {
	s.resp = resp
	return nil
}

func headerReq(h *agentv1.ImportMigratedDatabaseHeader) *agentv1.ImportMigratedDatabaseRequest {
	return &agentv1.ImportMigratedDatabaseRequest{Payload: &agentv1.ImportMigratedDatabaseRequest_Header{Header: h}}
}

func chunkReq(b []byte) *agentv1.ImportMigratedDatabaseRequest {
	return &agentv1.ImportMigratedDatabaseRequest{Payload: &agentv1.ImportMigratedDatabaseRequest_Chunk{Chunk: b}}
}

func TestImportMigratedDatabaseUnsealsAndImports(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	var gotDB *agentv1.Database
	var gotDump []byte
	svc.importClusterDump = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database, dump []byte) error {
		gotDB = db
		gotDump = append([]byte(nil), dump...)
		return nil
	}

	stream := &importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
			SealedCredential: sealed, SealKey: key,
		})},
		{req: chunkReq([]byte("COPY data part1;"))},
		{req: chunkReq([]byte("COPY data part2;"))},
	}}
	require.NoError(t, svc.ImportMigratedDatabase(stream))

	require.NotNil(t, stream.resp)
	assert.True(t, stream.resp.Success)
	assert.Equal(t, "pg_app", gotDB.Name)
	assert.Equal(t, "app_pg_user", gotDB.Username)
	assert.Equal(t, "tenant-pass", gotDB.Password)
	assert.Equal(t, []byte("COPY data part1;COPY data part2;"), gotDump)
	assert.Equal(t, int64(len(gotDump)), stream.resp.BytesImported)
}

func TestImportMigratedDatabaseRejectsMissingHeader(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import without header")
		return nil
	}
	stream := &importStream{ctx: context.Background(), recvs: []recvResult{
		{req: chunkReq([]byte("data"))},
	}}
	err := svc.ImportMigratedDatabase(stream)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "first message must be the header")
}

func TestImportMigratedDatabaseRejectsNonPostgresAndBadKey(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import on invalid header")
		return nil
	}
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("p"))
	require.NoError(t, err)

	// Non-postgres engine.
	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "m", Engine: "mariadb", Username: "u", SealedCredential: sealed, SealKey: key,
		})},
	}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "postgresql only")

	// Bad key size.
	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "p", Engine: "postgresql", Username: "u", SealedCredential: sealed, SealKey: []byte("short"),
		})},
	}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seal_key must be")
}

func TestImportMigratedDatabaseRejectsInvalidIdentifiersBeforeUnseal(t *testing.T) {
	tests := []struct {
		name     string
		database string
		username string
	}{
		{
			name:     "invalid database",
			database: "bad-db",
			username: "app_pg_user",
		},
		{
			name:     "invalid username",
			database: "pg_app",
			username: "bad-user",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newClusterMigrationTestService(t)
			svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
				t.Fatal("must not import invalid identifiers")
				return nil
			}

			err := svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
				{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
					TenantId:         "tenant-1",
					Database:         tt.database,
					Engine:           "postgresql",
					Username:         tt.username,
					SealedCredential: []byte("too-short-to-open"),
					SealKey:          bytes.Repeat([]byte("k"), sealKeySize),
				})},
				{req: chunkReq([]byte("SELECT 1;"))},
			}})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), "invalid SQL identifier")
			assert.NotContains(t, err.Error(), "sealed_credential")
		})
	}
}

func TestImportMigratedDatabaseRejectsOversizedSealedCredential(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import oversized credential")
		return nil
	}

	err := svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId:         "tenant-1",
			Database:         "pg_app",
			Engine:           "postgresql",
			Username:         "app_pg_user",
			SealedCredential: bytes.Repeat([]byte("x"), sealedCredentialMaxBytes+1),
			SealKey:          bytes.Repeat([]byte("k"), sealKeySize),
		})},
		{req: chunkReq([]byte("SELECT 1;"))},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Contains(t, err.Error(), "sealed_credential exceeds")
	assert.NotContains(t, err.Error(), "could not be unsealed")
}

func TestImportMigratedDatabaseRejectsMalformedStreamPayloads(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		req     *agentv1.ImportMigratedDatabaseRequest
		wantErr string
	}{
		{
			name: "second nil header oneof",
			req: &agentv1.ImportMigratedDatabaseRequest{
				Payload: &agentv1.ImportMigratedDatabaseRequest_Header{},
			},
			wantErr: "header must be sent once",
		},
		{
			name:    "missing payload",
			req:     &agentv1.ImportMigratedDatabaseRequest{},
			wantErr: "dump chunk payload is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newClusterMigrationTestService(t)
			svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
				t.Fatal("must not import malformed stream payload")
				return nil
			}

			err := svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
				{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
					TenantId: "tenant-1",
					Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
					SealedCredential: sealed, SealKey: key,
				})},
				{req: tt.req},
				{req: chunkReq([]byte("SELECT 1;"))},
			}})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestImportMigratedDatabaseRejectsOversizedDumpBeforeImport(t *testing.T) {
	origLimit := sqlImportInputLimitBytes
	sqlImportInputLimitBytes = 10
	t.Cleanup(func() { sqlImportInputLimitBytes = origLimit })

	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import oversized dump")
		return nil
	}
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
			SealedCredential: sealed, SealKey: key,
		})},
		{req: chunkReq([]byte("12345"))},
		{req: chunkReq([]byte("678901"))},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "dump data exceeded")
}

func TestImportMigratedDatabaseRejectsEmptyDump(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import empty dump")
		return nil
	}
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("p"))
	require.NoError(t, err)
	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "p", Engine: "postgresql", Username: "u", SealedCredential: sealed, SealKey: key,
		})},
		{req: chunkReq([]byte("   \n\t"))},
	}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dump data is required")
}

func TestImportMigratedDatabaseRedactsImportErrors(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		return errors.New("psql failed near PASSWORD 'tenant-pass' with seal_key material")
	}

	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
			SealedCredential: sealed, SealKey: key,
		})},
		{req: chunkReq([]byte("SELECT 1;"))},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "migrated import failed")
	assert.NotContains(t, err.Error(), "tenant-pass")
	assert.NotContains(t, err.Error(), "seal_key")
	assert.NotContains(t, err.Error(), "PASSWORD")
}

func TestImportMigratedDatabaseRedactsStreamErrorsAfterUnseal(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("must not import after stream receive failure")
		return nil
	}
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	err = svc.ImportMigratedDatabase(&importStream{ctx: context.Background(), recvs: []recvResult{
		{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
			TenantId: "tenant-1",
			Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
			SealedCredential: sealed, SealKey: key,
		})},
		{err: errors.New("transport failed after tenant-pass and seal_key material")},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "migrated import receive failed")
	assert.NotContains(t, err.Error(), "tenant-pass")
	assert.NotContains(t, err.Error(), "seal_key")
}

// TestCpanelImportCommandKeepsCredentialsOutOfArgv pins the property that
// makes a node-local restore safe to run on a shared host: argv is readable
// by every local account through /proc, so the tenant's password has to
// travel in the child environment instead.
func TestCpanelImportCommandKeepsCredentialsOutOfArgv(t *testing.T) {
	for _, tc := range []struct {
		engine  string
		command string
		envVar  string
	}{
		{engine: "mysql", command: "mariadb", envVar: "MYSQL_PWD=s3cret"},
		{engine: "mariadb", command: "mariadb", envVar: "MYSQL_PWD=s3cret"},
		{engine: "postgresql", command: "psql", envVar: "PGPASSWORD=s3cret"},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			command, args, env, err := cpanelImportCommand(tc.engine, "bob_wp", "bob_user", "s3cret")
			require.NoError(t, err)
			assert.Equal(t, tc.command, command)
			assert.Contains(t, env, tc.envVar)
			for _, arg := range args {
				assert.NotContains(t, arg, "s3cret")
			}
			assert.Contains(t, strings.Join(args, " "), "bob_wp")
			assert.Contains(t, strings.Join(args, " "), "bob_user")
		})
	}
}

func TestCpanelImportCommandRejectsUntrustedInput(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		engine, database, username, wantErr string
	}{
		{name: "engine", engine: "sqlite", database: "bob_wp", username: "bob_user", wantErr: "unsupported engine"},
		{name: "database", engine: "mariadb", database: "bob wp; DROP", username: "bob_user", wantErr: "invalid SQL identifier"},
		{name: "username", engine: "mariadb", database: "bob_wp", username: "-oProxyCommand", wantErr: "invalid SQL identifier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := cpanelImportCommand(tc.engine, tc.database, tc.username, "s3cret")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestImportCpanelDumpStreamsPastThePanelFacingCeiling(t *testing.T) {
	// A dump larger than the 64 MiB ceiling that bounds an RPC-delivered
	// import must still reach the client: the migration path reads it from a
	// node-local archive, so nothing has to hold it in the agent.
	svc := newDatabaseTestService(t)
	var seen int64
	svc.runImport = func(_ context.Context, _ *tenantcmd.Credential, _ []string, dump io.Reader, _ string, _ ...string) (string, error) {
		n, err := io.Copy(io.Discard, dump)
		seen = n
		return "", err
	}

	big := bytes.Repeat([]byte("SELECT 1;\n"), int(sqlImportInputLimitBytes/10)+1)
	require.NoError(t, svc.ImportCpanelDump(context.Background(), &tenantcmd.Credential{UID: 1001, GID: 1001}, "bob", "mariadb", "bob_wp", "bob_user", "s3cret", bytes.NewReader(big)))
	assert.Equal(t, int64(len(big)), seen)
	assert.Greater(t, seen, sqlImportInputLimitBytes)
}

func TestImportCpanelDumpRefusesUntrustedInputBeforeRunningAnything(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.runImport = func(context.Context, *tenantcmd.Credential, []string, io.Reader, string, ...string) (string, error) {
		t.Fatal("must not run a client for an invalid import")
		return "", nil
	}

	err := svc.ImportCpanelDump(context.Background(), &tenantcmd.Credential{UID: 1001, GID: 1001}, "bob", "sqlite", "bob_wp", "bob_user", "s3cret", strings.NewReader("SELECT 1;"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported engine")
}

func openSealed(t *testing.T, key, sealed []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(sealed), aead.NonceSize())
	nonce := sealed[:aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, sealed[aead.NonceSize():], nil)
	require.NoError(t, err)
	return plain
}

// Cryptographic/framing tests operate on a recorded legacy target. Admission of
// new targets, probe failures, and ownership conflicts have separate coverage.
func newClusterMigrationTestService(t *testing.T) *Service {
	t.Helper()
	svc := newDatabaseTestService(t)
	current, err := orchestrator.LoadDesiredState(svc.store)
	require.NoError(t, err)
	current.Tenants[0].Databases = append(current.Tenants[0].Databases, &agentv1.Database{Name: "pg_app", Engine: "postgresql", Username: "app_pg_user"})
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, current))
	// Resolving the leader's import account and its psql is covered
	// separately and must not depend on host users.
	svc.clusterImportClient = func(context.Context) (*tenantcmd.Credential, error) {
		return clusterImportAccount, nil
	}
	return svc
}
