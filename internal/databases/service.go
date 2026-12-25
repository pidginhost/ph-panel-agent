// Package databases implements the agent-side gRPC DatabaseService:
// typed schema/data helpers plus a bounded SQL tunnel for the
// panel-side db-manager, without exposing MariaDB / PostgreSQL on
// the public network.
//
// The agent already caches per-tenant database credentials in its
// DesiredState (populated by the panel's Database CREATE push). On
// every ExecuteSQL call the service:
//
//  1. Verifies the requested database belongs to the calling tenant.
//  2. Reads username/password from the cached Database record.
//  3. Invokes the appropriate client (mariadb / psql) with those
//     credentials and the submitted SQL.
//  4. Parses tabular output into the proto SQLRow shape.
//
// Output parsing intentionally uses the client's batch-mode tab
// format ("mariadb --batch" / "psql --csv" with a tab separator) rather than a real driver:
// keeps the agent's binary footprint tiny (no Go MySQL/PG modules),
// while the database server enforces the tenant-scoped credentials.
package databases

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	dbprov "github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

const (
	// exportStreamChunkBytes bounds each streamed dump frame well under the
	// gRPC 4 MiB default message cap.
	exportStreamChunkBytes = 1 << 20 // 1 MiB
	// sealKeySize is the AES-256 key length the panel must mint per migration.
	sealKeySize = 32
	// sealedCredentialMaxBytes bounds the target-side encrypted password blob.
	sealedCredentialMaxBytes = 4 * 1024
)

var (
	sqlCommandTimeout          = 30 * time.Second
	sqlCommandOutputLimitBytes = int64(10 * 1024 * 1024)
	sqlCommandErrorLimitBytes  = int64(256 * 1024)
	sqlDumpTimeout             = 5 * time.Minute
	sqlDumpOutputLimitBytes    = int64(64 * 1024 * 1024)
	sqlDumpErrorLimitBytes     = int64(256 * 1024)
	sqlImportTimeout           = 5 * time.Minute
	sqlImportInputLimitBytes   = int64(64 * 1024 * 1024)
	// cpanelImportTimeout ceilings a migrated dump restore. The panel-facing
	// ceiling assumes a dump small enough to have crossed an RPC; a migrated
	// account's dump is read from a node-local archive and can be tens of
	// gigabytes, so this only has to stop a wedged client, not bound the work.
	cpanelImportTimeout       = 6 * time.Hour
	sqlImportOutputLimitBytes = int64(1024 * 1024)
	sqlImportErrorLimitBytes  = int64(256 * 1024)
	sqlMaxRows                = 10000
)

// Service is the gRPC handler. Holds the state.Store so it can read
// the cached desired state on every call (the source of truth for
// per-tenant database credentials).
type Service struct {
	agentv1.UnimplementedDatabaseServiceServer
	store      *state.Store
	cgroupBase string
	// Every tenant-facing client below takes the account it runs as. Both
	// `psql` and the mariadb client act on meta-commands read from their
	// input -- `\copy`, `\i` and `\!` for psql, `system` and `source` for
	// mariadb -- and the SQL is written by a tenant through db-manager, or by
	// whoever owned the cPanel account a migration is restoring. Running one
	// of those as root hands a stranger the node.
	execute    func(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error)
	dump       func(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database) ([]byte, error)
	importDump func(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, dump []byte) error
	// runImport streams a migrated dump into an engine client and returns its
	// stderr. Held as a field so a test can drive ImportCpanelDump without a
	// live mariadb or psql on the box.
	runImport func(ctx context.Context, cred *tenantcmd.Credential, env []string, dump io.Reader, command string, args ...string) (string, error)
	// importClusterDump restores a database onto a PostgreSQL cluster leader
	// during a node-to-node migration. That node runs the db-only profile, so
	// the tenant has no system account there; psql runs as the leader's
	// cluster import account instead, resolved by clusterImportClient.
	importClusterDump func(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, dump []byte) error
	// clusterImportClient resolves that account and checks the node's psql
	// can hold a dump in restricted mode, before any of the dump is read.
	clusterImportClient func(ctx context.Context) (*tenantcmd.Credential, error)
	// credential resolves the account a tenant's database clients run as.
	credential func(tenant *agentv1.Tenant) (*tenantcmd.Credential, error)
	// createMigrated recreates a role+database on the cluster leader during a
	// migration. Leader-guarded: returns dbprov.ErrReplicaSkip on a replica.
	createMigrated func(ctx context.Context, info provisioner.DatabaseInfo) error
	probeMigrated  func(context.Context, string, string) (bool, error)
	// queryMariaDBStats runs the agent's own slow-query SQL with its server
	// access. Tenant logins get no grant on performance_schema, which shows
	// every session's statements.
	queryMariaDBStats func(ctx context.Context, sql string) (*agentv1.ExecuteSQLResponse, error)
}

// NewService constructs the handler. store is the agent's bbolt
// state — the same one the orchestrator uses, so both see the same
// credentials.
func NewService(store *state.Store) *Service {
	return &Service{
		store:               store,
		execute:             executeSQLForDatabase,
		queryMariaDBStats:   queryMariaDBAsAgent,
		dump:                dumpDatabase,
		importDump:          importDatabaseDump,
		runImport:           runCpanelImportCommand,
		importClusterDump:   importClusterDatabaseDump,
		clusterImportClient: resolveClusterImportClient,
		credential:          credentialForTenant,
		createMigrated:      createMigratedPostgresDatabase,
		probeMigrated:       newMigratedPostgresEngine(platform.NewRealExecutor()).ObjectExists,
	}
}

// WithTenantCgroupBase shares the agent's existing tenant isolation setting.
func (s *Service) WithTenantCgroupBase(base string) *Service {
	s.cgroupBase = base
	return s
}

// createMigratedPostgresDatabase runs the PostgreSQL provisioner's idempotent
// role+database sync with the leader-guard enabled, so a migration CREATE only
// applies DDL on the primary and replication carries it to replicas.
func createMigratedPostgresDatabase(ctx context.Context, info provisioner.DatabaseInfo) error {
	engine := newMigratedPostgresEngine(platform.NewRealExecutor())
	_, err := engine.SyncDatabase(ctx, info, nil)
	return err
}

func newMigratedPostgresEngine(exec platform.Executor) *dbprov.PostgreSQLEngine {
	return dbprov.NewPostgreSQLEngine(exec).WithLeaderGuard().WithLiteralPasswords()
}

// ListAccessibleDatabases returns the databases the requesting
// tenant owns. The panel's db-manager calls this on session start
// to populate its database picker.
func (s *Service) ListAccessibleDatabases(_ context.Context, req *agentv1.ListAccessibleDatabasesRequest) (*agentv1.ListAccessibleDatabasesResponse, error) {
	tenant, err := s.findTenant(req.TenantId)
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.AccessibleDatabase, 0, len(tenant.Databases))
	for _, db := range tenant.Databases {
		out = append(out, &agentv1.AccessibleDatabase{
			Name:     db.Name,
			Engine:   db.Engine,
			Username: db.Username,
		})
	}
	return &agentv1.ListAccessibleDatabasesResponse{Databases: out}, nil
}

// ExecuteSQL runs `req.Sql` against `req.Database` using the
// tenant's stored credentials. Refuses to touch a database the
// tenant doesn't own — that boundary is enforced here, regardless
// of what the SQL says, so a USE/SET/etc. can't escape into a
// neighbour tenant's data.
func (s *Service) ExecuteSQL(ctx context.Context, req *agentv1.ExecuteSQLRequest) (*agentv1.ExecuteSQLResponse, error) {
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Sql) == "" {
		return nil, fmt.Errorf("sql is required")
	}
	return s.execute(ctx, cred, dbInfo, req.Sql)
}

func executeSQLForDatabase(ctx context.Context, cred *tenantcmd.Credential, dbInfo *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
	if strings.ContainsRune(sql, 0) {
		return nil, fmt.Errorf("sql contains a NUL byte")
	}
	switch strings.ToLower(dbInfo.Engine) {
	case "mariadb", "mysql":
		return executeMySQL(ctx, cred, dbInfo, sql)
	case "postgresql":
		return executePostgres(ctx, cred, dbInfo, sql)
	default:
		return nil, fmt.Errorf("unsupported engine %q", dbInfo.Engine)
	}
}

func (s *Service) ListTables(ctx context.Context, req *agentv1.ListTablesRequest) (*agentv1.ListTablesResponse, error) {
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	sql, err := listTablesSQL(dbInfo)
	if err != nil {
		return nil, err
	}
	resp, err := s.execute(ctx, cred, dbInfo, sql)
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.DatabaseTable, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		out = append(out, &agentv1.DatabaseTable{
			Name:     sqlCell(row, 0),
			RowCount: parseInt64Cell(row, 1),
			DataSize: parseInt64Cell(row, 2),
			Comment:  sqlCell(row, 3),
			Engine:   sqlCell(row, 4),
		})
	}
	return &agentv1.ListTablesResponse{Tables: out}, nil
}

func (s *Service) ListColumns(ctx context.Context, req *agentv1.ListColumnsRequest) (*agentv1.ListColumnsResponse, error) {
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	sql, err := listColumnsSQL(dbInfo, req.Table)
	if err != nil {
		return nil, err
	}
	resp, err := s.execute(ctx, cred, dbInfo, sql)
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.DatabaseColumn, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		col := &agentv1.DatabaseColumn{
			Name:            sqlCell(row, 0),
			DataType:        sqlCell(row, 1),
			Nullable:        strings.EqualFold(sqlCell(row, 2), "YES") || strings.EqualFold(sqlCell(row, 2), "true"),
			IsPrimaryKey:    strings.EqualFold(sqlCell(row, 4), "PRI") || strings.EqualFold(sqlCell(row, 4), "true"),
			IsAutoIncrement: strings.Contains(strings.ToLower(sqlCell(row, 5)), "auto_increment") || strings.EqualFold(sqlCell(row, 5), "true"),
			Comment:         sqlCell(row, 8),
			OrdinalPosition: int32(parseInt64Cell(row, 7)), // #nosec G115 -- ordinal values are small database metadata integers
		}
		if v := sqlCell(row, 3); v != "" {
			col.DefaultValue = v
			col.HasDefaultValue = true
		}
		if v := parseInt64Cell(row, 6); v > 0 {
			col.MaxLength = v
			col.HasMaxLength = true
		}
		out = append(out, col)
	}
	return &agentv1.ListColumnsResponse{Columns: out}, nil
}

func (s *Service) GetTableData(ctx context.Context, req *agentv1.GetTableDataRequest) (*agentv1.GetTableDataResponse, error) {
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	selectSQL, countSQL, primaryKeySQL, err := tableDataSQL(dbInfo, req)
	if err != nil {
		return nil, err
	}
	data, err := s.execute(ctx, cred, dbInfo, selectSQL)
	if err != nil {
		return nil, err
	}
	count, err := s.execute(ctx, cred, dbInfo, countSQL)
	if err != nil {
		return nil, err
	}
	primaryKeys, err := s.execute(ctx, cred, dbInfo, primaryKeySQL)
	if err != nil {
		return nil, err
	}
	out := &agentv1.GetTableDataResponse{
		Columns:   data.Columns,
		Rows:      data.Rows,
		TotalRows: 0,
	}
	if len(count.Rows) > 0 {
		out.TotalRows = parseInt64Cell(count.Rows[0], 0)
	}
	for _, row := range primaryKeys.Rows {
		if name := sqlCell(row, 0); name != "" {
			out.PrimaryKeyColumns = append(out.PrimaryKeyColumns, name)
		}
	}
	return out, nil
}

func (s *Service) ListSlowQueries(ctx context.Context, req *agentv1.ListSlowQueriesRequest) (*agentv1.ListSlowQueriesResponse, error) {
	// A privileged read has no tenant login to enforce ownership if a
	// database is reassigned between lookup and query.
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	if dbprov.Family(dbInfo.Engine) == dbprov.FamilyMariaDB {
		target := dbprov.Object{Engine: dbprov.FamilyMariaDB, Kind: dbprov.KindDatabase, Name: dbInfo.Name}
		if err := orchestrator.RequireDatabaseObjects(s.store, req.TenantId, []dbprov.Object{target}); err != nil {
			return nil, fmt.Errorf("verify statistics database: %w", err)
		}
	}
	sql, err := slowQueriesSQL(dbInfo, int(req.Limit))
	if err != nil {
		return nil, err
	}
	var resp *agentv1.ExecuteSQLResponse
	switch strings.ToLower(dbInfo.Engine) {
	case "mariadb", "mysql":
		// The SQL is the agent's own and filters to this database's schema.
		resp, err = s.queryMariaDBStats(ctx, sql)
	default:
		resp, err = s.execute(ctx, cred, dbInfo, sql)
	}
	if err != nil {
		return nil, err
	}
	out := make([]*agentv1.SlowQuerySample, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		out = append(out, &agentv1.SlowQuerySample{
			Digest:       sqlCell(row, 0),
			Sample:       sqlCell(row, 1),
			Count:        parseInt64Cell(row, 2),
			TotalTimeMs:  parseFloat64Cell(row, 3),
			AvgTimeMs:    parseFloat64Cell(row, 4),
			MaxTimeMs:    parseFloat64Cell(row, 5),
			RowsExamined: parseInt64Cell(row, 6),
			RowsSent:     parseInt64Cell(row, 7),
			FirstSeen:    sqlCell(row, 8),
			LastSeen:     sqlCell(row, 9),
		})
	}
	return &agentv1.ListSlowQueriesResponse{Queries: out}, nil
}

func (s *Service) ExportDatabase(ctx context.Context, req *agentv1.ExportDatabaseRequest) (*agentv1.ExportDatabaseResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if strings.TrimSpace(req.Database) == "" {
		return nil, fmt.Errorf("database is required")
	}
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	data, err := s.dump(ctx, cred, dbInfo)
	if err != nil {
		return nil, err
	}
	return &agentv1.ExportDatabaseResponse{
		Filename:    dbInfo.Name + ".sql",
		ContentType: "application/sql",
		Data:        data,
		Engine:      dbInfo.Engine,
	}, nil
}

func (s *Service) ImportDatabase(ctx context.Context, req *agentv1.ImportDatabaseRequest) (*agentv1.ImportDatabaseResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if strings.TrimSpace(req.Database) == "" {
		return nil, fmt.Errorf("database is required")
	}
	if len(bytes.TrimSpace(req.Data)) == 0 {
		return nil, fmt.Errorf("dump data is required")
	}
	if sqlImportInputLimitBytes > 0 && int64(len(req.Data)) > sqlImportInputLimitBytes {
		return nil, fmt.Errorf("dump data exceeded %d bytes", sqlImportInputLimitBytes)
	}
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	if err := s.importDump(ctx, cred, dbInfo, req.Data); err != nil {
		return nil, err
	}
	return &agentv1.ImportDatabaseResponse{
		Success:       true,
		Message:       "database import completed",
		BytesImported: int64(len(req.Data)),
	}, nil
}

// ExportDatabaseStream streams a dump in bounded frames so a migration can
// move dumps larger than the unary 4 MiB gRPC message cap. The dump is still
// produced under the existing size ceiling (sqlDumpOutputLimitBytes); the
// stream only removes the per-message wire limit.
func (s *Service) ExportDatabaseStream(req *agentv1.ExportDatabaseStreamRequest, stream grpc.ServerStreamingServer[agentv1.ExportDatabaseChunk]) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "request is required")
	}
	if strings.TrimSpace(req.Database) == "" {
		return status.Error(codes.InvalidArgument, "database is required")
	}
	dbInfo, cred, err := s.databaseAccess(req.TenantId, req.Database)
	if err != nil {
		return err
	}
	data, err := s.dump(stream.Context(), cred, dbInfo)
	if err != nil {
		return err
	}
	if sqlDumpOutputLimitBytes > 0 && int64(len(data)) > sqlDumpOutputLimitBytes {
		return fmt.Errorf("dump output exceeded %d bytes", sqlDumpOutputLimitBytes)
	}
	for off := 0; off < len(data); off += exportStreamChunkBytes {
		end := off + exportStreamChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunk := append([]byte(nil), data[off:end]...)
		if err := stream.Send(&agentv1.ExportDatabaseChunk{Data: chunk}); err != nil {
			return err
		}
	}
	return nil
}

// ExportDatabaseCredential returns the tenant DB role's password sealed under
// the panel-minted per-migration key. The agent never persists the key and
// never returns cleartext: the panel relays the opaque blob to the target
// cluster member, which unseals it with the same key to recreate the role.
func (s *Service) ExportDatabaseCredential(_ context.Context, req *agentv1.ExportDatabaseCredentialRequest) (*agentv1.ExportDatabaseCredentialResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if strings.TrimSpace(req.Database) == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	dbInfo, err := s.databaseForTenant(req.TenantId, req.Database)
	if err != nil {
		return nil, err
	}
	if err := validateSealKey(req.SealKey); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	engine, err := exportCredentialEngine(dbInfo.Engine)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if dbInfo.Password == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "no cached credential for database %q", req.Database)
	}
	sealed, err := sealCredential(req.SealKey, []byte(dbInfo.Password))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "seal credential: %v", err)
	}
	return &agentv1.ExportDatabaseCredentialResponse{
		Username:         dbInfo.Username,
		Engine:           engine,
		SealedCredential: sealed,
	}, nil
}

// CreateMigratedDatabase recreates a PostgreSQL role+database on the cluster
// leader during migration. It unseals the relayed credential in memory so the
// role keeps its original password, then runs the idempotent, leader-guarded
// provisioner sync. The unseal key is never persisted. A replica returns
// created=false so the panel can retarget the current leader.
func (s *Service) CreateMigratedDatabase(ctx context.Context, req *agentv1.CreateMigratedDatabaseRequest) (*agentv1.CreateMigratedDatabaseResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if strings.TrimSpace(req.Database) == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	if strings.TrimSpace(req.Username) == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	engine, err := exportCredentialEngine(req.Engine)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if engine != "postgresql" {
		return nil, status.Errorf(codes.InvalidArgument, "cluster migration supports postgresql only, got %q", req.Engine)
	}
	if err := dbprov.ValidateIdentifier(engine, req.Database); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := dbprov.ValidateUserIdentifier(engine, req.Username); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := validateSealKey(req.SealKey); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if len(req.SealedCredential) > sealedCredentialMaxBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "sealed_credential exceeds %d bytes", sealedCredentialMaxBytes)
	}
	passwordBytes, err := unsealCredential(req.SealKey, req.SealedCredential)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "sealed_credential could not be unsealed")
	}
	password := string(passwordBytes)
	zeroBytes(passwordBytes)
	info := provisioner.DatabaseInfo{
		Name:     req.Database,
		Engine:   engine,
		Username: req.Username,
		Password: password,
	}

	if strings.TrimSpace(req.TenantId) == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	// Hold the tenant through admission and DDL so no change to the same
	// tenant interleaves; other tenants proceed in parallel.
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	objects := migrationObjects(req.Database, req.Username)
	check := func(ctx context.Context, objects []dbprov.Object) error {
		for _, obj := range objects {
			exists, err := s.probeMigrated(ctx, obj.Kind, obj.Name)
			if err != nil {
				return err
			}
			if exists {
				return dbprov.ErrUnrecordedObject
			}
		}
		return nil
	}
	if err := orchestrator.AdmitDatabaseObjects(ctx, s.store, req.TenantId, objects, check); err != nil {
		if errors.Is(err, dbprov.ErrReplicaSkip) {
			return &agentv1.CreateMigratedDatabaseResponse{Created: false}, nil
		}
		if errors.Is(err, dbprov.ErrOwnership) || errors.Is(err, dbprov.ErrUnrecordedObject) {
			return nil, status.Error(codes.FailedPrecondition, "migration target is not owned by tenant")
		}
		return nil, status.Error(codes.Internal, "check migration ownership failed")
	}
	err = s.createMigrated(ctx, info)
	if err != nil {
		if errors.Is(err, dbprov.ErrReplicaSkip) {
			return &agentv1.CreateMigratedDatabaseResponse{Created: false}, nil
		}
		return nil, status.Error(codes.Internal, "create migrated database failed")
	}
	return &agentv1.CreateMigratedDatabaseResponse{Created: true}, nil
}

// ImportMigratedDatabase restores a dump into a migrated PostgreSQL database on
// the cluster leader, connecting as the tenant role via the relayed sealed
// credential rather than desired-state ownership (the tenant is not yet in the
// cluster agent's desired state pre-flip). The dump streams in chunks; the
// first message carries the header.
func (s *Service) ImportMigratedDatabase(stream grpc.ClientStreamingServer[agentv1.ImportMigratedDatabaseRequest, agentv1.ImportMigratedDatabaseResponse]) error {
	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "header is required")
		}
		return status.Error(codes.Internal, "migrated import receive failed")
	}
	header := first.GetHeader()
	if header == nil {
		return status.Error(codes.InvalidArgument, "first message must be the header")
	}
	if strings.TrimSpace(header.Database) == "" {
		return status.Error(codes.InvalidArgument, "database is required")
	}
	if strings.TrimSpace(header.Username) == "" {
		return status.Error(codes.InvalidArgument, "username is required")
	}
	engine, err := exportCredentialEngine(header.Engine)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if engine != "postgresql" {
		return status.Errorf(codes.InvalidArgument, "cluster migration supports postgresql only, got %q", header.Engine)
	}
	if err := dbprov.ValidateIdentifier(engine, header.Database); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if err := dbprov.ValidateUserIdentifier(engine, header.Username); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.refuseForeignMigrationTarget(header.TenantId, engine, header.Database, header.Username); err != nil {
		return err
	}
	if err := validateSealKey(header.SealKey); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if len(header.SealedCredential) > sealedCredentialMaxBytes {
		return status.Errorf(codes.ResourceExhausted, "sealed_credential exceeds %d bytes", sealedCredentialMaxBytes)
	}
	// Refuse before unsealing or reading the dump when this node cannot run
	// psql unprivileged and restricted.
	cred, err := s.clusterImportClient(stream.Context())
	if err != nil {
		slog.Warn("migrated database import refused",
			"tenant_id", header.TenantId, "database", header.Database, "error", err)
		return status.Errorf(codes.FailedPrecondition, "migrated import cannot run on this node: %v", err)
	}
	password, err := unsealCredential(header.SealKey, header.SealedCredential)
	if err != nil {
		return status.Error(codes.InvalidArgument, "sealed_credential could not be unsealed")
	}
	defer zeroBytes(password)

	var dump []byte
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return status.Error(codes.Internal, "migrated import receive failed")
		}
		payload := req.GetPayload()
		switch p := payload.(type) {
		case *agentv1.ImportMigratedDatabaseRequest_Header:
			return status.Error(codes.InvalidArgument, "header must be sent once before dump data")
		case *agentv1.ImportMigratedDatabaseRequest_Chunk:
			chunk := p.Chunk
			if len(chunk) == 0 {
				continue
			}
			if sqlImportInputLimitBytes > 0 && int64(len(dump))+int64(len(chunk)) > sqlImportInputLimitBytes {
				return status.Errorf(codes.InvalidArgument, "dump data exceeded %d bytes", sqlImportInputLimitBytes)
			}
			dump = append(dump, chunk...)
		default:
			return status.Error(codes.InvalidArgument, "dump chunk payload is required")
		}
	}
	if len(bytes.TrimSpace(dump)) == 0 {
		return status.Error(codes.InvalidArgument, "dump data is required")
	}

	if strings.TrimSpace(header.TenantId) == "" {
		return status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	// Hold the tenant through the ownership check and the import so no
	// change to the same tenant (a drop, say) interleaves with it.
	unlock, err := s.store.TenantLocks().Lock(stream.Context(), header.TenantId)
	if err != nil {
		return status.FromContextError(err).Err()
	}
	defer unlock()
	if err := orchestrator.RequireDatabaseObjects(s.store, header.TenantId, migrationObjects(header.Database, header.Username)); err != nil {
		if errors.Is(err, dbprov.ErrOwnership) {
			return status.Error(codes.FailedPrecondition, "migration target is not owned by tenant")
		}
		return status.Error(codes.Internal, "load migration ownership failed")
	}
	dbInfo := &agentv1.Database{
		Name:     header.Database,
		Engine:   engine,
		Username: header.Username,
		Password: string(password),
	}
	if err := s.importClusterDump(stream.Context(), cred, dbInfo, dump); err != nil {
		// The RPC stays generic; the node keeps the reason. Neither the
		// credential nor any of the dump is in err (see clusterImportError).
		slog.Warn("migrated database import failed",
			"tenant_id", header.TenantId, "database", header.Database, "role", header.Username,
			"bytes", len(dump), "error", err)
		return status.Error(codes.Internal, "migrated import failed")
	}
	return stream.SendAndClose(&agentv1.ImportMigratedDatabaseResponse{
		Success:       true,
		BytesImported: int64(len(dump)),
	})
}

// unsealCredential AES-256-GCM-decrypts a nonce||ciphertext blob with key.
func unsealCredential(key, sealed []byte) ([]byte, error) {
	if err := validateSealKey(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("sealed credential too short")
	}
	nonce := sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, sealed[aead.NonceSize():], nil)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// sealCredential AES-256-GCM-encrypts plaintext under key, returning
// nonce || ciphertext.
func sealCredential(key, plaintext []byte) ([]byte, error) {
	if err := validateSealKey(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func validateSealKey(key []byte) error {
	if len(key) != sealKeySize {
		return fmt.Errorf("seal_key must be %d bytes", sealKeySize)
	}
	return nil
}

func exportCredentialEngine(engine string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "mariadb", "mysql":
		return "mariadb", nil
	case "postgresql":
		return "postgresql", nil
	default:
		return "", fmt.Errorf("unsupported engine %q", engine)
	}
}

func migrationObjects(database, username string) []dbprov.Object {
	return []dbprov.Object{
		{Engine: dbprov.FamilyPostgreSQL, Kind: dbprov.KindDatabase, Name: database},
		{Engine: dbprov.FamilyPostgreSQL, Kind: dbprov.KindUser, Name: username},
	}
}

// refuseForeignMigrationTarget refuses a cluster migration that names a
// database or role another tenant on this node records. The migrating tenant
// is usually not in this node's desired state yet, so its absence is fine;
// its own records, from a resumed migration, are too.
func (s *Service) refuseForeignMigrationTarget(tenantID, engine, database, username string) error {
	err := orchestrator.RefuseObjectsHeldByOthers(s.store, tenantID,
		dbprov.Object{Engine: engine, Kind: dbprov.KindDatabase, Name: database},
		dbprov.Object{Engine: engine, Kind: dbprov.KindUser, Name: username},
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dbprov.ErrOwnership):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return status.Error(codes.Internal, "load desired state failed")
	}
}

func (s *Service) findTenant(tenantID string) (*agentv1.Tenant, error) {
	st, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, fmt.Errorf("load state: %w", err)
	}
	if st == nil {
		return nil, fmt.Errorf("no desired state — agent not yet bootstrapped")
	}
	for _, t := range st.Tenants {
		if t.Id == tenantID {
			return t, nil
		}
	}
	return nil, fmt.Errorf("tenant %s not found", tenantID)
}

func (s *Service) databaseForTenant(tenantID string, database string) (*agentv1.Database, error) {
	_, db, err := s.tenantDatabase(tenantID, database)
	return db, err
}

func (s *Service) tenantDatabase(tenantID string, database string) (*agentv1.Tenant, *agentv1.Database, error) {
	tenant, err := s.findTenant(tenantID)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range tenant.Databases {
		if d.Name == database {
			return tenant, d, nil
		}
	}
	return nil, nil, fmt.Errorf("database %q is not accessible to tenant %s", database, tenantID)
}

// databaseAccess resolves the database a request names together with the
// account its client must run as, in one pass over desired state. Every caller
// that starts a database client goes through here, so no path can reach a
// client without having named the account it runs as.
func (s *Service) databaseAccess(tenantID string, database string) (*agentv1.Database, *tenantcmd.Credential, error) {
	tenant, db, err := s.tenantDatabase(tenantID, database)
	if err != nil {
		return nil, nil, err
	}
	cred, err := s.credential(tenant)
	if err != nil {
		return nil, nil, err
	}
	cred, err = cred.WithTenantCgroup(s.cgroupBase, tenant.Username)
	if err != nil {
		return nil, nil, err
	}
	return db, cred, nil
}

// credentialForTenant maps a tenant to its own system account. An unprivileged
// agent has nothing to drop and no right to assume another account, so it
// returns none; that is the developer box, and on a node the agent is root.
//
// A privileged agent that cannot resolve the account fails here rather than
// starting a root client, because the SQL these clients read is written by a
// tenant or by whoever owned a migrated cPanel account.
func credentialForTenant(tenant *agentv1.Tenant) (*tenantcmd.Credential, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	if tenant == nil || strings.TrimSpace(tenant.Username) == "" {
		return nil, fmt.Errorf("cannot run a database client as root without a resolved tenant account")
	}
	cred, err := tenantcmd.LookupAccount(tenant.Username)
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", tenant.Id, err)
	}
	return cred, nil
}

// executeMySQL runs sql through `mariadb --batch <db>` with the tenant's
// credentials and parses the tab-separated batch output. -B disables
// the table-drawing pretty-print and emits header + rows separated
// by tabs, with backslash-escaped tabs and newlines and NULL as "NULL".
// The SQL goes to standard input: every local user can read a command line.
func executeMySQL(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
	options := []string{
		"--batch",      // Tab-separated, with column names.
		"--skip-force", // Like -e, stop on a failed statement even with client defaults.
		"--protocol=socket",
		"-u", db.Username,
		db.Name,
	}
	if mariaDBQuotedCRLF(sql) {
		// The client otherwise rewrites these line ends inside values. The
		// mode also refuses client commands such as \G, so it is not general.
		options = append(options, "--binary-mode")
	}
	args := mariadbClientArgs(ctx, options...)
	stdout, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlCommandTimeout,
		Env:         databaseCommandEnv("MYSQL_PWD=" + db.Password),
		StdoutLimit: sqlCommandOutputLimitBytes,
		StderrLimit: sqlCommandErrorLimitBytes,
		Stdin:       strings.NewReader(sql),
		Credential:  cred,
	}, "mariadb", args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return nil, fmt.Errorf("mariadb output exceeded %d bytes", sqlCommandOutputLimitBytes)
		}
		return nil, fmt.Errorf("mariadb: %s: %w", dbprov.MariaDBClientMessage(stderr), err)
	}
	return parseMySQLOutput(stdout)
}

// mariaDBQuotedCRLF selects binary mode only for line ends in quoted
// text. Ordinary CRLF scripts need the normal client command parser.
// This does not rewrite SQL or change the client's sandbox setting.
func mariaDBQuotedCRLF(sql string) bool {
	if !strings.Contains(sql, "\r\n") {
		return false
	}
	var quote byte
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if quote != 0 {
			switch {
			case c == '\r' && i+1 < len(sql) && sql[i+1] == '\n':
				return true
			case c == quote:
				quote = 0
			case c == '\\' && quote != '`' && i+1 < len(sql) && sql[i+1] != '\r':
				i++
			}
			continue
		}
		switch {
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '#' || (strings.HasPrefix(sql[i:], "--") && i+2 < len(sql) && sql[i+2] <= ' '):
			end := strings.IndexByte(sql[i:], '\n')
			if end < 0 {
				return false
			}
			i += end
		case strings.HasPrefix(sql[i:], "/*") && !strings.HasPrefix(sql[i:], "/*!") && !strings.HasPrefix(sql[i:], "/*M!"):
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return false
			}
			i += end + 3
		}
	}
	return false
}

// queryMariaDBAsAgent runs agent-built SQL with the agent's own server
// access, through the unix socket as the provisioner does. Never pass it SQL
// a tenant wrote.
func queryMariaDBAsAgent(ctx context.Context, sql string) (*agentv1.ExecuteSQLResponse, error) {
	stdout, stderr, err := tenantcmd.RunBufferedEnvLimit(ctx, sqlCommandTimeout, tenantcmd.DatabaseEnv(),
		sqlCommandOutputLimitBytes, sqlCommandErrorLimitBytes, "mariadb", "--protocol=socket", "--batch", "-e", sql)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return nil, fmt.Errorf("mariadb output exceeded %d bytes", sqlCommandOutputLimitBytes)
		}
		return nil, fmt.Errorf("mariadb: %s: %w", dbprov.MariaDBErrorCode(stderr), err)
	}
	return parseMySQLOutput(stdout)
}

// parseMySQLOutput reads the tab-separated batch output produced by
// `mariadb --batch`. First line is the column header; subsequent lines are
// rows, an empty line being a row whose only value is empty. NULL is printed
// as NULL. Tabs / newlines / backslashes inside fields are backslash-escaped
// and stay so: the panel undoes that.
func parseMySQLOutput(out string) (*agentv1.ExecuteSQLResponse, error) {
	resp := &agentv1.ExecuteSQLResponse{}
	for first := true; out != ""; first = false {
		var line string
		var complete bool
		line, out, complete = strings.Cut(out, "\n")
		if !complete {
			return nil, errors.New("mariadb output ends inside a row")
		}
		fields := strings.Split(line, "\t")
		if first {
			resp.Columns = fields
			continue
		}
		row := &agentv1.SQLRow{Values: make([]*agentv1.SQLValue, len(fields))}
		for i, v := range fields {
			if v == "NULL" {
				row.Values[i] = &agentv1.SQLValue{IsNull: true}
			} else {
				row.Values[i] = &agentv1.SQLValue{Value: v}
			}
		}
		if err := appendSQLRow(resp, row); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func appendSQLRow(resp *agentv1.ExecuteSQLResponse, row *agentv1.SQLRow) error {
	if sqlMaxRows > 0 && len(resp.Rows) >= sqlMaxRows {
		return fmt.Errorf("result row limit exceeded: %d", sqlMaxRows)
	}
	resp.Rows = append(resp.Rows, row)
	return nil
}

// Keep a single physical input line, including for a multiline SQL string.
// Otherwise psql's line reader can change line endings in quoted values.
var psqlLiteralEscaper = strings.NewReplacer(`\`, `\\`, `'`, `''`, "\r", `\r`, "\n", `\n`)

// Send SQL as one server query, like --command. Feeding it directly to the
// psql script reader would expand variables and commit each statement.
func executePostgres(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
	args := []string{"--no-psqlrc", "--pset=footer=off", "--set=ON_ERROR_STOP=1"}
	var stdin, null string
	if strings.HasPrefix(sql, `\`) {
		// Meta-commands can contain private text too. Accept one command,
		// without turning subsequent lines into an executable script.
		command := strings.TrimRight(sql, "\r\n")
		if strings.ContainsAny(command, "\r\n") {
			return nil, errors.New("expected a single psql command")
		}
		args = append(args, "--no-align", "--field-separator=\t")
		stdin = command + "\n"
	} else {
		stdin = "SELECT E'" + psqlLiteralEscaper.Replace(sql) + "' \\gexec\n"
		if postgresCopy(sql) {
			// A batch has one output stream. Keep plain text throughout
			// when the server also writes raw COPY rows into it.
			args = append(args, "--no-align", "--field-separator=\t")
		} else {
			// CSV cannot distinguish a fixed NULL marker from that same text
			// stored in a column. Choose a fresh marker for each execution.
			null = rand.Text()
			args = append(args, "--csv", "--pset=csv_fieldsep=\t", "--pset=null="+null)
		}
	}
	args = append(args, postgresConnectionArgs(db)...)
	stdout, _, err := runPostgresCommand(ctx, cred, db.Password, stdin, args)
	if err != nil {
		// Diagnostics may quote the query or the contents of a row.
		return nil, fmt.Errorf("psql: %w", err)
	}
	return parsePsqlRows(stdout, null)
}

// postgresCopy reports whether any statement streams COPY data to stdout.
// The server supplies those bytes verbatim. COPY FROM and file destinations
// leave psql's normal result formatting intact. This only chooses a display
// format; the entire query still reaches the server unchanged.
func postgresCopy(sql string) bool {
	first, copying, to := true, false, false
	depth := 0
	for sql != "" {
		token, rest := postgresToken(sql)
		sql = rest
		switch token {
		case "":
			return false
		case "(":
			depth++
		case ")":
			depth--
		case ";":
			first, copying, to = true, false, false
			continue
		}
		if depth != 0 {
			continue
		}
		if first {
			copying = strings.EqualFold(token, "COPY")
			first = false
		} else if copying {
			if to && strings.EqualFold(token, "STDOUT") {
				return true
			}
			to = strings.EqualFold(token, "TO")
		}
	}
	return false
}

var (
	postgresWord        = regexp.MustCompile(`^[a-zA-Z_\x80-\x{10ffff}][a-zA-Z_0-9$\x80-\x{10ffff}]*`)
	postgresDollarQuote = regexp.MustCompile(`^\$(?:[a-zA-Z_\x80-\x{10ffff}][a-zA-Z_0-9\x80-\x{10ffff}]*)?\$`)
)

// postgresToken skips comments and consumes quoted text as one token so
// statement separators and keywords inside it cannot select a format.
func postgresToken(sql string) (token, rest string) {
	for {
		sql = strings.TrimLeft(sql, " \t\r\n\f")
		switch {
		case sql == "":
			return "", ""
		case strings.HasPrefix(sql, "--"):
			i := strings.IndexAny(sql, "\r\n")
			if i < 0 {
				return "", ""
			}
			sql = sql[i:]
		case strings.HasPrefix(sql, "/*"):
			sql = sql[2:]
			for depth := 1; depth != 0; {
				switch {
				case sql == "":
					return "", ""
				case strings.HasPrefix(sql, "/*"):
					depth++
					sql = sql[2:]
				case strings.HasPrefix(sql, "*/"):
					depth--
					sql = sql[2:]
				default:
					sql = sql[1:]
				}
			}
		default:
			return postgresTokenAtStart(sql)
		}
	}
}

// sql starts with a non-space byte outside a comment.
func postgresTokenAtStart(sql string) (token, rest string) {
	escape := strings.HasPrefix(sql, "E'") || strings.HasPrefix(sql, "e'")
	if escape {
		sql = sql[1:]
	}
	switch sql[0] {
	case '\'', '"':
		for i := 1; i < len(sql); i++ {
			if escape && sql[i] == '\\' {
				i++
			} else if sql[i] == sql[0] {
				if i+1 == len(sql) || sql[i+1] != sql[0] {
					return sql[:i+1], sql[i+1:]
				}
				i++
			}
		}
		return "", ""
	case '$':
		if tag := postgresDollarQuote.FindString(sql); tag != "" {
			_, rest, _ := strings.Cut(sql[len(tag):], tag)
			return tag, rest
		}
	}
	if word := postgresWord.FindString(sql); word != "" {
		return word, sql[len(word):]
	}
	return sql[:1], sql[1:]
}

func runPostgresCommand(ctx context.Context, cred *tenantcmd.Credential, password, stdin string, args []string) (stdout, stderr string, err error) {
	stdout, stderr, err = tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlCommandTimeout,
		Env:         databaseCommandEnv("PGPASSWORD=" + password),
		StdoutLimit: sqlCommandOutputLimitBytes,
		StderrLimit: sqlCommandErrorLimitBytes,
		Stdin:       strings.NewReader(stdin),
		Credential:  cred,
	}, "psql", args...)
	if errors.Is(err, tenantcmd.ErrOutputLimit) {
		return stdout, stderr, fmt.Errorf("psql output exceeded %d bytes: %w", sqlCommandOutputLimitBytes, err)
	}
	return stdout, stderr, err
}

func dumpDatabase(ctx context.Context, cred *tenantcmd.Credential, dbInfo *agentv1.Database) ([]byte, error) {
	switch strings.ToLower(dbInfo.Engine) {
	case "mariadb", "mysql":
		return dumpMySQL(ctx, cred, dbInfo)
	case "postgresql":
		return dumpPostgres(ctx, cred, dbInfo)
	default:
		return nil, fmt.Errorf("unsupported engine %q", dbInfo.Engine)
	}
}

func dumpMySQL(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database) ([]byte, error) {
	args := []string{
		"--single-transaction",
		"--quick",
		"--skip-lock-tables",
		"--protocol=socket",
		"-u", db.Username,
		db.Name,
	}
	stdout, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlDumpTimeout,
		Env:         databaseCommandEnv("MYSQL_PWD=" + db.Password),
		StdoutLimit: sqlDumpOutputLimitBytes,
		StderrLimit: sqlDumpErrorLimitBytes,
		Credential:  cred,
	}, "mariadb-dump", args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return nil, fmt.Errorf("mariadb dump output exceeded %d bytes", sqlDumpOutputLimitBytes)
		}
		return nil, fmt.Errorf("mariadb-dump: %s: %w", dbprov.MariaDBClientMessage(stderr), err)
	}
	return []byte(stdout), nil
}

func dumpPostgres(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database) ([]byte, error) {
	args := []string{
		"--no-owner",
		"--no-acl",
		"--format=plain",
	}
	args = append(args, postgresConnectionArgs(db)...)
	stdout, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlDumpTimeout,
		Env:         databaseCommandEnv("PGPASSWORD=" + db.Password),
		StdoutLimit: sqlDumpOutputLimitBytes,
		StderrLimit: sqlDumpErrorLimitBytes,
		Credential:  cred,
	}, "pg_dump", args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return nil, fmt.Errorf("postgres dump output exceeded %d bytes", sqlDumpOutputLimitBytes)
		}
		return nil, fmt.Errorf("pg_dump: %s: %w", strings.TrimSpace(stderr), err)
	}
	return []byte(stdout), nil
}

// ImportCpanelDump restores one dump from a staged cPanel backup, streaming
// it straight into the engine's client. Credentials are taken from the caller
// rather than from desired state: the account is being created by the same
// migration run, so its databases may not have reached this node's desired
// state yet. Unlike the panel-facing import there is no input ceiling: the
// dump is read from a node-local archive, so nothing has to hold it in the
// agent to enforce one.
func (s *Service) ImportCpanelDump(ctx context.Context, cred *tenantcmd.Credential, account, engine, database, username, password string, dump io.Reader) error {
	command, args, env, err := cpanelImportCommand(engine, database, username, password)
	if err != nil {
		return err
	}
	cred, err = cred.WithTenantCgroup(s.cgroupBase, account)
	if err != nil {
		return err
	}
	stderr, err := s.runImport(ctx, cred, env, dump, command, args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return fmt.Errorf("%s import output exceeded limit: %w", command, err)
		}
		if command == "mariadb" {
			reason := dbprov.MariaDBErrorCode(stderr)
			if strings.Contains(stderr, "sandbox mode") && reason == "client error" {
				reason = "sandbox mode refused the command"
			}
			return fmt.Errorf("mariadb import %s: %s: %w", database, reason, err)
		}
		return fmt.Errorf("%s import %s: %s: %w", command, database, tenantcmd.ExitOutput(stderr), err)
	}
	return nil
}

// cpanelImportCommand builds the client invocation for one migrated database.
// The password goes in the environment, never in argv: argv is world-readable
// through /proc on the shared node the tenant also has shell access to.
// Database and username come from the panel's parse of an attacker-supplied
// archive, so both are validated as SQL identifiers before they can reach a
// command line.
func cpanelImportCommand(engine, database, username, password string) (command string, args, env []string, err error) {
	normalized, err := exportCredentialEngine(engine)
	if err != nil {
		return "", nil, nil, err
	}
	if err := dbprov.ValidateIdentifier(normalized, database); err != nil {
		return "", nil, nil, err
	}
	if err := dbprov.ValidateUserIdentifier(normalized, username); err != nil {
		return "", nil, nil, err
	}

	switch normalized {
	case "mariadb":
		return "mariadb", []string{"--protocol=socket", "-u", username, database},
			databaseCommandEnv("MYSQL_PWD=" + password), nil
	case "postgresql":
		return "psql", []string{
			"--no-psqlrc",
			"--set=ON_ERROR_STOP=1",
			"--host=127.0.0.1",
			"--username=" + username,
			"--dbname=" + database,
		}, databaseCommandEnv("PGPASSWORD=" + password), nil
	default:
		// Reached only if exportCredentialEngine learns an engine this
		// switch has not: fail closed rather than guess a client.
		return "", nil, nil, fmt.Errorf("unsupported engine %q", engine)
	}
}

func runCpanelImportCommand(ctx context.Context, cred *tenantcmd.Credential, env []string, dump io.Reader, command string, args ...string) (string, error) {
	if command == "mariadb" {
		args = mariadbClientArgs(ctx, args...)
	}
	_, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     cpanelImportTimeout,
		Env:         env,
		Stdin:       dump,
		StdoutLimit: sqlImportOutputLimitBytes,
		StderrLimit: sqlImportErrorLimitBytes,
		Credential:  cred,
	}, command, args...)
	return stderr, err
}

func importDatabaseDump(ctx context.Context, cred *tenantcmd.Credential, dbInfo *agentv1.Database, dump []byte) error {
	switch strings.ToLower(dbInfo.Engine) {
	case "mariadb", "mysql":
		return importMySQLDump(ctx, cred, dbInfo, dump)
	case "postgresql":
		return importPostgresDump(ctx, cred, dbInfo, dump)
	default:
		return fmt.Errorf("unsupported engine %q", dbInfo.Engine)
	}
}

// importClusterDatabaseDump restores a migrated dump onto a PostgreSQL
// cluster leader. The dump was written by pg_dump running as the tenant on
// its source node, so every object name and comment in it is the tenant's,
// and psql acts on meta-commands read from its input. The leader runs the
// db-only profile and has no tenant account to drop to, so three things stand
// in for one:
//
//   - psql runs as the leader's cluster import account (cred), never as root
//     and never as the postgres account, which reaches the server as its
//     superuser;
//   - psql reads the dump in restricted mode, where it refuses every
//     meta-command (see clusterImportInput);
//   - the import stops before any of the dump runs if the login can reach
//     server programs or files, which would let SQL alone escape
//     (clusterImportGuard).
func importClusterDatabaseDump(ctx context.Context, cred *tenantcmd.Credential, dbInfo *agentv1.Database, dump []byte) error {
	input, err := clusterImportInput(dump)
	if err != nil {
		return err
	}
	args := []string{
		"--no-psqlrc",
		"--set=ON_ERROR_STOP=1",
	}
	args = append(args, postgresConnectionArgs(dbInfo)...)
	_, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlImportTimeout,
		Env:         databaseCommandEnv("PGPASSWORD=" + dbInfo.Password),
		Stdin:       bytes.NewReader(input),
		StdoutLimit: sqlImportOutputLimitBytes,
		StderrLimit: sqlImportErrorLimitBytes,
		Credential:  cred,
	}, "psql", args...)
	if err != nil {
		return &clusterImportError{reason: clusterImportFailureReason(stderr, err), cause: err}
	}
	return nil
}

// clusterImportError says why a migrated import failed without psql's own
// diagnostics, which quote the failing statement and so the tenant's data.
// The node logs it; the panel still receives only a generic failure. cause
// comes from the launcher (an exit status, a timeout or an output limit), so
// it carries no SQL either.
type clusterImportError struct {
	reason string
	cause  error
}

func (e *clusterImportError) Error() string {
	return "postgres import: " + e.reason + ": " + e.cause.Error()
}

func (e *clusterImportError) Unwrap() error { return e.cause }

// clusterImportFailureReason maps psql's diagnostics onto a fixed reason. It
// matches primary diagnostics for the relevant exit status, never passes them
// on. Stop at the first statement error: DETAIL, CONTEXT and quoted SQL can
// contain any of the phrases below, including on a line of their own.
func clusterImportFailureReason(stderr string, err error) string {
	if errors.Is(err, tenantcmd.ErrOutputLimit) {
		return "psql output exceeded its limit"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		switch exitErr.ExitCode() {
		case 3:
			for line := range strings.SplitSeq(stderr, "\n") {
				line = strings.TrimPrefix(line, "psql: error: ")
				switch line {
				case `backslash commands are restricted; only \unrestrict is allowed`:
					return "the dump carries a psql meta-command, which restricted mode refused"
				case "ERROR:  phpanel: refusing a migrated import as a role that can reach server programs or files":
					return "the import login can reach server programs or files"
				case `invalid command \restrict`:
					return "psql does not support restricted mode"
				}
				if strings.HasPrefix(line, "ERROR:") {
					break
				}
			}
			return "a statement in the dump failed"
		case 2:
			for line := range strings.SplitSeq(stderr, "\n") {
				if !strings.HasPrefix(line, "psql: error: ") {
					continue
				}
				_, fatal, ok := strings.Cut(line, "FATAL:  ")
				if ok && (strings.HasPrefix(fatal, "password authentication failed for user ") ||
					strings.HasPrefix(fatal, "no pg_hba.conf entry for host ")) {
					return "the server refused the import login"
				}
			}
			return "psql lost its connection to the server"
		}
	}
	return "psql failed"
}

// clusterImportGuard stops a migrated import before any of the dump runs
// when the login is, or may become, a superuser or a member of a role that
// reaches server programs or files (COPY ... PROGRAM, server-side COPY).
// Restricted mode keeps a dump from running commands through psql; this
// keeps it from doing so through SQL. CREATEROLE also lets older PostgreSQL
// logins grant themselves the protected roles. The local search_path keeps
// tenant-defined operators out of the guard without changing the dump's
// session defaults. The migration creates a plain login, so a working
// migration never trips it.
const clusterImportGuard = `DO $phpanel_guard$
BEGIN
  PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles r
    WHERE (r.rolsuper OR r.rolcreaterole OR r.rolname IN ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files'))
      AND pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
  ) THEN
    RAISE EXCEPTION 'phpanel: refusing a migrated import as a role that can reach server programs or files';
  END IF;
END
$phpanel_guard$;
`

// pgDumpRestrictLine is the first command a patched pg_dump writes into a
// plain dump; its key is random per dump and alphanumeric.
var pgDumpRestrictLine = regexp.MustCompile(`^\\restrict ([A-Za-z0-9]+)$`)

// clusterImportInput is what psql reads for a migrated import. psql 13.22,
// 14.19, 15.14, 16.10, 17.6, 18 and later refuse every meta-command between
// `\restrict <key>` and a matching `\unrestrict <key>`, which is how pg_dump
// now keeps object names inside a plain dump from acting as commands
// (CVE-2025-8714, CVE-2025-8715). Input can be forged, including its key, so
// every import gets a fresh agent-minted key that is never released. Strip
// only pg_dump's outer wrapper, leaving SQL and COPY data untouched. Any
// embedded attempt to unrestrict still has the old key and fails. The guard
// runs first, and ON_ERROR_STOP turns a refused command into a failed import.
func clusterImportInput(dump []byte) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("mint restrict key: %w", err)
	}
	prefix := []byte(clusterImportGuard + "\\restrict " + hex.EncodeToString(key) + "\n")
	return append(prefix, pgDumpBody(dump)...), nil
}

// pgDumpBody removes a recognized pg_dump wrapper, not arbitrary commands.
// This is a compatibility transform, not a SQL/psql parser or a claim that
// the body is safe. The caller always supplies its own unknown restrict key.
func pgDumpBody(dump []byte) []byte {
	rest := dump
	for len(rest) > 0 {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("--")) {
			continue
		}
		m := pgDumpRestrictLine.FindSubmatch(trimmed)
		if m == nil {
			return dump
		}
		unrestrict := append([]byte("\\unrestrict "), m[1]...)
		end := bytes.TrimRight(rest, " \t\r\n")
		start := bytes.LastIndexByte(end, '\n') + 1
		if bytes.Equal(end[start:], unrestrict) {
			return rest[:start]
		}
		return dump
	}
	return dump
}

// errPsqlCannotRestrict marks a cluster member whose psql predates
// restricted mode.
var errPsqlCannotRestrict = errors.New("psql cannot restrict meta-commands; 13.22, 14.19, 15.14, 16.10, 17.6, 18 or later is required")

// psqlRestrictMinimum is the first minor release of each major whose psql
// has \restrict. Majors from 18 on have it in every release.
var psqlRestrictMinimum = map[int]int{13: 22, 14: 19, 15: 14, 16: 10, 17: 6}

var psqlVersion = regexp.MustCompile(`\(PostgreSQL\) (\d+)(?:\.(\d+)|devel|beta\d*|rc\d*)`)

func psqlCanRestrict(versionOutput string) bool {
	m := psqlVersion.FindStringSubmatch(versionOutput)
	if m == nil {
		return false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return false
	}
	if major >= 18 {
		return true
	}
	minimum, ok := psqlRestrictMinimum[major]
	if !ok || m[2] == "" {
		return false
	}
	minor, err := strconv.Atoi(m[2])
	return err == nil && minor >= minimum
}

// resolveClusterImportClient names the account a migrated import's psql runs
// as and checks that its psql can hold a dump in restricted mode.
func resolveClusterImportClient(ctx context.Context) (*tenantcmd.Credential, error) {
	cred, err := tenantcmd.LookupAccount(tenantcmd.ClusterImportAccount)
	if err != nil {
		return nil, err
	}
	if err := checkClusterPsql(ctx, cred); err != nil {
		return nil, err
	}
	return cred, nil
}

func checkClusterPsql(ctx context.Context, cred *tenantcmd.Credential) error {
	stdout, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlCommandTimeout,
		Env:         databaseCommandEnv(),
		StdoutLimit: sqlCommandErrorLimitBytes,
		StderrLimit: sqlCommandErrorLimitBytes,
		Credential:  cred,
	}, "psql", "--version")
	if err != nil {
		return fmt.Errorf("psql --version: %s: %w", tenantcmd.ExitOutput(stderr), err)
	}
	if !psqlCanRestrict(stdout) {
		return fmt.Errorf("%w (found %q)", errPsqlCannotRestrict, strings.TrimSpace(stdout))
	}
	return nil
}

func importMySQLDump(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, dump []byte) error {
	args := mariadbClientArgs(ctx,
		"--protocol=socket",
		"-u", db.Username,
		db.Name,
	)
	_, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlImportTimeout,
		Env:         databaseCommandEnv("MYSQL_PWD=" + db.Password),
		Stdin:       bytes.NewReader(dump),
		StdoutLimit: sqlImportOutputLimitBytes,
		StderrLimit: sqlImportErrorLimitBytes,
		Credential:  cred,
	}, "mariadb", args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return fmt.Errorf("mariadb import output exceeded limit: %w", err)
		}
		return fmt.Errorf("mariadb import: %s: %w", dbprov.MariaDBClientMessage(stderr), err)
	}
	return nil
}

func importPostgresDump(ctx context.Context, cred *tenantcmd.Credential, db *agentv1.Database, dump []byte) error {
	args := []string{
		"--no-psqlrc",
		"--set=ON_ERROR_STOP=1",
	}
	args = append(args, postgresConnectionArgs(db)...)
	_, stderr, err := tenantcmd.Run(ctx, tenantcmd.Spec{
		Timeout:     sqlImportTimeout,
		Env:         databaseCommandEnv("PGPASSWORD=" + db.Password),
		Stdin:       bytes.NewReader(dump),
		StdoutLimit: sqlImportOutputLimitBytes,
		StderrLimit: sqlImportErrorLimitBytes,
		Credential:  cred,
	}, "psql", args...)
	if err != nil {
		if errors.Is(err, tenantcmd.ErrOutputLimit) {
			return fmt.Errorf("postgres import output exceeded limit: %w", err)
		}
		return fmt.Errorf("postgres import: %s: %w", strings.TrimSpace(stderr), err)
	}
	return nil
}

func postgresConnectionArgs(db *agentv1.Database) []string {
	return []string{
		"--host=127.0.0.1",
		"--username=" + db.Username,
		"--dbname=" + db.Name,
	}
}

// databaseCommandEnv is the environment every database client here runs with;
// see tenantcmd.DatabaseEnv for what it keeps out.
func databaseCommandEnv(overrides ...string) []string {
	return tenantcmd.DatabaseEnv(overrides...)
}

// parsePsqlRows reads tab-separated psql output. An empty null marker
// selects plain text (COPY and client commands). In CSV mode quoted fields
// can contain tabs and newlines. encoding/csv would skip single empty values
// and rewrite CRLF inside a field. Command tags can change the row width.
func parsePsqlRows(out, null string) (*agentv1.ExecuteSQLResponse, error) {
	resp := &agentv1.ExecuteSQLResponse{}
	for out != "" {
		if sqlMaxRows > 0 && len(resp.Rows) >= sqlMaxRows {
			return nil, fmt.Errorf("result row limit exceeded: %d", sqlMaxRows)
		}
		header := resp.Columns == nil
		row := &agentv1.SQLRow{}
		for {
			quoted := null != "" && strings.HasPrefix(out, `"`)
			value, rest, err := cutPsqlValue(out, quoted)
			if err != nil {
				return nil, err
			}
			switch {
			case header:
				resp.Columns = append(resp.Columns, value)
			case !quoted && null != "" && value == null:
				row.Values = append(row.Values, &agentv1.SQLValue{IsNull: true})
			default:
				row.Values = append(row.Values, &agentv1.SQLValue{Value: value})
			}
			out = rest[1:]
			if rest[0] == '\n' {
				break
			}
		}
		if !header {
			resp.Rows = append(resp.Rows, row)
		} else if null != "" && len(resp.Columns) == 1 && resp.Columns[0] == "" {
			resp.Columns = nil // a result without columns prints empty lines
		}
	}
	return resp, nil
}

// The returned rest always starts at a field or record separator.
func cutPsqlValue(out string, quoted bool) (value, rest string, err error) {
	if !quoted {
		end := strings.IndexAny(out, "\t\n")
		if end < 0 {
			return "", "", errors.New("psql output ends inside a row")
		}
		return out[:end], out[end:], nil
	}
	var field strings.Builder
	for {
		part, after, ok := strings.Cut(out[1:], `"`)
		if !ok {
			return "", "", errors.New("psql output ends inside a quoted value")
		}
		field.WriteString(part)
		if strings.HasPrefix(after, `"`) {
			field.WriteByte('"')
			out = after
			continue
		}
		if len(after) == 0 || (after[0] != '\t' && after[0] != '\n') {
			return "", "", errors.New("missing separator after quoted psql value")
		}
		return field.String(), after, nil
	}
}

var dbSafeIdentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func listTablesSQL(db *agentv1.Database) (string, error) {
	switch strings.ToLower(db.Engine) {
	case "mariadb", "mysql":
		return strings.Join([]string{
			"SELECT TABLE_NAME, COALESCE(TABLE_ROWS, 0), COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0), COALESCE(TABLE_COMMENT, ''), COALESCE(ENGINE, '')",
			"FROM information_schema.TABLES",
			"WHERE TABLE_SCHEMA = " + dbSQLLiteral(db.Name) + " AND TABLE_TYPE = 'BASE TABLE'",
			"ORDER BY TABLE_NAME",
		}, " "), nil
	case "postgresql":
		return strings.Join([]string{
			"SELECT c.relname, COALESCE(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid), COALESCE(obj_description(c.oid), ''), ''",
			"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace",
			"WHERE n.nspname = 'public' AND c.relkind = 'r'",
			"ORDER BY c.relname",
		}, " "), nil
	default:
		return "", fmt.Errorf("unsupported engine %q", db.Engine)
	}
}

func listColumnsSQL(db *agentv1.Database, table string) (string, error) {
	table = strings.TrimSpace(table)
	if err := validateDBIdentifier(table); err != nil {
		return "", err
	}
	switch strings.ToLower(db.Engine) {
	case "mariadb", "mysql":
		return strings.Join([]string{
			"SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_KEY, EXTRA, COALESCE(CHARACTER_MAXIMUM_LENGTH, 0), ORDINAL_POSITION, COALESCE(COLUMN_COMMENT, '')",
			"FROM information_schema.COLUMNS",
			"WHERE TABLE_SCHEMA = " + dbSQLLiteral(db.Name) + " AND TABLE_NAME = " + dbSQLLiteral(table),
			"ORDER BY ORDINAL_POSITION",
		}, " "), nil
	case "postgresql":
		return strings.Join([]string{
			"SELECT c.column_name, c.data_type, c.is_nullable, COALESCE(c.column_default, ''),",
			"CASE WHEN tc.constraint_type = 'PRIMARY KEY' THEN 'PRI' ELSE '' END,",
			"CASE WHEN c.column_default LIKE 'nextval(%' THEN 'auto_increment' ELSE '' END,",
			"COALESCE(c.character_maximum_length, 0), c.ordinal_position, COALESCE(col_description(pc.oid, pa.attnum), '')",
			"FROM information_schema.columns c",
			"LEFT JOIN information_schema.key_column_usage kcu ON kcu.table_schema = c.table_schema AND kcu.table_name = c.table_name AND kcu.column_name = c.column_name",
			"LEFT JOIN information_schema.table_constraints tc ON tc.constraint_schema = kcu.constraint_schema AND tc.constraint_name = kcu.constraint_name AND tc.table_name = kcu.table_name",
			"LEFT JOIN pg_class pc ON pc.relname = c.table_name",
			"LEFT JOIN pg_attribute pa ON pa.attrelid = pc.oid AND pa.attname = c.column_name",
			"WHERE c.table_schema = 'public' AND c.table_name = " + dbSQLLiteral(table),
			"ORDER BY c.ordinal_position",
		}, " "), nil
	default:
		return "", fmt.Errorf("unsupported engine %q", db.Engine)
	}
}

func tableDataSQL(db *agentv1.Database, req *agentv1.GetTableDataRequest) (selectSQL, countSQL, primaryKeySQL string, err error) {
	table, err := quoteDBIdentifier(db, req.Table)
	if err != nil {
		return "", "", "", err
	}
	whereSQL, err := typedFiltersSQL(db, req.Filters)
	if err != nil {
		return "", "", "", err
	}
	limit := int(req.Limit)
	if limit <= 0 {
		limit = 100
	}
	if limit > sqlMaxRows {
		limit = sqlMaxRows
	}
	offset := int(req.Offset)
	if offset < 0 {
		offset = 0
	}
	parts := []string{"SELECT * FROM", table}
	if whereSQL != "" {
		parts = append(parts, "WHERE", whereSQL)
	}
	if req.SortBy != "" {
		sortBy, err := quoteDBIdentifier(db, req.SortBy)
		if err != nil {
			return "", "", "", err
		}
		dir := "ASC"
		if strings.EqualFold(req.SortDir, "desc") {
			dir = "DESC"
		}
		parts = append(parts, "ORDER BY", sortBy, dir)
	}
	parts = append(parts, "LIMIT", strconv.Itoa(limit), "OFFSET", strconv.Itoa(offset))

	countParts := []string{"SELECT COUNT(*) FROM", table}
	if whereSQL != "" {
		countParts = append(countParts, "WHERE", whereSQL)
	}
	primaryKeySQL, err = primaryKeyColumnsSQL(db, req.Table)
	if err != nil {
		return "", "", "", err
	}
	return strings.Join(parts, " "), strings.Join(countParts, " "), primaryKeySQL, nil
}

func primaryKeyColumnsSQL(db *agentv1.Database, table string) (string, error) {
	table = strings.TrimSpace(table)
	if err := validateDBIdentifier(table); err != nil {
		return "", err
	}
	switch strings.ToLower(db.Engine) {
	case "mariadb", "mysql":
		return strings.Join([]string{
			"SELECT COLUMN_NAME",
			"FROM information_schema.KEY_COLUMN_USAGE",
			"WHERE TABLE_SCHEMA = " + dbSQLLiteral(db.Name) + " AND TABLE_NAME = " + dbSQLLiteral(table) + " AND CONSTRAINT_NAME = 'PRIMARY'",
			"ORDER BY ORDINAL_POSITION",
		}, " "), nil
	case "postgresql":
		return strings.Join([]string{
			"SELECT a.attname",
			"FROM pg_index i",
			"JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)",
			"JOIN pg_class c ON c.oid = i.indrelid",
			"JOIN pg_namespace n ON n.oid = c.relnamespace",
			"WHERE i.indisprimary AND n.nspname = 'public' AND c.relname = " + dbSQLLiteral(table),
			"ORDER BY array_position(i.indkey, a.attnum)",
		}, " "), nil
	default:
		return "", fmt.Errorf("unsupported engine %q", db.Engine)
	}
}

func slowQueriesSQL(db *agentv1.Database, limit int) (string, error) {
	if err := validateDBIdentifier(db.Name); err != nil {
		return "", err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	switch strings.ToLower(db.Engine) {
	case "mariadb", "mysql":
		return strings.Join([]string{
			"SELECT COALESCE(DIGEST, ''), COALESCE(DIGEST_TEXT, ''), COUNT_STAR,",
			"ROUND(SUM_TIMER_WAIT / 1000000000, 3),",
			"ROUND(AVG_TIMER_WAIT / 1000000000, 3),",
			"ROUND(MAX_TIMER_WAIT / 1000000000, 3),",
			"SUM_ROWS_EXAMINED, SUM_ROWS_SENT,",
			"COALESCE(CAST(FIRST_SEEN AS CHAR), ''), COALESCE(CAST(LAST_SEEN AS CHAR), '')",
			"FROM performance_schema.events_statements_summary_by_digest",
			"WHERE SCHEMA_NAME = " + dbSQLLiteral(db.Name) + " AND DIGEST_TEXT IS NOT NULL AND COUNT_STAR > 0",
			"ORDER BY AVG_TIMER_WAIT DESC, COUNT_STAR DESC",
			"LIMIT " + strconv.Itoa(limit),
		}, " "), nil
	case "postgresql":
		return strings.Join([]string{
			"SELECT queryid::text, query, calls,",
			"ROUND(total_exec_time::numeric, 3), ROUND(mean_exec_time::numeric, 3), ROUND(max_exec_time::numeric, 3),",
			"rows, rows, '', ''",
			"FROM pg_stat_statements",
			"WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())",
			"ORDER BY mean_exec_time DESC, calls DESC",
			"LIMIT " + strconv.Itoa(limit),
		}, " "), nil
	default:
		return "", fmt.Errorf("unsupported engine %q", db.Engine)
	}
}

func typedFiltersSQL(db *agentv1.Database, filters []*agentv1.DatabaseColumnFilter) (string, error) {
	if len(filters) == 0 {
		return "", nil
	}
	parts := make([]string, 0, len(filters))
	for _, filter := range filters {
		column, err := quoteDBIdentifier(db, filter.Column)
		if err != nil {
			return "", err
		}
		op := strings.ToUpper(strings.TrimSpace(filter.Operator))
		switch op {
		case "=", "!=", ">", "<", ">=", "<=", "LIKE":
			value := filter.Value
			if !strings.EqualFold(db.Engine, "postgresql") {
				// MariaDB reads a backslash in a literal as an escape.
				value = strings.ReplaceAll(value, `\`, `\\`)
			}
			parts = append(parts, column+" "+op+" "+dbSQLLiteral(value))
		case "IS NULL", "IS NOT NULL":
			parts = append(parts, column+" "+op)
		default:
			return "", fmt.Errorf("unsupported filter operator %q", filter.Operator)
		}
	}
	return strings.Join(parts, " AND "), nil
}

func quoteDBIdentifier(db *agentv1.Database, ident string) (string, error) {
	ident = strings.TrimSpace(ident)
	if err := validateDBIdentifier(ident); err != nil {
		return "", err
	}
	switch strings.ToLower(db.Engine) {
	case "postgresql":
		return `"` + ident + `"`, nil
	default:
		return "`" + ident + "`", nil
	}
}

func validateDBIdentifier(ident string) error {
	ident = strings.TrimSpace(ident)
	if !dbSafeIdentRE.MatchString(ident) {
		return fmt.Errorf("unsafe SQL identifier %q", ident)
	}
	return nil
}

func dbSQLLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func sqlCell(row *agentv1.SQLRow, index int) string {
	if row == nil || index < 0 || index >= len(row.Values) || row.Values[index] == nil || row.Values[index].IsNull {
		return ""
	}
	return row.Values[index].Value
}

func parseInt64Cell(row *agentv1.SQLRow, index int) int64 {
	value := strings.TrimSpace(sqlCell(row, index))
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	return int64(parsed)
}

func parseFloat64Cell(row *agentv1.SQLRow, index int) float64 {
	value := strings.TrimSpace(sqlCell(row, index))
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	return parsed
}
