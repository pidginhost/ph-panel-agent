package system_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/system"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type groupTeardownPlatform struct {
	mockPlatform
	provider platform.Platform
}

func (p *groupTeardownPlatform) DeleteUser(ctx context.Context, name string) error {
	return p.provider.DeleteUser(ctx, name)
}

func (p *groupTeardownPlatform) DeleteTenantGroup(ctx context.Context, name string, gid int) error {
	cleaner, ok := p.provider.(interface {
		DeleteTenantGroup(context.Context, string, int) error
	})
	if !ok {
		return errors.New("provider cannot retry group cleanup")
	}
	return cleaner.DeleteTenantGroup(ctx, name, gid)
}

func TestDeprovisionRetriesGroupCleanupAfterAccountDeletion(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, failure := range []string{"group lookup", "groupdel exit", "groupdel execution", "account disappears before userdel"} {
			t.Run(family+"/"+failure, func(t *testing.T) {
				commands := platform.NewMockExecutor()
				plat := &groupTeardownPlatform{mockPlatform: mockPlatform{exists: true, managed: true, homeMatches: true, lookupUID: 1001, lookupGID: 1001}}
				plat.provider = platform.NewDebianProvider("debian", "12", commands)
				if family == "rhel" {
					plat.provider = platform.NewRHELProvider("almalinux", "10", commands)
				}
				fail := true
				groupExists := true
				userDeletes := 0
				commands.RegisterFunc("getent", func(args []string) (platform.CmdResult, error) {
					if args[0] == "passwd" {
						if failure == "account disappears before userdel" {
							plat.absentBeforeCreate = true
							return platform.CmdResult{ExitCode: 2}, nil
						}
						return platform.CmdResult{Stdout: "alice:x:1001:1001::/home/alice:/bin/sh\n"}, nil
					}
					if fail && failure == "group lookup" {
						return platform.CmdResult{ExitCode: 1}, nil
					}
					if !groupExists {
						return platform.CmdResult{ExitCode: 2}, nil
					}
					return platform.CmdResult{Stdout: "alice:x:1001:www-data\n"}, nil
				})
				commands.RegisterFunc("userdel", func([]string) (platform.CmdResult, error) {
					userDeletes++
					plat.absentBeforeCreate = true
					return platform.CmdResult{}, nil
				})
				commands.RegisterFunc("groupdel", func([]string) (platform.CmdResult, error) {
					if fail {
						if failure == "groupdel execution" {
							return platform.CmdResult{}, errors.New("cannot start groupdel")
						}
						return platform.CmdResult{ExitCode: 10}, nil
					}
					groupExists = false
					return platform.CmdResult{}, nil
				})
				store := &fakeIdentityStore{loaded: map[string]state.TenantIdentity{"t1": {
					TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
				}}}
				p := system.New(plat, "/home", &fakeQuota{}).WithIdentityStore(store)
				_, err := p.Deprovision(context.Background(), newTenant())
				require.Error(t, err)
				assert.Empty(t, store.deleted, "retain the group ownership proof for retry")
				assert.True(t, groupExists)
				wantUserDeletes := 1
				if failure == "account disappears before userdel" {
					wantUserDeletes = 0
				}
				require.Equal(t, wantUserDeletes, userDeletes)

				// Another failed attempt must also retain the identity even though
				// the Unix account has already disappeared.
				_, err = p.Deprovision(context.Background(), newTenant())
				require.Error(t, err)
				assert.Empty(t, store.deleted)
				fail = false
				_, err = p.Deprovision(context.Background(), newTenant())
				require.NoError(t, err)
				assert.False(t, groupExists)
				assert.Equal(t, wantUserDeletes, userDeletes, "missing accounts never reach userdel")
				assert.Equal(t, []string{"t1"}, store.deleted)
			})
		}
	}
}
