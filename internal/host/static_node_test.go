package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
)

// nodeConfig is the config of a node of each kind as bootstrap gets it, with
// every service that kind can run.
func nodeConfig(kind string) *config.Config {
	cfg := &config.Config{}
	cfg.Provisioners.Security.CSM = "csm"
	switch kind {
	case "static":
		cfg.Profile = config.ProfileStatic
		cfg.Provisioners.Web = "nginx"
	case "DNS-only":
		cfg.Provisioners.System, cfg.Provisioners.DNS = "none", "knot"
	case "hosting":
		cfg.Provisioners.Web, cfg.Provisioners.DNS = "nginx", "knot"
		cfg.Provisioners.DB = []string{"mariadb", "postgresql"}
		cfg.Provisioners.Mail = config.MailProvisionerConfig{SMTP: "postfix", IMAP: "dovecot", Spam: "rspamd"}
	}
	return cfg
}

// nodeRuntimeDefs are the runtimes the agent hands to bootstrap on each kind.
func nodeRuntimeDefs(t *testing.T, kind string) map[string]*phpruntime.Definition {
	t.Helper()
	switch kind {
	case "static":
		builtin, err := phpruntime.BuiltinDefinitions()
		require.NoError(t, err)
		require.Contains(t, builtin, "static")
		return map[string]*phpruntime.Definition{"static": builtin["static"]}
	case "hosting":
		return map[string]*phpruntime.Definition{"php": {Name: "php", Versions: []phpruntime.VersionDef{{
			ID:       "8.4",
			Packages: map[string][]string{"debian": {"php8.4-fpm", "php8.4-cli"}, "rhel": {"php84-php-fpm"}},
		}}}}
	}
	return nil
}

// The lists of the hosting and DNS-only nodes were taken from the agent
// before it knew static nodes. They may change, but not because of those.
func TestRequiredPackagesPerNodeKind(t *testing.T) {
	for _, tc := range []struct {
		kind, distro, suite, want string
	}{
		{"hosting", "debian", "debian-13", "nftables quota curl restic gnupg cron nginx logrotate knot knot-dnsutils " +
			"mariadb-server mariadb-client postgresql postgresql-client postfix openssl opendkim opendkim-tools postsrsd " +
			"dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sieve rspamd redis-server php8.4-fpm php8.4-cli"},
		{"hosting", "rhel", "almalinux-10", "nftables quota curl restic gnupg2 cronie nginx logrotate knot knot-utils " +
			"mariadb-server mariadb postgresql-server postgresql postfix openssl opendkim opendkim-tools " +
			"dovecot dovecot-pigeonhole rspamd valkey php84-php-fpm"},
		{"DNS-only", "debian", "debian-13", "knot knot-dnsutils nftables redis-server"},
		{"DNS-only", "rhel", "almalinux-10", "knot knot-utils nftables valkey"},
		// redis-server is for CSM.
		{"static", "debian", "debian-13", "nftables quota curl restic gnupg nginx logrotate redis-server"},
		{"static", "debian", "ubuntu-24.04", "nftables quota curl restic gnupg nginx logrotate redis-server"},
	} {
		t.Run(tc.kind+" on "+tc.suite, func(t *testing.T) {
			got := requiredPackages(nodeConfig(tc.kind), nodeRuntimeDefs(t, tc.kind), tc.distro, tc.suite)
			assert.Equal(t, strings.Fields(tc.want), got)
		})
	}
}

func TestRequiredPackagesStatic(t *testing.T) {
	cfg := nodeConfig("static")
	cfg.Provisioners.Security.CSM = ""
	assert.Equal(t, []string{"nftables", "quota", "curl", "restic", "gnupg", "nginx", "logrotate"},
		requiredPackages(cfg, nodeRuntimeDefs(t, "static"), "debian", "debian-13"))
}

type recordingQuota struct {
	quota.Backend
	record func(string)
}

func (q recordingQuota) Name() string { return "vfsquota" }

func (q recordingQuota) EnsureReady(context.Context) error {
	q.record("quota")
	return nil
}

// recordBootstrap runs Bootstrap for cfg on Debian 13 with every package
// installed and returns the steps and host commands it takes, in order.
func recordBootstrap(t *testing.T, cfg *config.Config, defs map[string]*phpruntime.Definition) []string {
	t.Helper()
	var calls []string
	record := func(call string) { calls = append(calls, call) }

	previous := bootstrapSteps
	t.Cleanup(func() { bootstrapSteps = previous })
	step := func(name string) func(context.Context) error {
		return func(context.Context) error { record(name); return nil }
	}
	platStep := func(name string) func(context.Context, platform.Platform) error {
		return func(context.Context, platform.Platform) error { record(name); return nil }
	}
	bootstrapSteps.linkProtection = func(string) error { record("link protection"); return nil }
	bootstrapSteps.maskDistroPHPFPM = step("mask distro php-fpm")
	bootstrapSteps.recoverHostCert = func(string, string, func()) error { record("recover host certificate"); return nil }
	bootstrapSteps.phpRepo = platStep("php archive")
	bootstrapSteps.rspamdRepo = platStep("rspamd archive")
	bootstrapSteps.cgroupControllers = func(...string) error { record("cgroups"); return nil }
	bootstrapSteps.nftables = step("nftables")
	bootstrapSteps.waf = func(context.Context, packageInstaller, string, string) error { record("waf"); return nil }
	bootstrapSteps.startKnot = func(context.Context, string, knotCommandRunner, func(string) error, knotTLSOwner,
		func(context.Context, bool) error,
	) ([]byte, bool, error) {
		record("knot")
		return nil, false, nil
	}
	bootstrapSteps.knotLimits = func(_ context.Context, unitDir string, _ knotCommandRunner,
		_ func(context.Context, ...string) error,
	) error {
		record("knot limits " + unitDir)
		// A failure here is only a warning: recordBootstrap requires success.
		return errors.New("knotc failed")
	}
	bootstrapSteps.wpCLI = step("wp-cli")
	bootstrapSteps.nsjail = platStep("nsjail")
	bootstrapSteps.mailHost = func(context.Context, config.MailProvisionerConfig, platform.Platform) error {
		record("mail config")
		return nil
	}
	bootstrapSteps.csm = func(context.Context, platform.Platform, *config.Config, string) error { record("csm"); return nil }
	bootstrapSteps.nginxBandwidthFormat = func() error { record("nginx log format"); return nil }
	bootstrapSteps.nginxServerNamesHash = func(context.Context, platform.Platform, string) error {
		record("nginx name hash")
		return nil
	}
	bootstrapSteps.packageSources = platStep("agent archive")

	t.Cleanup(stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		record(strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}))
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		record("systemctl " + strings.Join(args, " "))
		return platform.CmdResult{}, nil
	})
	exec.RegisterFunc("dpkg-query", func(args []string) (platform.CmdResult, error) {
		pkgs := args[2:]
		record("packages " + strings.Join(pkgs, " "))
		return platform.CmdResult{Stdout: "ii  " + strings.Join(pkgs, "\nii  ") + "\n"}, nil
	})

	require.NoError(t, Bootstrap(context.Background(), platform.NewDebianProvider("debian", "13", exec), cfg, defs,
		"agent-1", recordingQuota{record: record}))
	return calls
}

// What a hosting node does, and in which order, was taken from the agent
// before it knew static nodes; a static node takes a part of the same steps.
func TestStaticBootstrapSkips(t *testing.T) {
	hosting := []string{
		"link protection",
		"mask distro php-fpm",
		"recover host certificate",
		"packages ca-certificates curl gnupg",
		"php archive",
		"rspamd archive",
		"packages " + strings.Join(requiredPackages(nodeConfig("hosting"), nodeRuntimeDefs(t, "hosting"), "debian", "debian-13"), " "),
		"mask distro php-fpm",
		"cgroups",
		"nftables",
		"waf",
		"knot",
		"wp-cli",
		"nsjail",
		"mail config",
		"systemctl enable postfix", "systemctl start postfix",
		"systemctl enable dovecot", "systemctl start dovecot",
		"systemctl enable opendkim", "systemctl start opendkim",
		"systemctl restart opendkim", "systemctl restart postfix", "systemctl reload dovecot",
		"systemctl enable --now redis-server",
		"csm",
		"modprobe quota_v2",
		"quota",
		"nginx log format",
		"nginx name hash",
		"agent archive",
		"systemctl enable nginx", "systemctl start nginx",
		"systemctl enable cron", "systemctl start cron",
		"systemctl enable mariadb", "systemctl start mariadb",
		"systemctl enable postgresql", "systemctl start postgresql",
	}
	static := []string{
		"link protection",
		"packages ca-certificates curl gnupg",
		"packages nftables quota curl restic gnupg nginx logrotate redis-server",
		"cgroups",
		"nftables",
		"waf",
		"systemctl enable --now redis-server",
		"csm",
		"modprobe quota_v2",
		"quota",
		"nginx log format",
		"nginx name hash",
		"agent archive",
		"systemctl enable nginx", "systemctl start nginx",
	}
	dnsOnly := []string{
		"packages ca-certificates curl gnupg",
		"php archive",
		"packages knot knot-dnsutils nftables redis-server",
		"knot",
		"wp-cli",
		"systemctl enable --now redis-server",
		"csm",
		"agent archive",
	}
	for kind, want := range map[string][]string{"hosting": hosting, "static": static, "DNS-only": dnsOnly} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			cfg := nodeConfig(kind)
			cfg.Tenants.SocketDir = filepath.Join(dir, "run")
			cfg.Runtimes.DefinitionsDir = filepath.Join(dir, "runtimes")
			cfg.Runtimes.NsjailProfilesDir = filepath.Join(dir, "nsjail")

			assert.Equal(t, want, recordBootstrap(t, cfg, nodeRuntimeDefs(t, kind)))

			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			var left []string
			for _, entry := range entries {
				left = append(left, entry.Name())
			}
			if kind == "hosting" {
				assert.Equal(t, []string{"nsjail", "run", "runtimes"}, left)
			} else {
				assert.False(t, slices.Contains(left, "nsjail") || slices.Contains(left, "runtimes"), "%v", left)
			}
		})
	}
}

// validateStatic validates a prepared static node on Ubuntu 26.04 after edit
// changed what the host answers.
func validateStatic(t *testing.T, installed []string, edit func(*config.Config, *platform.MockExecutor)) BootstrapValidationReport {
	t.Helper()
	stubPhpanelSigningKey(t, testSigningKey)
	root := t.TempDir()
	writeValidationFile(t, root, keyringPath, "key")
	writeValidationFile(t, root, aptSourceFile, "deb [signed-by=/etc/phpanel/keyring.gpg] https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable main\n")
	writeValidationFile(t, root, protectedHardlinksPath, "1\n")
	writeValidationFile(t, root, protectedSymlinksPath, "1\n")
	writeValidationFile(t, root, linkProtectionConfFile, linkProtectionConf)
	writeWAFValidationFixture(t, root)

	exec := platform.NewMockExecutor()
	registerValidationSuccessCommands(exec, t, installed)
	exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/1.28.3 (Ubuntu)\n"}, nil)
	cfg := nodeConfig("static")
	if edit != nil {
		edit(cfg, exec)
	}
	return ValidateBootstrap(context.Background(), BootstrapValidationOptions{
		Platform:    platform.NewDebianProvider("ubuntu", "26.04", exec),
		Config:      cfg,
		RuntimeDefs: nodeRuntimeDefs(t, "static"),
		Executor:    exec,
		Root:        root,
	})
}

var staticNodePackages = []string{
	"nftables", "quota", "curl", "restic", "gnupg", "nginx", "logrotate", "redis-server",
	"libnginx-mod-http-modsecurity", "modsecurity-crs",
}

// systemctlAnswers makes every unit enabled and active except down, and lists
// running as the active services.
func systemctlAnswers(down string, running ...string) platform.FuncHandler {
	return func(args []string) (platform.CmdResult, error) {
		if args[0] == "list-units" {
			var out strings.Builder
			for _, unit := range running {
				out.WriteString(unit + " loaded active running A service\n")
			}
			return platform.CmdResult{Stdout: out.String()}, nil
		}
		if down != "" && strings.Join(args, " ") == down {
			return platform.CmdResult{ExitCode: 3}, nil
		}
		return platform.CmdResult{}, nil
	}
}

func checkNamed(t *testing.T, report BootstrapValidationReport, name string) BootstrapValidationCheck {
	t.Helper()
	i := slices.IndexFunc(report.Checks, func(c BootstrapValidationCheck) bool { return c.Name == name })
	require.GreaterOrEqual(t, i, 0, "no check %q in %v", name, report.Checks)
	return report.Checks[i]
}

func TestValidateStaticNode(t *testing.T) {
	// Not one of these looks at what a static node leaves out.
	unused := []string{
		"php package source", "php runtime binaries", "distro php-fpm", "nsjail",
		"cron service", "database service", "mail host config", "dns service",
	}

	t.Run("prepared", func(t *testing.T) {
		report := validateStatic(t, staticNodePackages, nil)
		require.True(t, report.OK(), "%v", failedValidationChecks(report))
		seen := map[string]bool{}
		for _, check := range report.Checks {
			assert.False(t, seen[check.Name], "%s is reported twice", check.Name)
			seen[check.Name] = true
			if slices.Contains(unused, check.Name) {
				assert.Equal(t, ValidationStatusSkip, check.Status, check.Name)
				assert.True(t, strings.HasPrefix(check.Detail, "static node: "), check.Detail)
				assert.NotContains(t, check.Detail, "running")
			} else {
				assert.Equal(t, ValidationStatusPass, check.Status, check.Name)
			}
		}
		for _, name := range append(unused, "supported distro", "static sites", "log rotation", "required packages",
			"nginx WAF", "redis service", "quota enforcement", "nftables chain", "kernel link protection") {
			assert.True(t, seen[name], name)
		}
	})

	for _, tc := range []struct {
		name    string
		missing string // package
		edit    func(*config.Config, *platform.MockExecutor)
		fails   []string
		detail  string // in the first of fails
	}{
		{name: "nginx missing", missing: "nginx", edit: func(_ *config.Config, exec *platform.MockExecutor) {
			exec.Register("nginx", platform.CmdResult{}, os.ErrNotExist)
		}, fails: []string{"static sites", "required packages"}, detail: "nginx -v"},
		{name: "nginx too old", edit: func(_ *config.Config, exec *platform.MockExecutor) {
			exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/1.18.0 (Ubuntu)\n"}, nil)
		}, fails: []string{"static sites"}, detail: "nginx 1.18.0 is too old for static sites; 1.21.1 or newer is needed"},
		{name: "quota tools missing", missing: "quota", edit: func(_ *config.Config, exec *platform.MockExecutor) {
			exec.RegisterFunc("quotaon", func([]string) (platform.CmdResult, error) { return platform.CmdResult{}, os.ErrNotExist })
		}, fails: []string{"required packages", "quota enforcement"}, detail: "missing packages: quota"},
		{name: "nothing rotates the logs", edit: func(_ *config.Config, exec *platform.MockExecutor) {
			exec.RegisterFunc("systemctl", systemctlAnswers("is-active logrotate.timer"))
		}, fails: []string{"log rotation"}, detail: "is-active logrotate.timer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installed := slices.DeleteFunc(slices.Clone(staticNodePackages), func(pkg string) bool { return pkg == tc.missing })
			report := validateStatic(t, installed, tc.edit)
			var fails []string
			for _, check := range failedValidationChecks(report) {
				fails = append(fails, check.Name)
			}
			assert.Equal(t, tc.fails, fails)
			assert.Contains(t, checkNamed(t, report, tc.fails[0]).Detail, tc.detail)
		})
	}

	// A hosting node that became a static one keeps what it had: bootstrap
	// uninstalls nothing, so the report names what still runs.
	t.Run("services of an earlier hosting node", func(t *testing.T) {
		report := validateStatic(t, staticNodePackages, func(cfg *config.Config, exec *platform.MockExecutor) {
			cfg.Provisioners.Security.CSM = ""
			exec.RegisterFunc("systemctl", systemctlAnswers("", "nginx.service", "cron.service", "mariadb.service",
				"postgresql@17-main.service", "postfix@-.service", "dovecot.service", "opendkim.service", "rspamd.service",
				"knot.service", "redis-server.service", "php8.4-fpm.service", "ssh.service"))
		})
		assert.True(t, report.OK(), "%v", failedValidationChecks(report))
		for name, running := range map[string]string{
			"distro php-fpm":   "php8.4-fpm.service",
			"cron service":     "cron.service",
			"database service": "mariadb.service, postgresql@17-main.service",
			"mail host config": "postfix@-.service, dovecot.service, opendkim.service, rspamd.service",
			"dns service":      "knot.service",
			"redis service":    "redis-server.service",
		} {
			check := checkNamed(t, report, name)
			assert.Equal(t, ValidationStatusSkip, check.Status, name)
			assert.True(t, strings.HasSuffix(check.Detail,
				"; still running from an earlier setup, the agent does not stop it: "+running), check.Detail)
		}
		for _, check := range report.Checks {
			assert.NotContains(t, check.Detail, "ssh.service")
			assert.NotContains(t, check.Detail, "nginx.service")
		}
	})

	t.Run("services cannot be listed", func(t *testing.T) {
		report := validateStatic(t, staticNodePackages, func(_ *config.Config, exec *platform.MockExecutor) {
			answers := systemctlAnswers("")
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				if args[0] == "list-units" {
					return platform.CmdResult{ExitCode: 1, Stderr: "no bus"}, nil
				}
				return answers(args)
			})
		})
		check := checkNamed(t, report, "database service")
		assert.Equal(t, ValidationStatusSkip, check.Status)
		assert.Contains(t, check.Detail, "no bus")
	})

	// A static node that runs DNS needs Knot enabled and active; the other
	// services stay unchecked.
	for _, down := range []string{"", "is-active knot", "is-enabled knot"} {
		t.Run("with DNS, down: "+down, func(t *testing.T) {
			report := validateStatic(t, append(slices.Clone(staticNodePackages), "knot", "knot-dnsutils"),
				func(cfg *config.Config, exec *platform.MockExecutor) {
					cfg.Provisioners.DNS = "knot"
					exec.RegisterFunc("systemctl", systemctlAnswers(down, "knot.service"))
				})
			check := checkNamed(t, report, "dns service")
			if down == "" {
				require.True(t, report.OK(), "%v", failedValidationChecks(report))
				assert.Equal(t, ValidationStatusPass, check.Status, check.Detail)
				assert.NotContains(t, check.Detail, "static node")
			} else {
				assert.Equal(t, ValidationStatusFail, check.Status)
				assert.Contains(t, check.Detail, down)
				assert.Len(t, failedValidationChecks(report), 1)
			}
			assert.Equal(t, ValidationStatusSkip, checkNamed(t, report, "database service").Status)
		})
	}

	t.Run("another distribution family", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/1.26.3\n"}, nil)
		report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
			Platform: platform.NewRHELProvider("almalinux", "10", exec), Config: nodeConfig("static"), Executor: exec, Root: t.TempDir(),
		})
		check := checkNamed(t, report, "static sites")
		assert.Equal(t, ValidationStatusFail, check.Status)
		assert.Contains(t, check.Detail, "almalinux-10")
		assert.Contains(t, check.Detail, "Debian or Ubuntu")
	})
}

// The checks of other nodes and their order, taken from the validator before
// it knew static nodes.
func TestValidateOtherNodesUnchanged(t *testing.T) {
	want := []string{
		"supported distro", "phpanel package source", "php package source", "required packages", "cron service",
		"nginx WAF", "redis service", "quota enforcement", "nftables chain", "kernel link protection",
		"mail host config", "nsjail", "php runtime binaries", "distro php-fpm", "agent package availability",
	}
	for _, kind := range []string{"hosting", "DNS-only"} {
		exec := platform.NewMockExecutor()
		registerValidationSuccessCommands(exec, t, nil)
		report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
			Platform: platform.NewDebianProvider("debian", "13", exec), Config: nodeConfig(kind),
			RuntimeDefs: nodeRuntimeDefs(t, kind), Executor: exec, Root: t.TempDir(),
		})
		var got []string
		for _, check := range report.Checks {
			got = append(got, check.Name)
			assert.NotContains(t, check.Detail, "static node", kind)
		}
		assert.Equal(t, want, got, kind)
	}
}
