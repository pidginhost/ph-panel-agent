package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestValidateBootstrapUbuntuFullStack(t *testing.T) {
	stubPhpanelSigningKey(t, testSigningKey)
	root := t.TempDir()
	writeValidationFile(t, root, keyringPath, "key")
	writeValidationFile(t, root, aptSourceFile, "deb [signed-by=/etc/phpanel/keyring.gpg] https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable main\n")
	writeValidationFile(t, root, nsjailAptKeyring, "key")
	writeValidationFile(t, root, nsjailAptSource, "deb [signed-by=/etc/apt/keyrings/nsjail.gpg] https://mirrors.pidginhost.com/nsjail/deb resolute main\n")
	writeValidationFile(t, root, "/etc/phpanel/nsjail/php.cfg", "profile")
	writeValidationFile(t, root, postfixIncludeFile, "virtual_mailbox_domains = hash:/etc/phpanel/mail/domains\nvirtual_mailbox_maps = hash:/etc/phpanel/mail/mailboxes\nvirtual_alias_maps = hash:/etc/phpanel/mail/aliases\nsmtpd_milters = inet:127.0.0.1:8891,inet:127.0.0.1:11332\n"+suspensionMainCF)
	writeValidationFile(t, root, dovecotConfFile, "mail_location = maildir:/var/mail/vhosts/%d/%n/Maildir\npassdb {\n}\nuserdb {\n}\n")
	writeValidationFile(t, root, "/etc/opendkim.conf", "Socket inet:8891@localhost\n")
	writeValidationFile(t, root, "/etc/phpanel/mail/domains", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/mailboxes", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/aliases", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/passwd", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/suspended_recipients", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/suspended_transport", "")
	writeValidationFile(t, root, "/etc/phpanel/mail/suspended_logins", "")
	writeValidationFile(t, root, protectedHardlinksPath, "1\n")
	writeValidationFile(t, root, protectedSymlinksPath, "1\n")
	writeValidationFile(t, root, linkProtectionConfFile, linkProtectionConf)
	writeWAFValidationFixture(t, root)

	exec := platform.NewMockExecutor()
	registerValidationSuccessCommands(exec, t, []string{
		"nftables", "quota", "curl", "restic", "gnupg", "cron", "nginx", "logrotate", "knot", "knot-dnsutils",
		"mariadb-server", "mariadb-client", "postgresql", "postgresql-client",
		"postfix", "openssl", "opendkim", "opendkim-tools", "postsrsd",
		"dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd", "dovecot-sieve",
		"rspamd", "redis-server", "php8.4-fpm",
		"libnginx-mod-http-modsecurity", "modsecurity-crs",
	})

	report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
		Platform:    platform.NewDebianProvider("ubuntu", "26.04", exec),
		Config:      validationConfig(),
		RuntimeDefs: validationRuntimeDefs(),
		Executor:    exec,
		Root:        root,
	})

	if !report.OK() {
		t.Fatalf("expected validation to pass, got failures: %#v", failedValidationChecks(report))
	}
	assert.Contains(t, report.Checks, BootstrapValidationCheck{
		Name:   "phpanel package source",
		Status: ValidationStatusPass,
		Detail: "signed PH Panel package source configured",
	})
	// 26.04 installs PHP from its own archive; the PPA has no resolute suite.
	if !hasValidationCheck(report, "php package source", ValidationStatusSkip) {
		t.Fatalf("expected php package source skip, got %#v", report.Checks)
	}
	if !hasValidationCheck(report, "php runtime binaries", ValidationStatusPass) {
		t.Fatalf("expected php runtime binaries pass, got %#v", report.Checks)
	}
	assert.True(t, hasValidationCheck(report, "cron service", ValidationStatusPass))
}

func TestValidateBootstrapReportsMissingPrerequisites(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dpkg-query", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "no packages found"}, nil
	})
	exec.RegisterFunc("test", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("quotaon", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "quota off"}, nil
	})
	exec.RegisterFunc("nft", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "missing table"}, nil
	})
	exec.RegisterFunc("nsjail", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{}, errors.New("nsjail not found")
	})
	exec.RegisterFunc("apt-cache", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0, Stdout: "Candidate: (none)\n"}, nil
	})
	exec.RegisterFunc("systemctl", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 3}, nil
	})

	report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
		Platform:    platform.NewDebianProvider("ubuntu", "26.04", exec),
		Config:      validationConfig(),
		RuntimeDefs: validationRuntimeDefs(),
		Executor:    exec,
		Root:        t.TempDir(),
	})

	if report.OK() {
		t.Fatal("expected missing host prerequisites to fail validation")
	}
	for _, name := range []string{
		"phpanel package source",
		"required packages",
		"cron service",
		"nginx WAF",
		"quota enforcement",
		"nftables chain",
		"kernel link protection",
		"mail host config",
		"nsjail",
		"php runtime binaries",
		"distro php-fpm",
		"agent package availability",
	} {
		if !hasValidationCheck(report, name, ValidationStatusFail) {
			t.Fatalf("expected %q to fail, got %#v", name, report.Checks)
		}
	}
}

func TestValidatePHPPackageSource(t *testing.T) {
	const (
		nobleList  = "deb [signed-by=/etc/apt/keyrings/ondrej-php.gpg] https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble main\n"
		trixieList = "deb [signed-by=/etc/apt/keyrings/ondrej-php.gpg] https://packages.sury.org/php trixie main\n"
	)
	for _, tc := range []struct {
		name   string
		plat   platform.Platform
		files  map[string]string
		status BootstrapValidationStatus
	}{
		{name: "ubuntu 26.04 uses the distro archive", plat: platform.NewDebianProvider("ubuntu", "26.04", nil), status: ValidationStatusSkip},
		{
			name:   "ubuntu 26.04 with a stale PPA list",
			plat:   platform.NewDebianProvider("ubuntu", "26.04", nil),
			files:  map[string]string{phpAptUbuntuList: "deb [signed-by=/etc/apt/keyrings/ondrej-php.gpg] https://ppa.launchpadcontent.net/ondrej/php/ubuntu resolute main\n"},
			status: ValidationStatusFail,
		},
		{
			name:   "ubuntu 24.04 with the PPA",
			plat:   platform.NewDebianProvider("ubuntu", "24.04", nil),
			files:  map[string]string{phpAptKeyring: "key", phpAptUbuntuList: nobleList},
			status: ValidationStatusPass,
		},
		{name: "debian 13 without the archive", plat: platform.NewDebianProvider("debian", "13", nil), status: ValidationStatusFail},
		{
			name:   "debian 13 with the archive",
			plat:   platform.NewDebianProvider("debian", "13", nil),
			files:  map[string]string{phpAptKeyring: "key", phpAptDebianList: trixieList},
			status: ValidationStatusPass,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, body := range tc.files {
				writeValidationFile(t, root, path, body)
			}
			var checks []BootstrapValidationCheck
			validatePHPPackageSource(BootstrapValidationOptions{Platform: tc.plat, Root: root},
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.status, checks[0].Status, checks[0].Detail)
		})
	}
}

// The release matrix judges each PHP version by the source InstallPackages
// uses: a version the distro does not offer is noted, a version it offers
// whose binary is missing fails, and binaries resolve per platform family.
func TestValidatePHPRuntimes(t *testing.T) {
	php85 := phpruntime.VersionDef{
		ID:       "8.5",
		Binary:   "/usr/sbin/php-fpm8.5",
		Binaries: map[string]string{"rhel": "/opt/remi/php85/root/usr/sbin/php-fpm"},
		Packages: map[string][]string{"debian": {"php8.5-fpm"}, "rhel": {"php85-php-fpm"}},
	}
	php84 := phpruntime.VersionDef{
		ID:       "8.4",
		Binary:   "/usr/sbin/php-fpm8.4",
		Packages: map[string][]string{"debian": {"php8.4-fpm"}, "rhel": {"php84-php-fpm"}},
	}
	rhelOnly := phpruntime.VersionDef{
		ID:       "8.2",
		Binary:   "/usr/sbin/php-fpm8.2",
		Packages: map[string][]string{"rhel": {"php82-php-fpm"}},
	}
	operatorBuilt := phpruntime.VersionDef{ID: "8.6", Binary: "/opt/php86/sbin/php-fpm"}

	for _, tc := range []struct {
		name       string
		plat       func(platform.Executor) platform.Platform
		versions   []phpruntime.VersionDef
		installed  []string
		available  []string
		executable []string
		queryErr   error
		queryExit  int
		wantStatus BootstrapValidationStatus
		wantDetail []string
		wantProbed []string
	}{
		{
			name:       "ubuntu 26.04 offers only 8.5",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "26.04", e) },
			versions:   []phpruntime.VersionDef{php85, php84},
			available:  []string{"php8.5-fpm"},
			executable: []string{"/usr/sbin/php-fpm8.5"},
			wantStatus: ValidationStatusPass,
			wantDetail: []string{"not offered on ubuntu-26.04: 8.4"},
			wantProbed: []string{"/usr/sbin/php-fpm8.5"},
		},
		{
			name:       "almalinux uses the Remi binaries",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			versions:   []phpruntime.VersionDef{php85, php84},
			available:  []string{"php85-php-fpm", "php84-php-fpm"},
			executable: []string{"/opt/remi/php85/root/usr/sbin/php-fpm", "/opt/remi/php84/root/usr/sbin/php-fpm"},
			wantStatus: ValidationStatusPass,
			wantProbed: []string{"/opt/remi/php85/root/usr/sbin/php-fpm", "/opt/remi/php84/root/usr/sbin/php-fpm"},
		},
		{
			name:       "an offered version without its binary fails",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) },
			versions:   []phpruntime.VersionDef{php85, php84},
			available:  []string{"php8.5-fpm", "php8.4-fpm"},
			executable: []string{"/usr/sbin/php-fpm8.5"},
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"8.4: /usr/sbin/php-fpm8.4"},
		},
		{
			name:       "a version without packages for the platform is noted",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) },
			versions:   []phpruntime.VersionDef{php85, rhelOnly},
			available:  []string{"php8.5-fpm"},
			executable: []string{"/usr/sbin/php-fpm8.5"},
			wantStatus: ValidationStatusPass,
			wantDetail: []string{"8.2"},
		},
		{
			name:       "an operator binary without packages is expected",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) },
			versions:   []phpruntime.VersionDef{operatorBuilt},
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"8.6: /opt/php86/sbin/php-fpm"},
		},
		{
			name:       "no version installable fails",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "26.04", e) },
			versions:   []phpruntime.VersionDef{php84},
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"8.4"},
		},
		{
			name:       "installed Remi version no longer offered is still checked",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			versions:   []phpruntime.VersionDef{php85},
			installed:  []string{"php85-php-fpm"},
			executable: []string{"/opt/remi/php85/root/usr/sbin/php-fpm"},
			wantStatus: ValidationStatusPass,
			wantProbed: []string{"/opt/remi/php85/root/usr/sbin/php-fpm"},
		},
		{
			name:       "installed version with missing binary fails without querying a source",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			versions:   []phpruntime.VersionDef{php85},
			installed:  []string{"php85-php-fpm"},
			queryErr:   errors.New("repository offline"),
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"missing executable runtimes"},
			wantProbed: []string{"/opt/remi/php85/root/usr/sbin/php-fpm"},
		},
		{
			name:       "repository failure with partial package output fails validation",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			versions:   []phpruntime.VersionDef{php85, php84},
			available:  []string{"php85-php-fpm"},
			queryExit:  1,
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"dnf repoquery: exit 1"},
		},
		{
			name:       "availability query fails",
			plat:       func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) },
			versions:   []phpruntime.VersionDef{php85},
			queryErr:   errors.New("apt-cache missing"),
			wantStatus: ValidationStatusFail,
			wantDetail: []string{"apt-cache missing"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			available := make(map[string]bool)
			for _, pkg := range tc.available {
				available[pkg] = true
			}
			executable := make(map[string]bool)
			for _, path := range tc.executable {
				executable[path] = true
			}
			exec := platform.NewMockExecutor()
			// APT policy includes a candidate; dnf repoquery prints the bare name.
			query := func(policy bool) platform.FuncHandler {
				return func(args []string) (platform.CmdResult, error) {
					var out strings.Builder
					for _, arg := range args {
						if available[arg] {
							if policy {
								out.WriteString(arg + ":\n  Candidate: 1\n")
							} else {
								out.WriteString(arg + "\n")
							}
						}
					}
					return platform.CmdResult{Stdout: out.String(), ExitCode: tc.queryExit}, tc.queryErr
				}
			}
			var dpkgOutput, rpmOutput strings.Builder
			for _, pkg := range tc.installed {
				dpkgOutput.WriteString("ii " + pkg + "\n")
				rpmOutput.WriteString(pkg + "\n")
			}
			exec.Register("dpkg-query", platform.CmdResult{Stdout: dpkgOutput.String(), ExitCode: 1}, nil)
			exec.Register("rpm", platform.CmdResult{Stdout: rpmOutput.String()}, nil)
			exec.RegisterFunc("apt-cache", query(true))
			exec.RegisterFunc("dnf", query(false))
			var probed []string
			exec.RegisterFunc("test", func(args []string) (platform.CmdResult, error) {
				probed = append(probed, args[1])
				if executable[args[1]] {
					return platform.CmdResult{}, nil
				}
				return platform.CmdResult{ExitCode: 1}, nil
			})
			defs := map[string]*phpruntime.Definition{"php": {Name: "php", Versions: tc.versions}}

			var checks []BootstrapValidationCheck
			validatePHPRuntimes(context.Background(), exec, tc.plat(exec), defs,
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})

			require.Len(t, checks, 1)
			assert.Equal(t, "php runtime binaries", checks[0].Name)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			for _, want := range tc.wantDetail {
				assert.Contains(t, checks[0].Detail, want)
			}
			if tc.wantProbed != nil {
				assert.Equal(t, tc.wantProbed, probed)
			}
		})
	}
}

func TestValidateQuotaResolvesOwningFilesystem(t *testing.T) {
	for _, tc := range []struct {
		name         string
		targetResult platform.CmdResult
		targetErr    error
		wantStatus   BootstrapValidationStatus
		wantTarget   string
	}{
		{
			name:         "home directory on root filesystem",
			targetResult: platform.CmdResult{Stdout: "/\n"},
			wantStatus:   ValidationStatusPass,
			wantTarget:   "/",
		},
		{
			name:         "dedicated home mount",
			targetResult: platform.CmdResult{Stdout: "/home\n"},
			wantStatus:   ValidationStatusPass,
			wantTarget:   "/home",
		},
		{
			name:         "target lookup command fails",
			targetResult: platform.CmdResult{ExitCode: 1, Stderr: "findmnt failed"},
			wantStatus:   ValidationStatusFail,
		},
		{
			name:       "target lookup execution fails",
			targetErr:  errors.New("findmnt unavailable"),
			wantStatus: ValidationStatusFail,
		},
		{
			name:         "target lookup is empty",
			targetResult: platform.CmdResult{},
			wantStatus:   ValidationStatusFail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("findmnt", func(args []string) (platform.CmdResult, error) {
				if strings.Contains(strings.Join(args, " "), "FSTYPE") {
					return platform.CmdResult{Stdout: "ext4\n"}, nil
				}
				return tc.targetResult, tc.targetErr
			})
			exec.RegisterFunc("quotaon", func(args []string) (platform.CmdResult, error) {
				// quotaon -p exits 1 while quotas are on.
				target := args[len(args)-1]
				return platform.CmdResult{ExitCode: 1, Stdout: "user quota on " + target + " (/dev/vda1) is on\n"}, nil
			})
			var checks []BootstrapValidationCheck
			validateQuota(context.Background(), exec, validationConfig(),
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})

			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status)
			var quotaonArgs []string
			for _, call := range exec.History() {
				if call.Command == "quotaon" {
					quotaonArgs = call.Args
				}
			}
			if tc.wantTarget == "" {
				assert.Nil(t, quotaonArgs, "an unresolved filesystem must not be probed as the raw home base")
			} else {
				assert.Equal(t, []string{"-p", "-u", "-v", tc.wantTarget}, quotaonArgs)
			}
		})
	}
}

func TestValidateCronHost(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rhel       bool
		system     string
		failAction string
		execErr    error
		wantStatus BootstrapValidationStatus
		wantCalls  []string
	}{
		{name: "debian ready", wantStatus: ValidationStatusPass, wantCalls: []string{"is-enabled cron", "is-active cron"}},
		{name: "rhel ready", rhel: true, wantStatus: ValidationStatusPass, wantCalls: []string{"is-enabled crond", "is-active crond"}},
		{name: "system disabled", system: " NoNe ", wantStatus: ValidationStatusSkip},
		{name: "disabled daemon", failAction: "is-enabled", wantStatus: ValidationStatusFail, wantCalls: []string{"is-enabled cron"}},
		{name: "inactive daemon", failAction: "is-active", wantStatus: ValidationStatusFail, wantCalls: []string{"is-enabled cron", "is-active cron"}},
		{name: "probe unavailable", failAction: "is-enabled", execErr: errors.New("systemctl unavailable"), wantStatus: ValidationStatusFail, wantCalls: []string{"is-enabled cron"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			var calls []string
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				calls = append(calls, strings.Join(args, " "))
				if args[0] == tc.failAction {
					return platform.CmdResult{ExitCode: 1, Stderr: "unit unavailable"}, tc.execErr
				}
				return platform.CmdResult{}, nil
			})
			var plat platform.Platform = platform.NewDebianProvider("debian", "13", exec)
			if tc.rhel {
				plat = platform.NewRHELProvider("almalinux", "10", exec)
			}
			cfg := &config.Config{}
			cfg.Provisioners.System = tc.system
			var checks []BootstrapValidationCheck
			validateCronHost(context.Background(), plat, exec, cfg, func(name string, status BootstrapValidationStatus, detail string) {
				checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})
			require.Len(t, checks, 1)
			assert.Equal(t, "cron service", checks[0].Name)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			assert.Equal(t, tc.wantCalls, calls)
		})
	}
}

func TestValidateRequiredPackagesSkipsUnofferedRuntimeVersions(t *testing.T) {
	// Ubuntu 26.04: PHP 8.5 installed from the distro archive, 8.3 offered by
	// no configured source. Only a missing host package fails the check.
	defs := map[string]*phpruntime.Definition{"php": {Name: "php", Versions: []phpruntime.VersionDef{
		{ID: "8.5", Binary: "/usr/sbin/php-fpm8.5", Packages: map[string][]string{"debian": {"php8.5-fpm"}}},
		{ID: "8.3", Binary: "/usr/sbin/php-fpm8.3", Packages: map[string][]string{"debian": {"php8.3-fpm"}}},
	}}}
	cfg := &config.Config{Provisioners: config.ProvisionersConfig{System: "none", Web: "nginx"}}
	for _, tc := range []struct {
		name       string
		installed  []string
		wantStatus BootstrapValidationStatus
		wantDetail string
	}{
		{name: "offered versions installed", installed: []string{"nginx", "logrotate", "php8.5-fpm"}, wantStatus: ValidationStatusPass},
		{name: "offered version missing", installed: []string{"nginx", "logrotate"}, wantStatus: ValidationStatusFail, wantDetail: "php8.5-fpm"},
		{name: "host package missing", installed: []string{"nginx", "php8.5-fpm"}, wantStatus: ValidationStatusFail, wantDetail: "logrotate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installed := map[string]bool{}
			for _, pkg := range tc.installed {
				installed[pkg] = true
			}
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("dpkg-query", func(args []string) (platform.CmdResult, error) {
				var out strings.Builder
				for _, arg := range args {
					if installed[arg] {
						out.WriteString("ii " + arg + "\n")
					}
				}
				return platform.CmdResult{Stdout: out.String()}, nil
			})
			exec.RegisterFunc("apt-cache", func(args []string) (platform.CmdResult, error) {
				var out strings.Builder
				for _, pkg := range args[1:] {
					candidate := "(none)"
					if pkg != "php8.3-fpm" {
						candidate = "1"
					}
					out.WriteString(pkg + ":\n  Installed: (none)\n  Candidate: " + candidate + "\n")
				}
				return platform.CmdResult{Stdout: out.String()}, nil
			})
			var checks []BootstrapValidationCheck
			validateRequiredPackages(context.Background(), BootstrapValidationOptions{
				Platform:    platform.NewDebianProvider("ubuntu", "26.04", exec),
				RuntimeDefs: defs,
			}, exec, cfg, func(name string, status BootstrapValidationStatus, detail string) {
				checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			assert.NotContains(t, checks[0].Detail, "php8.3")
			if tc.wantDetail != "" {
				assert.Contains(t, checks[0].Detail, tc.wantDetail)
			}
		})
	}
}

func TestValidateRequiredPackagesKeepsNonPHPRuntimes(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, tc := range []struct {
			name       string
			runtime    string
			packages   []string
			installed  []string
			available  []string
			wantStatus BootstrapValidationStatus
			wantDetail string
		}{
			{
				name: "unavailable node", runtime: "node", packages: []string{"nodejs"},
				wantStatus: ValidationStatusFail, wantDetail: "missing packages: nodejs",
			},
			{
				name: "partially offered python", runtime: "python",
				packages:  []string{"python3", "python3-pip", "python3-gunicorn"},
				installed: []string{"python3"}, available: []string{"python3-pip"},
				wantStatus: ValidationStatusFail, wantDetail: "missing packages: python3-gunicorn, python3-pip",
			},
			{
				name: "offered node missing", runtime: "node", packages: []string{"nodejs"},
				available:  []string{"nodejs"},
				wantStatus: ValidationStatusFail, wantDetail: "missing packages: nodejs",
			},
			{
				name: "installed node without a source", runtime: "node", packages: []string{"nodejs"},
				installed:  []string{"nodejs"},
				wantStatus: ValidationStatusPass, wantDetail: "4 package prerequisites installed",
			},
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				plat := validationPlatform(family, exec)
				installed := append([]string{"nginx", "logrotate", "php-fpm"}, tc.installed...)
				var dpkgOutput strings.Builder
				for _, pkg := range installed {
					dpkgOutput.WriteString("ii " + pkg + "\n")
				}
				exec.Register("dpkg-query", platform.CmdResult{Stdout: dpkgOutput.String(), ExitCode: 1}, nil)
				exec.RegisterFunc("rpm", func(args []string) (platform.CmdResult, error) {
					if args[0] == "-qa" {
						return platform.CmdResult{Stdout: strings.Join(installed, "\n")}, nil
					}
					for _, pkg := range installed {
						if args[len(args)-1] == pkg {
							return platform.CmdResult{}, nil
						}
					}
					return platform.CmdResult{ExitCode: 1}, nil
				})
				var policy strings.Builder
				for _, pkg := range tc.available {
					policy.WriteString(pkg + ":\n  Candidate: 1\n")
				}
				exec.Register("apt-cache", platform.CmdResult{Stdout: policy.String()}, nil)
				exec.Register("dnf", platform.CmdResult{Stdout: strings.Join(tc.available, "\n")}, nil)
				defs := map[string]*phpruntime.Definition{
					"php": {Name: "php", Versions: []phpruntime.VersionDef{
						{ID: "8.5", Packages: map[string][]string{family: {"php-fpm"}}},
					}},
					tc.runtime: {Name: tc.runtime, Versions: []phpruntime.VersionDef{
						{ID: "current", Packages: map[string][]string{plat.String(): tc.packages}},
						{ID: "other distro", Packages: map[string][]string{"unsupported-1": {"other-runtime"}}},
					}},
				}
				cfg := &config.Config{Provisioners: config.ProvisionersConfig{System: "none", Web: "nginx"}}
				var checks []BootstrapValidationCheck
				validateRequiredPackages(context.Background(), BootstrapValidationOptions{
					Platform: plat, RuntimeDefs: defs,
				}, exec, cfg, func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
				require.Len(t, checks, 1)
				assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
				assert.Equal(t, tc.wantDetail, checks[0].Detail)
			})
		}
	}
}

func TestValidateMailHostAcceptsBothDovecotSyntaxes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		dovecot    string
		wantStatus BootstrapValidationStatus
	}{
		{name: "dovecot 2.3 snippet", dovecot: dovecotSnippetV23, wantStatus: ValidationStatusPass},
		{name: "dovecot 2.4 snippet", dovecot: dovecotSnippetV24, wantStatus: ValidationStatusPass},
		{name: "no mail store", dovecot: "passdb phpanel {\n}\nuserdb phpanel {\n}\n", wantStatus: ValidationStatusFail},
		{name: "2.4 driver without path", dovecot: "mail_driver = maildir\npassdb phpanel {\n}\nuserdb phpanel {\n}\n", wantStatus: ValidationStatusFail},
		{name: "2.4 commented path", dovecot: strings.Replace(dovecotSnippetV24, "\nmail_path =", "\n# mail_path =", 1), wantStatus: ValidationStatusFail},
		{name: "2.4 empty path", dovecot: strings.Replace(dovecotSnippetV24, "mail_path = %{home}/Maildir", "mail_path = # unset", 1), wantStatus: ValidationStatusFail},
		{name: "2.4 quoted empty path", dovecot: strings.Replace(dovecotSnippetV24, "mail_path = %{home}/Maildir", "mail_path = \"\" # unset", 1), wantStatus: ValidationStatusFail},
		{name: "2.4 cleared path", dovecot: dovecotSnippetV24 + "\nmail_path =\n", wantStatus: ValidationStatusFail},
		{name: "2.4 commented driver", dovecot: strings.Replace(dovecotSnippetV24, "\nmail_driver =", "\n# mail_driver =", 1), wantStatus: ValidationStatusFail},
		{name: "2.3 commented location", dovecot: strings.Replace(dovecotSnippetV23, "\nmail_location =", "\n# mail_location =", 1), wantStatus: ValidationStatusFail},
		{name: "2.3 empty location", dovecot: strings.Replace(dovecotSnippetV23, "mail_location = maildir:~/Maildir", "mail_location =", 1), wantStatus: ValidationStatusFail},
		{name: "2.4 quoted path", dovecot: strings.Replace(dovecotSnippetV24, "mail_path = %{home}/Maildir", "mail_path = \"%{home}/Maildir\" # store", 1), wantStatus: ValidationStatusPass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMailHostFixture(t, root, "virtual_mailbox_domains = x\nvirtual_mailbox_maps = x\nvirtual_alias_maps = x\n"+suspensionMainCF)
			writeValidationFile(t, root, dovecotConfFile, tc.dovecot)
			exec := platform.NewMockExecutor()
			exec.Register("systemctl", platform.CmdResult{}, nil)
			var checks []BootstrapValidationCheck
			validateMailHost(context.Background(), BootstrapValidationOptions{Root: root}, exec, validationConfig(),
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
		})
	}
}

func TestValidateQuotaReadsPrintedState(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	for _, tc := range []struct {
		name       string
		result     platform.CmdResult
		err        error
		wantStatus BootstrapValidationStatus
	}{
		{
			// Real quotaon: state on stdout, exit 1 while on, tmpfs noise on stderr.
			name: "quotas on",
			result: platform.CmdResult{ExitCode: 1, Stdout: "user quota on / (/dev/vda1) is on\n",
				Stderr: "quotaon: Cannot stat() mounted device tmpfs: No such file or directory\n"},
			wantStatus: ValidationStatusPass,
		},
		{
			name:       "quotas enforced",
			result:     platform.CmdResult{ExitCode: 1, Stdout: "user quota on / (/dev/vda1) is on (enforced)\n"},
			wantStatus: ValidationStatusPass,
		},
		{
			name:       "accounting without enforcement",
			result:     platform.CmdResult{ExitCode: 1, Stdout: "user quota on / (/dev/vda1) is on (accounting)\n"},
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "quotas off",
			result:     platform.CmdResult{Stdout: "user quota on / (/dev/vda1) is off\n"},
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "another filesystem on",
			result:     platform.CmdResult{ExitCode: 1, Stdout: "user quota on /srv (/dev/vdb1) is on\n"},
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "no state printed",
			result:     platform.CmdResult{ExitCode: 1, Stderr: "quotaon: Quota format not supported in kernel.\n"},
			wantStatus: ValidationStatusFail,
		},
		{
			name:       "command fails to run",
			err:        errors.New("quotaon not found"),
			wantStatus: ValidationStatusFail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("findmnt", func(args []string) (platform.CmdResult, error) {
				if strings.Contains(strings.Join(args, " "), "FSTYPE") {
					return platform.CmdResult{Stdout: "ext4\n"}, nil
				}
				return platform.CmdResult{Stdout: "/\n"}, nil
			})
			exec.RegisterFunc("quotaon", func(_ []string) (platform.CmdResult, error) {
				return tc.result, tc.err
			})
			var checks []BootstrapValidationCheck
			validateQuota(context.Background(), exec, validationConfig(),
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			if tc.wantStatus == ValidationStatusFail {
				assert.NotEmpty(t, checks[0].Detail)
			}
			calls := exec.History()
			probe := calls[len(calls)-1]
			assert.Equal(t, "quotaon", probe.Command)
			assert.Equal(t, []string{"-p", "-u", "-v", "/"}, probe.Args)
			require.NotEmpty(t, probe.Env, "quotaon output must use an explicit locale")
			assert.Equal(t, "LC_ALL=C", probe.Env[len(probe.Env)-1])
		})
	}
}

func TestValidateQuotaRejectsCanceledProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("findmnt", func(args []string) (platform.CmdResult, error) {
		if args[1] == "FSTYPE" {
			return platform.CmdResult{Stdout: "ext4\n"}, nil
		}
		return platform.CmdResult{Stdout: "/\n"}, nil
	})
	exec.RegisterFunc("quotaon", func(_ []string) (platform.CmdResult, error) {
		cancel()
		return platform.CmdResult{ExitCode: -1, Stdout: "user quota on / (/dev/vda1) is on\n"}, nil
	})
	var checks []BootstrapValidationCheck
	validateQuota(ctx, exec, validationConfig(), func(name string, status BootstrapValidationStatus, detail string) {
		checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
	})
	require.Len(t, checks, 1)
	assert.Equal(t, ValidationStatusFail, checks[0].Status)
	assert.Contains(t, checks[0].Detail, context.Canceled.Error())
}

func TestRequiredPackagesUsesRHELNames(t *testing.T) {
	got := requiredPackages(validationConfig(), validationRuntimeDefs(), "rhel", "almalinux-10")

	for _, want := range []string{
		"gnupg2",
		"cronie",
		"restic",
		"knot-utils",
		"mariadb",
		"postgresql-server",
		"dovecot",
		"dovecot-pigeonhole",
		"valkey",
		"php84-php-fpm",
	} {
		if !stringSliceContains(got, want) {
			t.Fatalf("expected RHEL package %q in %v", want, got)
		}
	}
	for _, wrong := range []string{
		"gnupg",
		"cron",
		"knot-dnsutils",
		"mariadb-client",
		"postgresql-client",
		"dovecot-imapd",
		"redis-server",
		// postsrsd is a Debian-family package; RHEL nodes run without SRS.
		"postsrsd",
	} {
		if stringSliceContains(got, wrong) {
			t.Fatalf("did not expect Debian package %q in RHEL package set %v", wrong, got)
		}
	}
}

func TestRequiredPackagesSelectsExactRuntimeDistro(t *testing.T) {
	defs := map[string]*phpruntime.Definition{
		"python": {
			Name: "python",
			Versions: []phpruntime.VersionDef{
				{
					ID: "3.14",
					Packages: map[string][]string{
						"debian":       {"family-python"},
						"ubuntu-26.04": {"python3.14", "python3-gunicorn"},
					},
				},
			},
		},
	}
	cfg := &config.Config{Provisioners: config.ProvisionersConfig{System: "none"}}

	got := requiredPackages(cfg, defs, "debian", "ubuntu-26.04")
	assert.ElementsMatch(t, []string{"python3.14", "python3-gunicorn"}, got)
}

func TestRequiredPackagesIncludesUbuntu2404Python(t *testing.T) {
	defs, err := phpruntime.BuiltinDefinitions()
	require.NoError(t, err)
	cfg := &config.Config{Provisioners: config.ProvisionersConfig{System: "none"}}

	got := requiredPackages(cfg, map[string]*phpruntime.Definition{"python": defs["python"]}, "debian", "ubuntu-24.04")

	assert.ElementsMatch(t, []string{"python3.12", "python3.12-venv", "python3-pip", "python3-gunicorn"}, got)
}

// A DNS-only node can join the DNS cluster, whose 853 enforcement check
// reads the live ruleset with nft.
func TestRequiredPackagesIncludesNftablesForKnot(t *testing.T) {
	for _, tt := range []struct{ distroID, platformName string }{
		{"debian", "debian-13"},
		{"debian", "ubuntu-26.04"},
		{"rhel", "almalinux-10"},
	} {
		t.Run(tt.platformName, func(t *testing.T) {
			got := requiredPackages(&config.Config{Provisioners: config.ProvisionersConfig{
				System: "none",
				DNS:    "knot",
			}}, nil, tt.distroID, tt.platformName)
			assert.Contains(t, got, "nftables")
		})
	}
}

func TestRequiredPackagesIncludesLogrotateWithNginx(t *testing.T) {
	tests := []struct {
		name         string
		distroID     string
		platformName string
	}{
		{name: "debian", distroID: "debian", platformName: "debian-13"},
		{name: "rhel", distroID: "rhel", platformName: "almalinux-10"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := requiredPackages(&config.Config{Provisioners: config.ProvisionersConfig{
				System: "none",
				Web:    "nginx",
			}}, nil, tt.distroID, tt.platformName)

			require.Len(t, got, 2)
			assert.ElementsMatch(t, []string{"nginx", "logrotate"}, got)
		})
	}
}

func TestValidateWAFHost(t *testing.T) {
	tests := []struct {
		name       string
		platformID string
		waf        string
		prepare    func(*testing.T, string, *platform.MockExecutor)
		want       BootstrapValidationStatus
	}{
		{
			name:       "debian ready",
			platformID: "debian",
			prepare: func(t *testing.T, root string, exec *platform.MockExecutor) {
				writeWAFValidationFixture(t, root)
				registerInstalledWAFPackages(exec, true)
			},
			want: ValidationStatusPass,
		},
		{
			name:       "missing package",
			platformID: "debian",
			prepare: func(t *testing.T, root string, exec *platform.MockExecutor) {
				writeWAFValidationFixture(t, root)
				registerInstalledWAFPackages(exec, false)
			},
			want: ValidationStatusFail,
		},
		{
			name:       "missing managed file",
			platformID: "debian",
			prepare: func(t *testing.T, root string, exec *platform.MockExecutor) {
				writeWAFValidationFixture(t, root)
				require.NoError(t, os.Remove(filepath.Join(root, strings.TrimPrefix(filepath.Join(WAFModsecDir, "crs.conf"), "/"))))
				registerInstalledWAFPackages(exec, true)
			},
			want: ValidationStatusFail,
		},
		{
			name:       "stale readiness marker",
			platformID: "debian",
			prepare: func(t *testing.T, root string, exec *platform.MockExecutor) {
				writeWAFValidationFixture(t, root)
				writeValidationFile(t, root, filepath.Join(WAFModsecDir, wafReadyMarker), "unknown\n")
				registerInstalledWAFPackages(exec, true)
			},
			want: ValidationStatusFail,
		},
		{name: "disabled", platformID: "debian", waf: " OFF ", want: ValidationStatusSkip},
		{
			name:       "disabled with stale readiness",
			platformID: "debian",
			waf:        "off",
			prepare: func(t *testing.T, root string, _ *platform.MockExecutor) {
				writeValidationFile(t, root, filepath.Join(WAFModsecDir, wafReadyMarker), wafReadyMarkerContent)
			},
			want: ValidationStatusFail,
		},
		{name: "unsupported platform", platformID: "rhel", want: ValidationStatusSkip},
		{
			name:       "unsupported platform with stale readiness",
			platformID: "rhel",
			prepare: func(t *testing.T, root string, _ *platform.MockExecutor) {
				writeValidationFile(t, root, filepath.Join(WAFModsecDir, wafReadyMarker), wafReadyMarkerContent)
			},
			want: ValidationStatusFail,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			exec := platform.NewMockExecutor()
			if tt.prepare != nil {
				tt.prepare(t, root, exec)
			}
			cfg := &config.Config{Provisioners: config.ProvisionersConfig{
				Web:      "nginx",
				Security: config.SecurityProvisionerConfig{WAF: tt.waf},
			}}
			var checks []BootstrapValidationCheck

			validateWAFHost(context.Background(), BootstrapValidationOptions{
				Platform: validationPlatform(tt.platformID, exec),
				Config:   cfg,
				Executor: exec,
				Root:     root,
			}, exec, cfg, func(name string, status BootstrapValidationStatus, detail string) {
				checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})

			require.Len(t, checks, 1)
			assert.Equal(t, "nginx WAF", checks[0].Name)
			assert.Equal(t, tt.want, checks[0].Status, checks[0].Detail)
		})
	}
}

func TestRequiredPackagesSelectsRedisForEnabledConsumers(t *testing.T) {
	tests := []struct {
		name         string
		distroID     string
		platformName string
		smtp         string
		spam         string
		csm          string
		want         []string
		notWant      []string
	}{
		{
			name:         "debian csm",
			distroID:     "debian",
			platformName: "debian-13",
			csm:          "csm",
			want:         []string{"redis-server"},
			notWant:      []string{"rspamd", "valkey"},
		},
		{
			name:         "rhel csm",
			distroID:     "rhel",
			platformName: "almalinux-10",
			csm:          " CSM ",
			want:         []string{"valkey"},
			notWant:      []string{"rspamd", "redis-server"},
		},
		{
			name:         "normalized rspamd",
			distroID:     "debian",
			platformName: "ubuntu-26.04",
			spam:         " RSPAMD ",
			want:         []string{"rspamd", "redis-server"},
			notWant:      []string{"valkey"},
		},
		{
			name:         "normalized csm disabled",
			distroID:     "debian",
			platformName: "debian-13",
			csm:          " NONE ",
			notWant:      []string{"rspamd", "redis-server", "valkey"},
		},
		{
			name:         "both disabled",
			distroID:     "debian",
			platformName: "debian-13",
			notWant:      []string{"rspamd", "redis-server", "valkey"},
		},
		{
			name:         "mail without spam filtering signs with rspamd",
			distroID:     "debian",
			platformName: "debian-13",
			smtp:         "postfix",
			want:         []string{"rspamd"},
			notWant:      []string{"redis-server", "valkey"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Provisioners: config.ProvisionersConfig{
				System:   "none",
				Mail:     config.MailProvisionerConfig{SMTP: tt.smtp, Spam: tt.spam},
				Security: config.SecurityProvisionerConfig{CSM: tt.csm},
			}}

			got := requiredPackages(cfg, nil, tt.distroID, tt.platformName)
			for _, want := range tt.want {
				assert.Contains(t, got, want)
			}
			for _, notWant := range tt.notWant {
				assert.NotContains(t, got, notWant)
			}
		})
	}
}

func TestValidateRedisHostChecksDistroService(t *testing.T) {
	tests := []struct {
		name       string
		platform   platform.Platform
		cfg        *config.Config
		active     bool
		wantStatus BootstrapValidationStatus
		wantUnit   string
		wantCalls  int
	}{
		{
			name:       "debian rspamd active",
			platform:   platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()),
			cfg:        redisValidationConfig("rspamd", ""),
			active:     true,
			wantStatus: ValidationStatusPass,
			wantUnit:   "redis-server",
			wantCalls:  2,
		},
		{
			name:       "rhel csm inactive",
			platform:   platform.NewRHELProvider("almalinux", "10", platform.NewMockExecutor()),
			cfg:        redisValidationConfig("", "csm"),
			wantStatus: ValidationStatusFail,
			wantUnit:   "valkey",
			wantCalls:  2,
		},
		{
			name:       "normalized disabled",
			platform:   platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()),
			cfg:        redisValidationConfig("", " NONE "),
			wantStatus: ValidationStatusSkip,
			wantCalls:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				require.Len(t, args, 2)
				assert.Equal(t, tt.wantUnit, args[1])
				if args[0] == "is-active" && !tt.active {
					return platform.CmdResult{ExitCode: 3, Stderr: "inactive"}, nil
				}
				return platform.CmdResult{}, nil
			})
			var checks []BootstrapValidationCheck

			validateRedisHost(context.Background(), tt.platform, exec, tt.cfg,
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})

			require.Len(t, checks, 1)
			assert.Equal(t, "redis service", checks[0].Name)
			assert.Equal(t, tt.wantStatus, checks[0].Status)
			assert.Len(t, exec.History(), tt.wantCalls)
		})
	}
}

func redisValidationConfig(spam, csm string) *config.Config {
	return &config.Config{Provisioners: config.ProvisionersConfig{
		Mail:     config.MailProvisionerConfig{Spam: spam},
		Security: config.SecurityProvisionerConfig{CSM: csm},
	}}
}

func validationConfig() *config.Config {
	return &config.Config{
		Provisioners: config.ProvisionersConfig{
			System: "linux",
			Web:    "nginx",
			DNS:    "knot",
			DB:     []string{"mariadb", "postgresql"},
			Mail: config.MailProvisionerConfig{
				SMTP: "postfix",
				IMAP: "dovecot",
				Spam: "rspamd",
			},
		},
		Tenants: config.TenantsConfig{
			HomeBase: "/home",
		},
		Runtimes: config.RuntimesConfig{
			NsjailProfilesDir: "/etc/phpanel/nsjail",
		},
	}
}

func validationRuntimeDefs() map[string]*phpruntime.Definition {
	return map[string]*phpruntime.Definition{
		"php": {
			Name: "php",
			Versions: []phpruntime.VersionDef{
				{
					ID:       "8.4",
					Binary:   "/usr/sbin/php-fpm8.4",
					Packages: map[string][]string{"debian": {"php8.4-fpm"}, "rhel": {"php84-php-fpm"}},
				},
			},
		},
	}
}

func validationPlatform(id string, exec platform.Executor) platform.Platform {
	if id == "rhel" {
		return platform.NewRHELProvider("almalinux", "10", exec)
	}
	return platform.NewDebianProvider("debian", "13", exec)
}

func writeWAFValidationFixture(t *testing.T, root string) {
	t.Helper()
	for _, path := range append(debianWAFHostLayout.requiredFiles(),
		filepath.Join(WAFModsecDir, "modsecurity.conf"),
		filepath.Join(WAFModsecDir, "crs.conf"),
		filepath.Join(WAFModsecDir, "csm-pack.conf"),
	) {
		writeValidationFile(t, root, path, "present\n")
	}
	writeValidationFile(t, root, filepath.Join(WAFModsecDir, wafReadyMarker), wafReadyMarkerContent)
}

func registerInstalledWAFPackages(exec *platform.MockExecutor, installed bool) {
	exec.RegisterFunc("dpkg-query", func(args []string) (platform.CmdResult, error) {
		if !installed {
			return platform.CmdResult{ExitCode: 1}, nil
		}
		var out strings.Builder
		for _, arg := range args {
			if stringSliceContains(wafDebianPackages, arg) {
				fmt.Fprintf(&out, "ii %s\n", arg)
			}
		}
		return platform.CmdResult{Stdout: out.String()}, nil
	})
}

func registerValidationSuccessCommands(exec *platform.MockExecutor, t *testing.T, installedPackages []string) {
	t.Helper()
	installed := make(map[string]bool, len(installedPackages))
	for _, pkg := range installedPackages {
		installed[pkg] = true
	}
	exec.RegisterFunc("dpkg-query", func(args []string) (platform.CmdResult, error) {
		var out strings.Builder
		for _, arg := range args {
			if strings.HasPrefix(arg, "-") || strings.Contains(arg, "${") {
				continue
			}
			if installed[arg] {
				out.WriteString("ii ")
				out.WriteString(arg)
				out.WriteByte('\n')
			}
		}
		return platform.CmdResult{Stdout: out.String()}, nil
	})
	exec.RegisterFunc("test", func(args []string) (platform.CmdResult, error) {
		if len(args) == 2 && args[0] == "-x" && args[1] == "/usr/sbin/php-fpm8.4" {
			return platform.CmdResult{}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("findmnt", func(args []string) (platform.CmdResult, error) {
		switch {
		case strings.Contains(strings.Join(args, " "), "FSTYPE"):
			return platform.CmdResult{Stdout: "ext4\n"}, nil
		case strings.Contains(strings.Join(args, " "), "TARGET"):
			return platform.CmdResult{Stdout: "/\n"}, nil
		default:
			return platform.CmdResult{ExitCode: 1}, nil
		}
	})
	exec.RegisterFunc("quotaon", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stdout: "user quota on / (/dev/root) is on\n"}, nil
	})
	exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
		if strings.Join(args, " ") == "-j list tables inet" {
			return platform.CmdResult{Stdout: nftActiveTenantTable}, nil
		}
		if strings.Join(args, " ") == "list chain inet phpanel input" {
			return platform.CmdResult{Stdout: nftInputChainWithListenerRule}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("nsjail", func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "--help" {
			return platform.CmdResult{Stdout: "Usage: nsjail\n"}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("apt-cache", func(args []string) (platform.CmdResult, error) {
		if strings.Join(args, " ") == "policy phpanel-agent" {
			return platform.CmdResult{Stdout: "Candidate: 0.1.0\n"}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		if len(args) == 2 && (args[0] == "is-active" || args[0] == "is-enabled") {
			return platform.CmdResult{Stdout: "active\n"}, nil
		}
		if len(args) > 0 && args[0] == "list-units" {
			return platform.CmdResult{Stdout: "nginx.service loaded active running nginx\n"}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
}

func writeValidationFile(t *testing.T, root, path, body string) {
	t.Helper()
	dst := filepath.Join(root, strings.TrimPrefix(path, "/"))
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
}

func failedValidationChecks(report BootstrapValidationReport) []BootstrapValidationCheck {
	var failed []BootstrapValidationCheck
	for _, check := range report.Checks {
		if check.Status == ValidationStatusFail {
			failed = append(failed, check)
		}
	}
	return failed
}

func hasValidationCheck(report BootstrapValidationReport, name string, status BootstrapValidationStatus) bool {
	for _, check := range report.Checks {
		if check.Name == name && check.Status == status {
			return true
		}
	}
	return false
}

func stringSliceContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestValidateSupportedDistroMatchesReleaseMatrix(t *testing.T) {
	exec := platform.NewMockExecutor()
	cases := []struct {
		name string
		plat platform.Platform
		want BootstrapValidationStatus
	}{
		{name: "ubuntu 26.04 prod target passes", plat: platform.NewDebianProvider("ubuntu", "26.04", exec), want: ValidationStatusPass},
		{name: "debian 13 passes", plat: platform.NewDebianProvider("debian", "13", exec), want: ValidationStatusPass},
		{name: "debian 13.0 passes", plat: platform.NewDebianProvider("debian", "13.0", exec), want: ValidationStatusPass},
		{name: "ubuntu 24.04 passes", plat: platform.NewDebianProvider("ubuntu", "24.04", exec), want: ValidationStatusPass},
		{name: "almalinux 10 deferred", plat: platform.NewRHELProvider("almalinux", "10", exec), want: ValidationStatusFail},
		{name: "alma 10 deferred", plat: platform.NewRHELProvider("alma", "10", exec), want: ValidationStatusFail},
		{name: "ubuntu 22.04 fails", plat: platform.NewDebianProvider("ubuntu", "22.04", exec), want: ValidationStatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var checks []BootstrapValidationCheck
			validateSupportedDistro(tc.plat, func(name string, status BootstrapValidationStatus, detail string) {
				checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})
			require.Len(t, checks, 1)
			assert.Equal(t, "supported distro", checks[0].Name)
			assert.Equal(t, tc.want, checks[0].Status, "detail: %s", checks[0].Detail)
		})
	}
}

// nftInputChainWithListenerRule is `nft list chain inet phpanel input` on a
// bootstrapped node.
const nftInputChainWithListenerRule = `table inet phpanel {
	chain input {
		type filter hook input priority filter; policy accept;
		socket cgroupv2 level 1 "phpanel" ct state new counter packets 3 bytes 180 drop comment "phpanel-tenant-listeners"
	}
}
`

const nftActiveTenantTable = `{"nftables":[{"table":{"family":"inet","name":"phpanel"}}]}`

// The input chain existing is not enough: the per-uid rule older agents
// put there never matched, and a rule whose cgroup was removed lists its
// stale id. Only the live listener rule passes.
func TestValidateNftablesRequiresTenantListenerRule(t *testing.T) {
	for _, tc := range []struct {
		name    string
		listing string
		want    BootstrapValidationStatus
	}{
		{name: "listener rule", listing: nftInputChainWithListenerRule, want: ValidationStatusPass},
		{name: "empty chain", listing: "table inet phpanel {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n", want: ValidationStatusFail},
		{name: "legacy per-uid rule", listing: "\t\tmeta skuid 1001 ct state new drop comment \"phpanel-uid-1001\"\n", want: ValidationStatusFail},
		{name: "stale cgroup id", listing: strings.Replace(nftInputChainWithListenerRule, `"phpanel" ct`, "12408 ct", 1), want: ValidationStatusFail},
		{name: "rule without drop", listing: strings.Replace(nftInputChainWithListenerRule, " drop ", " accept ", 1), want: ValidationStatusFail},
		{name: "numeric priority", listing: strings.Replace(nftInputChainWithListenerRule, "priority filter;", "priority 0;", 1), want: ValidationStatusPass},
		{name: "regular chain", listing: strings.Replace(nftInputChainWithListenerRule, "type filter hook input priority filter; policy accept;", "", 1), want: ValidationStatusFail},
		{name: "wrong hook", listing: strings.Replace(nftInputChainWithListenerRule, "hook input", "hook output", 1), want: ValidationStatusFail},
		{name: "dormant table", listing: strings.Replace(nftInputChainWithListenerRule, "table inet phpanel {", "table inet phpanel {\n\tflags dormant;", 1), want: ValidationStatusFail},
		{name: "earlier accept", listing: strings.Replace(nftInputChainWithListenerRule, "\t\tsocket", "\t\taccept\n\t\tsocket", 1), want: ValidationStatusFail},
		{name: "earlier return", listing: strings.Replace(nftInputChainWithListenerRule, "\t\tsocket", "\t\treturn\n\t\tsocket", 1), want: ValidationStatusFail},
		{name: "restricted source", listing: strings.Replace(nftInputChainWithListenerRule, "socket cgroupv2", "ip saddr 192.0.2.1 socket cgroupv2", 1), want: ValidationStatusFail},
		{name: "restricted port", listing: strings.Replace(nftInputChainWithListenerRule, "counter packets", "tcp dport 80 counter packets", 1), want: ValidationStatusFail},
		{name: "negated cgroup", listing: strings.Replace(nftInputChainWithListenerRule, `level 1 "phpanel"`, `level 1 != "phpanel"`, 1), want: ValidationStatusFail},
		{name: "different cgroup level", listing: strings.Replace(nftInputChainWithListenerRule, "level 1", "level 2", 1), want: ValidationStatusFail},
		{name: "different cgroup", listing: strings.Replace(nftInputChainWithListenerRule, `"phpanel" ct`, `"other" ct`, 1), want: ValidationStatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
				if strings.Join(args, " ") == "-j list tables inet" {
					return platform.CmdResult{Stdout: nftActiveTenantTable}, nil
				}
				require.Equal(t, []string{"list", "chain", "inet", "phpanel", "input"}, args)
				return platform.CmdResult{Stdout: tc.listing}, nil
			})
			var got []BootstrapValidationCheck
			validateNftables(context.Background(), exec, validationConfig(), func(name string, status BootstrapValidationStatus, detail string) {
				got = append(got, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})
			require.Len(t, got, 1)
			assert.Equal(t, "nftables chain", got[0].Name)
			assert.Equal(t, tc.want, got[0].Status, got[0].Detail)
		})
	}
}

func TestValidateNftablesRequiresActiveTable(t *testing.T) {
	for _, tc := range []struct {
		name, tables string
		commandErr   error
		exitCode     int
		want         BootstrapValidationStatus
	}{
		{name: "active", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel"}}]}`, want: ValidationStatusPass},
		{name: "empty flags", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":[]}}]}`, want: ValidationStatusPass},
		{name: "persistent owner", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":["owner","persist"]}}]}`, want: ValidationStatusPass},
		{name: "owner string", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":"owner"}}]}`, want: ValidationStatusPass},
		{name: "other dormant table", tables: `{"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"other","flags":"dormant"}},{"table":{"family":"inet","name":"phpanel"}}]}`, want: ValidationStatusPass},
		{name: "dormant array", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":["dormant"]}}]}`, want: ValidationStatusFail},
		{name: "dormant string", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":"dormant"}}]}`, want: ValidationStatusFail},
		{name: "multiple flags", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":["owner","dormant","persist"]}}]}`, want: ValidationStatusFail},
		{name: "missing table", tables: `{"nftables":[]}`, want: ValidationStatusFail},
		{name: "other table", tables: `{"nftables":[{"table":{"family":"inet","name":"other"}}]}`, want: ValidationStatusFail},
		{name: "other family", tables: `{"nftables":[{"table":{"family":"ip","name":"phpanel"}}]}`, want: ValidationStatusFail},
		{name: "invalid flags", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel","flags":1}}]}`, want: ValidationStatusFail},
		{name: "invalid JSON", tables: `{`, want: ValidationStatusFail},
		{name: "duplicate table", tables: `{"nftables":[{"table":{"family":"inet","name":"phpanel"}},{"table":{"family":"inet","name":"phpanel"}}]}`, want: ValidationStatusFail},
		{name: "inspection error", commandErr: errors.New("cannot inspect tables"), want: ValidationStatusFail},
		{name: "inspection exit", exitCode: 1, want: ValidationStatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executor := platform.NewMockExecutor()
			executor.RegisterFunc("nft", func(args []string) (platform.CmdResult, error) {
				switch strings.Join(args, " ") {
				case "list chain inet phpanel input":
					return platform.CmdResult{Stdout: nftInputChainWithListenerRule}, nil
				case "-j list tables inet":
					return platform.CmdResult{Stdout: tc.tables, ExitCode: tc.exitCode}, tc.commandErr
				default:
					t.Fatalf("unexpected nft arguments: %v", args)
					return platform.CmdResult{}, nil
				}
			})
			var got []BootstrapValidationCheck
			validateNftables(context.Background(), executor, validationConfig(), func(name string, status BootstrapValidationStatus, detail string) {
				got = append(got, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
			})
			require.Len(t, got, 1)
			assert.Equal(t, tc.want, got[0].Status, got[0].Detail)
		})
	}
}

const suspensionMainCF = "smtpd_sender_restrictions = check_sasl_access hash:/etc/phpanel/mail/suspended_logins, reject_authenticated_sender_login_mismatch\n" +
	"smtpd_recipient_restrictions = check_recipient_access hash:/etc/phpanel/mail/suspended_recipients\n" +
	"transport_maps = hash:/etc/phpanel/mail/suspended_transport, hash:/etc/postfix/transport\n"

func writeMailHostFixture(t *testing.T, root, mainCF string) {
	t.Helper()
	writeValidationFile(t, root, postfixIncludeFile, mainCF)
	for _, name := range []string{"domains", "mailboxes", "aliases", "passwd", "suspended_recipients", "suspended_transport", "suspended_logins"} {
		writeValidationFile(t, root, "/etc/phpanel/mail/"+name, "")
	}
}

// A host whose Postfix does not read the suspension maps would keep serving
// a suspended mailbox, so validation fails until bootstrap has applied them.
func TestValidateMailHostRequiresSuspensionMaps(t *testing.T) {
	base := "virtual_mailbox_domains = x\nvirtual_mailbox_maps = x\nvirtual_alias_maps = x\n"
	for _, tc := range []struct {
		name       string
		mainCF     string
		dropMap    string
		wantStatus BootstrapValidationStatus
		wantDetail string
	}{
		{name: "applied", mainCF: base + suspensionMainCF, wantStatus: ValidationStatusPass},
		{name: "no recipient check", mainCF: base + strings.Split(suspensionMainCF, "\n")[0] + "\n",
			wantStatus: ValidationStatusFail, wantDetail: "/etc/phpanel/mail/suspended_recipients"},
		{name: "no login check", mainCF: base + strings.Split(suspensionMainCF, "\n")[1] + "\n",
			wantStatus: ValidationStatusFail, wantDetail: "/etc/phpanel/mail/suspended_logins"},
		{name: "no transport backstop", mainCF: base + strings.Join(strings.Split(suspensionMainCF, "\n")[:2], "\n") + "\n",
			wantStatus: ValidationStatusFail, wantDetail: "/etc/phpanel/mail/suspended_transport"},
		{name: "map source missing", mainCF: base + suspensionMainCF, dropMap: "suspended_logins",
			wantStatus: ValidationStatusFail, wantDetail: "suspended_logins"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMailHostFixture(t, root, tc.mainCF)
			writeValidationFile(t, root, dovecotConfFile, dovecotSnippetV24)
			if tc.dropMap != "" {
				require.NoError(t, os.Remove(filepath.Join(root, "etc/phpanel/mail", tc.dropMap)))
			}
			exec := platform.NewMockExecutor()
			exec.Register("systemctl", platform.CmdResult{}, nil)
			var checks []BootstrapValidationCheck
			validateMailHost(context.Background(), BootstrapValidationOptions{Root: root}, exec, validationConfig(),
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			assert.Contains(t, checks[0].Detail, tc.wantDetail)
		})
	}
}

// Once main.cf routes senders through postsrsd, a stopped daemon defers
// inbound mail, so validation checks its unit as well.
func TestValidateMailHostChecksPostsrsdWhenSRSIsOn(t *testing.T) {
	base := "virtual_mailbox_domains = x\nvirtual_mailbox_maps = x\nvirtual_alias_maps = x\n" + suspensionMainCF
	for _, tc := range []struct {
		name       string
		mainCF     string
		wantStatus BootstrapValidationStatus
		wantChecks bool
	}{
		{name: "srs off", mainCF: base, wantStatus: ValidationStatusPass},
		{name: "srs 1.x", mainCF: base + "sender_canonical_maps = regexp:/etc/phpanel/mail/srs_exclude, tcp:127.0.0.1:10001\n",
			wantStatus: ValidationStatusFail, wantChecks: true},
		{name: "srs 2.x", mainCF: base + "sender_canonical_maps = regexp:/etc/phpanel/mail/srs_exclude, socketmap:unix:phpanel-srs/srs:forward\n",
			wantStatus: ValidationStatusFail, wantChecks: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMailHostFixture(t, root, tc.mainCF)
			writeValidationFile(t, root, dovecotConfFile, dovecotSnippetV24)
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				if args[len(args)-1] == "postsrsd" && args[0] == "is-active" {
					return platform.CmdResult{ExitCode: 3, Stderr: "inactive"}, nil
				}
				return platform.CmdResult{}, nil
			})
			var checks []BootstrapValidationCheck
			validateMailHost(context.Background(), BootstrapValidationOptions{Root: root}, exec, validationConfig(),
				func(name string, status BootstrapValidationStatus, detail string) {
					checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
				})
			require.Len(t, checks, 1)
			assert.Equal(t, tc.wantStatus, checks[0].Status, checks[0].Detail)
			checked := false
			for _, rec := range exec.History() {
				if rec.Command == "systemctl" && rec.Args[len(rec.Args)-1] == "postsrsd" {
					checked = true
				}
			}
			assert.Equal(t, tc.wantChecks, checked)
		})
	}
}
