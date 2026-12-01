//go:build linux

package cron_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	cron "github.com/pidginhost/phpanel-server-agent/internal/provisioner/cron"
)

func TestCronProvisionerLiveE2E(t *testing.T) {
	if os.Getenv("PHPANEL_CRON_E2E") != "1" {
		t.Skip("set PHPANEL_CRON_E2E=1 to run the live cron.d smoke test")
	}
	if os.Geteuid() != 0 {
		t.Skip("live cron.d smoke test requires root to create a temporary system user and write /etc/cron.d")
	}
	if _, err := exec.LookPath("useradd"); err != nil {
		t.Skipf("useradd not found: %v", err)
	}
	if _, err := os.Stat("/etc/cron.d"); err != nil {
		t.Skipf("/etc/cron.d is required for this smoke test: %v", err)
	}

	username := fmt.Sprintf("phe2e%d%d", os.Getpid()%10000, time.Now().UnixNano()%1000000)
	homeDir := filepath.Join("/home", username)
	createTestUser(t, username, homeDir)

	scriptPath := filepath.Join(homeDir, "cron-e2e.sh")
	markerPath := filepath.Join(homeDir, "cron-e2e-marker")
	writeCronE2EScript(t, scriptPath, markerPath, username)

	uid := userID(t, username)
	tenant := &provisioner.TenantInfo{
		Username: username,
		HomeDir:  homeDir,
		// The system stage resolves these before cron runs in the chain.
		UID: uid,
		GID: groupID(t, username),
		CronJobs: []provisioner.CronJobInfo{{
			ID:       "cron-e2e",
			Schedule: "* * * * *",
			Command:  "/bin/sh " + scriptPath,
			Comment:  "live cron smoke",
			Enabled:  true,
		}},
	}

	// phpanel-cgexec refuses to run a job outside the tenant cgroup, so
	// create it the way the system stage does for every tenant.
	const cgroupBase = "/sys/fs/cgroup/phpanel"
	if err := provisioner.EnsureTenantCgroup(cgroupBase, tenant); err != nil {
		t.Fatalf("create tenant cgroup: %v", err)
	}
	t.Cleanup(func() {
		if err := provisioner.RemoveCgroup(cgroupBase, provisioner.TenantCgroupName(username)); err != nil {
			t.Errorf("remove tenant cgroup: %v", err)
		}
	})

	p := cron.NewProvisioner("/etc/cron.d", cgroupBase, "/var/lib/phpanel/bin/phpanel-cgexec")
	result, err := p.Provision(context.Background(), tenant)
	if err != nil {
		t.Fatalf("provision cron job: %v", err)
	}
	if result.Changed == 0 {
		t.Fatal("initial cron provision did not report a change")
	}
	cronPath := filepath.Join("/etc/cron.d", "phpanel-"+username)
	t.Cleanup(func() {
		_, _ = p.Deprovision(context.Background(), &provisioner.TenantInfo{Username: username})
	})

	if _, err := os.Stat(cronPath); err != nil {
		t.Fatalf("cron.d file was not written: %v", err)
	}
	waitForCronMarker(t, markerPath, username, uid)

	if _, err := p.Suspend(context.Background(), tenant); err != nil {
		t.Fatalf("suspend cron job: %v", err)
	}
	if _, err := os.Stat(cronPath); !os.IsNotExist(err) {
		t.Fatalf("cron.d file still exists after suspend: %v", err)
	}

	if _, err := p.Provision(context.Background(), tenant); err != nil {
		t.Fatalf("re-provision cron job: %v", err)
	}
	if _, err := p.Deprovision(context.Background(), tenant); err != nil {
		t.Fatalf("deprovision cron job: %v", err)
	}
	if _, err := os.Stat(cronPath); !os.IsNotExist(err) {
		t.Fatalf("cron.d file still exists after deprovision: %v", err)
	}
}

func createTestUser(t *testing.T, username, homeDir string) {
	t.Helper()

	if out, err := exec.Command("useradd", "--create-home", "--home-dir", homeDir, "--shell", "/bin/sh", username).CombinedOutput(); err != nil {
		t.Fatalf("useradd %s: %v (%s)", username, err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command("userdel", "--remove", username).Run()
		_ = os.RemoveAll(homeDir)
	})
}

func writeCronE2EScript(t *testing.T, scriptPath, markerPath, username string) {
	t.Helper()

	body := fmt.Sprintf(`set -eu
{
  /usr/bin/id -un
  /usr/bin/id -u
  /bin/pwd
  /bin/date +%%s
} > %[1]s.tmp
/bin/mv %[1]s.tmp %[1]s
`, markerPath)
	if err := os.WriteFile(scriptPath, []byte(body), 0755); err != nil {
		t.Fatalf("write cron e2e script: %v", err)
	}
	uid := userID(t, username)
	if err := os.Chown(scriptPath, uid, uid); err != nil {
		t.Fatalf("chown cron e2e script: %v", err)
	}
}

func userID(t *testing.T, username string) int {
	t.Helper()

	out, err := exec.Command("id", "-u", username).Output()
	if err != nil {
		t.Fatalf("id -u %s: %v", username, err)
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse uid for %s: %v", username, err)
	}
	return uid
}

func groupID(t *testing.T, username string) int {
	t.Helper()

	out, err := exec.Command("id", "-g", username).Output()
	if err != nil {
		t.Fatalf("id -g %s: %v", username, err)
	}
	gid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse gid for %s: %v", username, err)
	}
	return gid
}

func waitForCronMarker(t *testing.T, markerPath, username string, uid int) {
	t.Helper()

	deadline := time.Now().Add(2*time.Minute + 30*time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		body, err := os.ReadFile(markerPath) // #nosec G304 -- test-controlled path under the temporary user's home
		if err == nil {
			lines := strings.Fields(string(body))
			if len(lines) < 2 {
				t.Fatalf("cron marker has unexpected content: %q", string(body))
			}
			if lines[0] != username {
				t.Fatalf("cron ran as %q, want %q", lines[0], username)
			}
			if lines[1] != strconv.Itoa(uid) {
				t.Fatalf("cron ran as uid %q, want %d", lines[1], uid)
			}
			return
		}
		lastErr = err
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("cron marker %s did not appear before timeout; last error: %v", markerPath, lastErr)
}
