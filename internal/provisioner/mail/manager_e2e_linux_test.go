//go:build linux

package mail_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

func TestMailProvisionerLiveDeliveryE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MAIL_E2E") != "1" {
		t.Skip("set PHPANEL_MAIL_E2E=1 to run the live mail-stack smoke test")
	}
	if os.Geteuid() != 0 {
		t.Skip("live mail-stack smoke test requires root to write /etc/phpanel/mail and reload services")
	}
	for _, bin := range []string{"postmap", "sendmail", "postconf", "systemctl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not found on PATH: %v", bin, err)
		}
	}

	dataDir := getenvDefault("PHPANEL_MAIL_E2E_DATA_DIR", "/etc/phpanel/mail")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatalf("create mail data dir: %v", err)
	}
	requirePostconfEquals(t, "virtual_mailbox_base", "/home")
	requirePostconfContains(t, "virtual_mailbox_domains", dataDir+"/domains")
	requirePostconfContains(t, "virtual_mailbox_maps", dataDir+"/mailboxes")
	requirePostconfContains(t, "virtual_uid_maps", dataDir+"/uid_map")
	requirePostconfContains(t, "virtual_gid_maps", dataDir+"/gid_map")

	suffix := fmt.Sprintf("%d%d", os.Getpid()%10000, time.Now().UnixNano()%1000000)
	username := "phemail" + suffix
	homeDir := filepath.Join("/home", username)
	domain := username + ".test"
	address := "alice@" + domain
	uid, gid := createMailE2EUser(t, username, homeDir)
	tenant := &provisioner.TenantInfo{
		ID:       "mail-e2e-" + suffix,
		Username: username,
		HomeDir:  homeDir,
		UID:      uid,
		GID:      gid,
		Domains:  []provisioner.DomainInfo{{Name: domain}},
		Emails: []provisioner.EmailInfo{{
			Address:      address,
			PasswordHash: "{PLAIN}mail-e2e-password",
			QuotaBytes:   64 * 1024 * 1024,
		}},
	}

	p := mail.NewProvisioner(platform.NewRealExecutor(), dataDir)
	if _, err := p.Provision(context.Background(), tenant); err != nil {
		t.Fatalf("provision live mailbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.Deprovision(context.Background(), &provisioner.TenantInfo{Username: username})
		_ = os.RemoveAll(filepath.Join("/var/mail/vhosts", domain))
	})

	subject := "PHPanel mail e2e " + suffix
	sendMailE2EMessage(t, address, subject)
	waitForMaildirMessage(t, filepath.Join(homeDir, "Maildir", domain, "alice", "Maildir"), subject)
}

func createMailE2EUser(t *testing.T, username, homeDir string) (int, int) {
	t.Helper()

	if out, err := exec.Command("useradd", "-m", "-d", homeDir, "-s", "/usr/sbin/nologin", username).CombinedOutput(); err != nil {
		t.Fatalf("useradd %s: %v (%s)", username, err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command("userdel", "-r", username).Run()
	})

	uid := lookupMailE2EID(t, "uid", username)
	gid := lookupMailE2EID(t, "gid", username)
	return uid, gid
}

func lookupMailE2EID(t *testing.T, kind, username string) int {
	t.Helper()

	flag := "-u"
	if kind == "gid" {
		flag = "-g"
	}
	out, err := exec.Command("id", flag, username).Output()
	if err != nil {
		t.Fatalf("id %s %s: %v", flag, username, err)
	}
	id, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse %s for %s: %v", kind, username, err)
	}
	return id
}

func sendMailE2EMessage(t *testing.T, address, subject string) {
	t.Helper()

	body := fmt.Sprintf("From: sender@example.test\nTo: %s\nSubject: %s\n\nmail stack smoke\n", address, subject)
	cmd := exec.Command("sendmail", "-i", address)
	cmd.Stdin = strings.NewReader(body)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("sendmail: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
}

func waitForMaildirMessage(t *testing.T, maildir, subject string) {
	t.Helper()

	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		for _, subdir := range []string{"new", "cur"} {
			matches, err := filepath.Glob(filepath.Join(maildir, subdir, "*"))
			if err != nil {
				t.Fatalf("glob maildir: %v", err)
			}
			for _, path := range matches {
				body, err := os.ReadFile(path) // #nosec G304 -- test-controlled Maildir path
				if err != nil {
					lastErr = err
					continue
				}
				if strings.Contains(string(body), "Subject: "+subject) {
					return
				}
			}
		}
		if _, err := os.Stat(maildir); err != nil {
			lastErr = err
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("message with subject %q did not arrive in %s before timeout; last error: %v", subject, maildir, lastErr)
}

func requirePostconfContains(t *testing.T, key, want string) {
	t.Helper()

	out, err := exec.Command("postconf", "-h", key).Output()
	if err != nil {
		t.Fatalf("postconf %s: %v", key, err)
	}
	if !strings.Contains(strings.TrimSpace(string(out)), want) {
		t.Fatalf("postfix %s = %q, want it to include %q", key, strings.TrimSpace(string(out)), want)
	}
}

func requirePostconfEquals(t *testing.T, key, want string) {
	t.Helper()

	out, err := exec.Command("postconf", "-h", key).Output()
	if err != nil {
		t.Fatalf("postconf %s: %v", key, err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("postfix %s = %q, want %q", key, got, want)
	}
}

func getenvDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
