package listener

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeDovecotHandshake = "VERSION\t1\t3\nMECH\tPLAIN\tplaintext\nMECH\tLOGIN\tplaintext\nSPID\t4242\nCUID\t1\nCOOKIE\t0123456789abcdef0123456789abcdef\nDONE\n"

// fakeDovecotAuth serves the server side of Dovecot's auth protocol on a unix
// socket. reply maps the decoded PLAIN credentials to the line it answers.
type fakeDovecotAuth struct {
	path string
	mu   sync.Mutex
	cpid []string
	auth []string
}

func newFakeDovecotAuth(t *testing.T, handshake string, reply func(user, pass string) string) *fakeDovecotAuth {
	t.Helper()
	// Unix socket paths are limited to about 100 bytes, which t.TempDir can
	// exceed on macOS.
	dir, err := os.MkdirTemp("", "dav-auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakeDovecotAuth{path: filepath.Join(dir, "auth-client")}
	ln, err := net.Listen("unix", f.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn, handshake, reply)
		}
	}()
	return f
}

func (f *fakeDovecotAuth) serve(conn net.Conn, handshake string, reply func(user, pass string) string) {
	defer conn.Close() //nolint:errcheck
	r := bufio.NewReader(conn)
	for range 2 {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "CPID\t") {
			f.mu.Lock()
			f.cpid = append(f.cpid, strings.TrimSpace(strings.TrimPrefix(line, "CPID\t")))
			f.mu.Unlock()
		}
	}
	if _, err := conn.Write([]byte(handshake)); err != nil {
		return
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimSuffix(line, "\n")
	f.mu.Lock()
	f.auth = append(f.auth, line)
	f.mu.Unlock()
	fields := strings.Split(line, "\t")
	user, pass := "", ""
	if resp, ok := strings.CutPrefix(fields[len(fields)-1], "resp="); ok {
		if raw, err := base64.StdEncoding.DecodeString(resp); err == nil {
			if parts := strings.Split(string(raw), "\x00"); len(parts) == 3 {
				user, pass = parts[1], parts[2]
			}
		}
	}
	answer := reply(user, pass)
	if answer == "" {
		time.Sleep(time.Minute)
		return
	}
	_, _ = conn.Write([]byte(answer))
}

func (f *fakeDovecotAuth) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auth...)
}

func acceptOnly(user, pass string) func(string, string) string {
	return func(u, p string) string {
		if u == user && p == pass {
			return "OK\t1\tuser=" + u + "\n"
		}
		return "FAIL\t1\tuser=" + u + "\n"
	}
}

// Dovecot's auth service answers OK for a login-suspended mailbox and leaves
// refusing it to the client, as its login processes do: the reply carries
// nologin, bare on Dovecot 2.3 and as nologin= on 2.4. Without the check a
// suspended mailbox would keep CalDAV and CardDAV.
func TestDovecotAuthVerifierRefusesNologin(t *testing.T) {
	for name, reply := range map[string]string{
		"dovecot 2.3":     "OK\t1\tuser=alice@example.test\tnologin\n",
		"dovecot 2.4":     "OK\t1\tuser=alice@example.test\tnologin=\n",
		"with a reason":   "OK\t1\tuser=alice@example.test\tnologin=y\treason=suspended\n",
		"before the user": "OK\t1\tnologin\tuser=alice@example.test\n",
	} {
		t.Run(name, func(t *testing.T) {
			auth := newFakeDovecotAuth(t, fakeDovecotHandshake, func(string, string) string { return reply })
			err := NewDovecotAuthVerifier(auth.path).Verify(context.Background(), "alice@example.test", "right-password")
			require.ErrorIs(t, err, ErrCredentialsRejected)
		})
	}

	// A field that merely starts with the same letters is not the flag.
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, func(string, string) string {
		return "OK\t1\tuser=alice@example.test\tnologinx=1\n"
	})
	require.NoError(t, NewDovecotAuthVerifier(auth.path).Verify(context.Background(), "alice@example.test", "right-password"))
}

func TestDovecotAuthVerifierSpeaksTheAuthProtocol(t *testing.T) {
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, acceptOnly("alice@example.test", "pa\tss:word"))
	v := NewDovecotAuthVerifier(auth.path)

	require.NoError(t, v.Verify(context.Background(), "alice@example.test", "pa\tss:word"))
	err := v.Verify(context.Background(), "alice@example.test", "wrong-password")
	require.ErrorIs(t, err, ErrCredentialsRejected)
	assert.NotContains(t, err.Error(), "wrong-password")

	reqs := auth.requests()
	require.Len(t, reqs, 2)
	fields := strings.Split(reqs[0], "\t")
	assert.Equal(t, []string{"AUTH", "1", "PLAIN", "service=dav", "secured"}, fields[:5])
	assert.True(t, strings.HasPrefix(fields[5], "resp="), "the initial response must be the last parameter")
	assert.Len(t, fields, 6)
}

// The password reaches Dovecot only through its socket. doveadm on PATH
// records any call; a verifier that shelled out would put the password in
// its argv, which other tenants can read from /proc.
func TestDovecotAuthVerifierStartsNoProcess(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "doveadm"), []byte("#!/bin/sh\necho \"$@\" >> "+calls+"\n"), 0o700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, acceptOnly("alice@example.test", "argv-secret"))

	require.NoError(t, NewDovecotAuthVerifier(auth.path).Verify(context.Background(), "alice@example.test", "argv-secret"))
	assert.NoFileExists(t, calls)
}

// Dovecot 2.3 drops a connection that reuses the client PID of one still
// open, so concurrent verifications must announce distinct ids.
func TestDovecotAuthVerifierUsesDistinctClientIDs(t *testing.T) {
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, acceptOnly("alice@example.test", "secret"))
	v := NewDovecotAuthVerifier(auth.path)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { assert.NoError(t, v.Verify(context.Background(), "alice@example.test", "secret")) })
	}
	wg.Wait()
	seen := map[string]bool{}
	auth.mu.Lock()
	defer auth.mu.Unlock()
	for _, id := range auth.cpid {
		assert.False(t, seen[id], "client id %s reused", id)
		seen[id] = true
	}
	assert.Len(t, seen, 8)
}

func TestDovecotAuthVerifierRefusesWhatItCannotTrust(t *testing.T) {
	for _, tc := range []struct {
		name      string
		handshake string
		reply     string
		user      string
		pass      string
	}{
		{name: "major version", handshake: strings.Replace(fakeDovecotHandshake, "VERSION\t1\t3", "VERSION\t2\t0", 1), reply: "OK\t1\n"},
		{name: "no version", handshake: strings.Replace(fakeDovecotHandshake, "VERSION\t1\t3\n", "", 1), reply: "OK\t1\n"},
		{name: "no PLAIN", handshake: strings.Replace(fakeDovecotHandshake, "MECH\tPLAIN\tplaintext\n", "", 1), reply: "OK\t1\n"},
		{name: "other request id", handshake: fakeDovecotHandshake, reply: "OK\t2\n"},
		{name: "continuation", handshake: fakeDovecotHandshake, reply: "CONT\t1\t\n"},
		{name: "oversized line", handshake: fakeDovecotHandshake, reply: "OK\t1\t" + strings.Repeat("x", dovecotAuthMaxLine) + "\n"},
		{name: "NUL in password", handshake: fakeDovecotHandshake, reply: "OK\t1\n", pass: "a\x00b"},
		{name: "NUL in username", handshake: fakeDovecotHandshake, reply: "OK\t1\n", user: "alice@example.test\x00bob@example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newFakeDovecotAuth(t, tc.handshake, func(string, string) string { return tc.reply })
			user, pass := tc.user, tc.pass
			if user == "" {
				user = "alice@example.test"
			}
			if pass == "" {
				pass = "secret"
			}
			require.Error(t, NewDovecotAuthVerifier(auth.path).Verify(context.Background(), user, pass))
		})
	}
}

func TestDovecotAuthVerifierHonorsCancellation(t *testing.T) {
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, func(string, string) string { return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	require.Error(t, NewDovecotAuthVerifier(auth.path).Verify(ctx, "alice@example.test", "secret"))
	assert.Less(t, time.Since(started), 10*time.Second)
}

func TestDovecotAuthVerifierReportsMissingSocket(t *testing.T) {
	err := NewDovecotAuthVerifier(filepath.Join(t.TempDir(), "absent")).Verify(context.Background(), "alice@example.test", "secret")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrCredentialsRejected)
}

func TestDovecotAuthVerifierDoesNotEchoMalformedReplies(t *testing.T) {
	const password = "test-password-echo"
	auth := newFakeDovecotAuth(t, fakeDovecotHandshake, func(string, string) string {
		return password + "\t1\n"
	})
	err := NewDovecotAuthVerifier(auth.path).Verify(context.Background(), "alice@example.test", password)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), password)
}

// TestDovecotAuthVerifierWithLiveDovecot checks a real auth service. Point
// PHPANEL_TEST_DOVECOT_AUTH_SOCKET at its auth-client socket with a passdb
// that accepts PHPANEL_TEST_DOVECOT_AUTH_USER and _PASSWORD.
func TestDovecotAuthVerifierWithLiveDovecot(t *testing.T) {
	socket := os.Getenv("PHPANEL_TEST_DOVECOT_AUTH_SOCKET")
	if socket == "" {
		t.Skip("set PHPANEL_TEST_DOVECOT_AUTH_SOCKET to run against a live Dovecot")
	}
	user, pass := os.Getenv("PHPANEL_TEST_DOVECOT_AUTH_USER"), os.Getenv("PHPANEL_TEST_DOVECOT_AUTH_PASSWORD")
	require.NotEmpty(t, user)
	require.NotEmpty(t, pass)
	v := NewDovecotAuthVerifier(socket)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			assert.NoError(t, v.Verify(context.Background(), user, pass), fmt.Sprint("verification ", i))
		})
	}
	wg.Wait()
	require.ErrorIs(t, v.Verify(context.Background(), user, pass+"-wrong"), ErrCredentialsRejected)
}
