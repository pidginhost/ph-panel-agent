package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/etcd"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/haproxy"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/patroni"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// CSM (Continuous Security Monitor) is the host-level security daemon the
// agent installs when provisioners.security.csm is enabled. The agent owns
// only its drop-in profile, runtime fragment, runtime env file, and systemd
// drop-in. It never edits the operator-owned main CSM config.
const (
	csmBinaryPath = "/opt/csm/csm"

	csmProfileSourcePath = "/usr/lib/csm/profiles/phpanel-agent.yaml"
	csmProfileDropInPath = "/etc/csm/conf.d/00-phpanel.yaml"
	csmRuntimeConfigPath = "/etc/csm/conf.d/10-phpanel-runtime.yaml"
	csmRuntimeEnvPath    = "/etc/csm/runtime.env"
	csmSystemdDropInPath = "/etc/systemd/system/csm.service.d/10-phpanel.conf"

	// File paths, not embedded credentials. Names contain Token/Secret/HMAC
	// so gosec G101 fires; the strings are filesystem locations the agent
	// reads/writes secrets to or from at runtime. Their directory is
	// created root-only (0700).
	csmWebhookSecretFile = "/etc/phpanel/csm/webhook-hmac" // #nosec G101 -- file path, not a credential
	csmVerdictSecretFile = "/etc/phpanel/csm/verdict-hmac" // #nosec G101 -- file path, not a credential

	csmAptKeyring = "/etc/apt/keyrings/csm.gpg"
	csmAptSource  = "/etc/apt/sources.list.d/csm.list"
	csmRepoURL    = "https://mirrors.pidginhost.com/csm/deb"
	csmKeyURL     = "https://mirrors.pidginhost.com/csm/csm-signing.gpg"
	csmRPMRepoURL = "https://mirrors.pidginhost.com/csm/rpm"
	csmYumRepo    = "/etc/yum.repos.d/csm.repo"
)

// CSMWebUIAdminTokenPath holds the agent-local admin token for CSM's web API.
// The token never leaves the node: the agent renders it into its runtime
// fragment and presents it to CSM's API on loopback.
const CSMWebUIAdminTokenPath = "/etc/phpanel/csm/webui-admin-token" // #nosec G101 -- file path, not a credential

type csmSecrets struct {
	WebUIAdminToken string
	WebhookHMAC     string
	VerdictHMAC     string
}

type csmChanges struct {
	profileDropIn bool
	runtimeEnv    bool
	systemdDropIn bool
	runtimeConfig bool
	// dnsCluster is a DNS peer fragment restored after an interrupted
	// apply whose content CSM had already signed.
	dnsCluster bool
}

func (c csmChanges) confDChanged() bool {
	return c.profileDropIn || c.runtimeConfig || c.dnsCluster
}

func (c csmChanges) configChanged() bool {
	return c.confDChanged() || c.runtimeEnv
}

func (c csmChanges) needsRestart() bool {
	return c.configChanged() || c.systemdDropIn
}

func (c csmChanges) changedConfDPaths() []string {
	paths := make([]string, 0, 3)
	if c.profileDropIn {
		paths = append(paths, csmProfileDropInPath)
	}
	if c.runtimeConfig {
		paths = append(paths, csmRuntimeConfigPath)
	}
	if c.dnsCluster {
		paths = append(paths, CSMDNSClusterFragment)
	}
	return paths
}

// CSMCommandRunner runs a command with extra environment and returns its
// combined output. argv[0] is the program (the csm binary or systemctl).
// RunCSM takes argv without the csm binary, so it is not a CSMCommandRunner.
type CSMCommandRunner func(ctx context.Context, argv, extraEnv []string) ([]byte, error)

// ensureCSM is the entry point bootstrap calls when provisioners.security.csm
// is set to "csm". Each helper is idempotent so repeat bootstrap runs refresh
// the generated drop-ins without clobbering operator-owned CSM config.
func ensureCSM(ctx context.Context, plat platform.Platform, cfg *config.Config, agentID string) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	if !csmEnabled(cfg) {
		return nil
	}
	csmMu.Lock()
	defer csmMu.Unlock()
	if _, err := parseCSMInfraIPs(cfg.Provisioners.Security.CSMConfig.InfraIPs); err != nil {
		return err
	}

	if err := installCSMRepo(ctx, plat); err != nil {
		return fmt.Errorf("csm: repo: %w", err)
	}
	if err := installCSMPackage(ctx, plat); err != nil {
		return fmt.Errorf("csm: install package: %w", err)
	}

	warnDeprecatedCSMConfig(cfg.Provisioners.Security.CSMConfig)
	secrets, err := loadOrCreateCSMSecrets(cfg.Provisioners.Security.CSMConfig)
	if err != nil {
		return fmt.Errorf("csm: secrets: %w", err)
	}
	agentID = resolveCSMAgentID(agentID)

	profileChanged, err := installCSMProfileDropIn()
	if err != nil {
		return fmt.Errorf("csm: profile drop-in: %w", err)
	}
	envChanged, err := writeCSMRuntimeEnv(secrets)
	if err != nil {
		return fmt.Errorf("csm: runtime env: %w", err)
	}
	systemdChanged, err := writeCSMSystemdDropIn()
	if err != nil {
		return fmt.Errorf("csm: systemd drop-in: %w", err)
	}
	runtimeChanged, err := writeCSMRuntimeConfig(ctx, cfg, secrets, agentID,
		sshdPorts(ctx, runCSMCommand, sshdConfigPath),
		csmVRRPPeers(ctx, cfg, runCSMCommand, etcd.DefaultConfigDir))
	if err != nil {
		return fmt.Errorf("csm: runtime config: %w", err)
	}
	dnsResign, err := recoverCSMDNSFragment(CSMDNSClusterFragment)
	if err != nil {
		return fmt.Errorf("csm: DNS peer rules: %w", err)
	}
	if err := reconcileCSMService(ctx, csmChanges{
		profileDropIn: profileChanged,
		runtimeEnv:    envChanged,
		systemdDropIn: systemdChanged,
		runtimeConfig: runtimeChanged,
		dnsCluster:    dnsResign,
	}, secrets, runCSMCommand); err != nil {
		return err
	}
	if err := completeCSMWrites(csmProfileDropInPath, csmRuntimeEnvPath, csmSystemdDropInPath, csmRuntimeConfigPath); err != nil {
		return err
	}
	return clearCSMDNSRollback(CSMDNSClusterFragment)
}

// csmMu serializes the agent's writes to CSM's conf.d and the restarts that
// load them: host bootstrap and DNS cluster peer updates.
var csmMu sync.Mutex

// reconcileCSMService derives every integrity and restart action directly from
// managed write results. A caller cannot request an unrelated restart that
// accidentally authorizes a conf.d hash update.
func reconcileCSMService(
	ctx context.Context,
	changes csmChanges,
	secrets csmSecrets,
	run CSMCommandRunner,
) error {
	if run == nil {
		return errors.New("csm: nil command runner")
	}
	if changes.systemdDropIn {
		if _, err := run(ctx, []string{"systemctl", "daemon-reload"}, nil); err != nil {
			return fmt.Errorf("csm: systemd daemon-reload: %w", err)
		}
	}

	csmEnv := csmRuntimeEnvVars(secrets)
	if changes.configChanged() {
		if err := authorizeCSMConfig(ctx, run, csmEnv, changes.changedConfDPaths()); err != nil {
			return err
		}
	}

	// restart starts a stopped unit, so a first install starts CSM once, on
	// the new config, instead of starting it and restarting it at once.
	if changes.needsRestart() {
		if _, err := run(ctx, []string{"systemctl", "enable", "csm.service"}, nil); err != nil {
			return fmt.Errorf("csm: enable service: %w", err)
		}
		if _, err := run(ctx, []string{"systemctl", "restart", "csm.service"}, nil); err != nil {
			return fmt.Errorf("csm: restart service: %w", err)
		}
		slog.Info("csm: enabled", "config", csmRuntimeConfigPath)
	} else {
		if _, err := run(ctx, []string{"systemctl", "enable", "--now", "csm.service"}, nil); err != nil {
			return fmt.Errorf("csm: enable service: %w", err)
		}
		slog.Debug("csm: drop-ins unchanged; skipping restart", "config", csmRuntimeConfigPath)
	}

	// csm baseline is a request to the running daemon, which scans with the
	// config it loaded; CSM refuses it without --confirm once it has history.
	// The scan continues in the daemon if the bound cuts the client off.
	if changes.configChanged() {
		baselineCtx, cancel := context.WithTimeout(ctx, csmBaselineTimeout)
		defer cancel()
		if out, err := run(baselineCtx, []string{csmBinaryPath, "baseline"}, csmEnv); err != nil {
			slog.Warn("csm: baseline did not complete",
				"error", err, "output", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// authorizeCSMConfig validates the merged configuration and re-hashes the
// changed conf.d fragments: what must succeed before CSM may restart on them.
func authorizeCSMConfig(ctx context.Context, run CSMCommandRunner, csmEnv, changed []string) error {
	if err := validateCSMConfig(ctx, run, csmEnv); err != nil {
		return err
	}
	return signCSMConfig(ctx, run, csmEnv, changed)
}

func validateCSMConfig(ctx context.Context, run CSMCommandRunner, csmEnv []string) error {
	if out, err := run(ctx, []string{csmBinaryPath, "validate"}, csmEnv); err != nil {
		slog.Warn("csm: generated config failed validation; leaving the running daemon unchanged",
			"error", err, "output", strings.TrimSpace(string(out)))
		return fmt.Errorf("csm: validate generated config: %w", err)
	}
	return nil
}

func signCSMConfig(ctx context.Context, run CSMCommandRunner, csmEnv, changed []string) error {
	if len(changed) == 0 {
		return nil
	}
	fullRehash, err := rehashCSMFragments(ctx, run, csmEnv, changed)
	if err != nil {
		return err
	}
	if fullRehash {
		return rehashCSMConfDir(ctx, run, csmEnv, changed)
	}
	return nil
}

// csmBaselineTimeout bounds how long host bootstrap waits for csm baseline,
// a full scan of the host.
const csmBaselineTimeout = 2 * time.Minute

// csmFragmentRehashCapability marks a CSM whose `rehash --fragment` re-hashes
// named conf.d fragments only.
const csmFragmentRehashCapability = "confd.rehash.fragment.v1"

// Exit codes of `csm rehash --fragment`.
const (
	csmRehashOtherChanges   = 4 // something besides the named fragments changed
	csmRehashNoFragmentBase = 5 // no per-fragment baseline recorded yet
)

// maxCSMOutputInError bounds how much CSM output an error carries.
const maxCSMOutputInError = 2048

// rehashCSMFragments re-hashes only the agent fragments that changed when CSM
// supports it, and reports whether the caller must fall back to the whole
// conf.d rehash. A CSM that sees other changes in conf.d, the main config or
// its binary refuses with exit 4: the agent then neither re-hashes nor
// restarts, because those changes may be tampering the operator must review.
func rehashCSMFragments(ctx context.Context, run CSMCommandRunner, csmEnv, changed []string) (bool, error) {
	if !CSMSupports(ctx, run, csmEnv, csmFragmentRehashCapability) {
		return true, nil
	}
	argv := []string{csmBinaryPath, "rehash"}
	names := make([]string, 0, len(changed))
	for _, path := range changed {
		names = append(names, filepath.Base(path))
		argv = append(argv, "--fragment", filepath.Base(path))
	}
	out, err := run(ctx, argv, csmEnv)
	if err == nil {
		slog.Info("csm: re-hashed agent fragments", "fragments", names)
		return false, nil
	}
	output := csmOutputForError(out)
	switch csmExitCode(err) {
	case csmRehashNoFragmentBase:
		slog.Warn("csm: no per-fragment baseline yet; re-hashing the whole conf.d directory once", "output", output)
		return true, nil
	case csmRehashOtherChanges:
		return false, fmt.Errorf("csm: not re-hashing or restarting: CSM reports changes outside the agent fragments (possible tampering); "+
			"review them, then run csm rehash and restart csm: %s", output)
	default:
		return false, fmt.Errorf("csm: fragment rehash failed, not restarting: %w: %s", err, output)
	}
}

// rehashCSMConfDir re-hashes the whole conf.d directory, the only rehash CSM
// releases without confd.rehash.fragment.v1 have. A failed trust update must
// stop the restart, including when fragment rehash requested this fallback.
func rehashCSMConfDir(ctx context.Context, run CSMCommandRunner, csmEnv, changed []string) error {
	slog.Warn("csm: authorizing a whole conf.d hash update after agent-managed writes",
		"config_dir", filepath.Dir(csmRuntimeConfigPath),
		"changed_fragments", changed)
	out, err := run(ctx, []string{csmBinaryPath, "rehash"}, csmEnv)
	if err != nil {
		return fmt.Errorf("csm: rehash failed, not restarting: %w: %s", err, csmOutputForError(out))
	}
	return nil
}

// CSMSupports asks `csm capabilities` for one capability. A CSM without the
// command (non-zero exit) has none.
func CSMSupports(ctx context.Context, run CSMCommandRunner, env []string, capability string) bool {
	out, err := run(ctx, []string{csmBinaryPath, "capabilities"}, env)
	return err == nil && csmHasCapability(out, capability)
}

// csmHasCapability reports whether `csm capabilities` output, one token per
// line, lists want.
func csmHasCapability(out []byte, want string) bool {
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

// csmExitCode returns a failed command's exit code, or -1 when it did not
// run to an exit.
func csmExitCode(err error) int {
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}

// csmOutputForError keeps the end of CSM's output, where CSM states why it
// failed: a refusal to re-hash follows one "confd: ... overrides" line per
// override, which can fill any fixed budget on its own.
func csmOutputForError(out []byte) string {
	text := strings.TrimSpace(string(out))
	if text == "" {
		return "(no output)"
	}
	if len(text) > maxCSMOutputInError {
		cut := len(text) - maxCSMOutputInError
		for cut < len(text) && !utf8.RuneStart(text[cut]) {
			cut++
		}
		text = "(earlier output omitted) " + text[cut:]
	}
	return text
}

// RunCSM runs the installed csm binary with args and returns its combined
// output.
func RunCSM(ctx context.Context, args, extraEnv []string) ([]byte, error) {
	return runCSMCommand(ctx, append([]string{csmBinaryPath}, args...), extraEnv)
}

func runCSMCommand(ctx context.Context, argv, extraEnv []string) ([]byte, error) {
	// #nosec G204 -- argv is assembled only from fixed CSM and systemctl command slices above.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

// installCSMRepo lays down the apt source (Debian family) or yum repo
// (RHEL family) for the signed PHPanel CSM package mirror. Network
// failures are surfaced so the operator can retry or pre-stage keys.
func installCSMRepo(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return errors.New("csm: platform not detected")
	}
	switch plat.ID() {
	case "debian":
		return installCSMAptRepo(ctx)
	case "rhel":
		return installCSMYumRepo(plat.String())
	default:
		return fmt.Errorf("csm: unsupported platform %q", plat.ID())
	}
}

func installCSMAptRepo(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(csmAptKeyring), 0755); err != nil { // #nosec G301 -- standard apt keyring dir
		return fmt.Errorf("mkdir keyring dir: %w", err)
	}

	if _, err := os.Stat(csmAptKeyring); errors.Is(err, os.ErrNotExist) {
		// #nosec G204 -- url and path are constants
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "curl -fsSL "+csmKeyURL+" | gpg --dearmor -o "+csmAptKeyring)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("fetch + dearmor key: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if err := os.Chmod(csmAptKeyring, 0644); err != nil { // #nosec G302 -- apt keyring; readable by _apt
			return fmt.Errorf("chmod keyring: %w", err)
		}
	}

	body := "deb [signed-by=" + csmAptKeyring + "] " + csmRepoURL + " stable main\n"
	if err := atomicWrite(csmAptSource, []byte(body), 0644); err != nil {
		return fmt.Errorf("write sources entry: %w", err)
	}

	if out, err := exec.CommandContext(ctx, "apt-get", "update", "-qq",
		"-o", "Dir::Etc::sourcelist=sources.list.d/csm.list",
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0").CombinedOutput(); err != nil {
		return fmt.Errorf("apt-get update (csm only): %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installCSMYumRepo(distroSuite string) error {
	body, err := csmYumRepoBody(distroSuite)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(csmYumRepo), 0755); err != nil { // #nosec G301 -- /etc/yum.repos.d is the OS-standard dnf repo dir
		return fmt.Errorf("mkdir yum.repos.d: %w", err)
	}
	return atomicWrite(csmYumRepo, body, 0644)
}

func csmYumRepoBody(distroSuite string) ([]byte, error) {
	major := nsjailRHELMajor(distroSuite)
	if major == "" {
		return nil, fmt.Errorf("csm: no rpm release mapping for %q", distroSuite)
	}
	body := fmt.Sprintf(
		"# Managed by phpanel-agent. Do not edit; rewritten on every bootstrap.\n"+
			"[csm]\n"+
			"name=PHPanel CSM\n"+
			"baseurl=%s/el%s/$basearch\n"+
			"enabled=1\n"+
			"gpgcheck=1\n"+
			"gpgkey=%s\n",
		csmRPMRepoURL, major, csmKeyURL,
	)
	return []byte(body), nil
}

func installCSMPackage(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		return errors.New("csm: platform not detected")
	}
	switch plat.ID() {
	case "debian":
		cmd := exec.CommandContext(ctx, "apt-get", "install", "-y", "-qq",
			"-o", "Dpkg::Options::=--force-confold",
			"csm")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("apt-get install csm: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "rhel":
		cmd := exec.CommandContext(ctx, "dnf", "install", "-y", "-q", "csm")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("dnf install csm: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("csm: unsupported platform %q", plat.ID())
	}
}

// warnDeprecatedCSMConfig names deprecated csm_config keys an agent.yaml
// still sets, so the operator can delete them. They are otherwise ignored.
func warnDeprecatedCSMConfig(cfg config.CSMConfig) {
	var keys []string
	if strings.TrimSpace(cfg.WebUIToken) != "" {
		keys = append(keys, "webui_token")
	}
	if strings.TrimSpace(cfg.UpstreamURL) != "" {
		keys = append(keys, "upstream_url")
	}
	if strings.TrimSpace(cfg.UpstreamToken) != "" {
		keys = append(keys, "upstream_token")
	}
	if len(keys) > 0 {
		slog.Warn("csm: deprecated csm_config keys are ignored; delete them from agent.yaml", "keys", keys)
	}
}

func loadOrCreateCSMSecrets(cfg config.CSMConfig) (csmSecrets, error) {
	// The admin token is always agent-generated: no panel or operator value
	// can replace it, so it exists only on this node.
	admin, err := loadOrCreateCSMSecret(CSMWebUIAdminTokenPath, "")
	if err != nil {
		return csmSecrets{}, fmt.Errorf("webui admin token: %w", err)
	}
	webhook, err := loadOrCreateCSMSecret(csmWebhookSecretFile, cfg.WebhookHMAC)
	if err != nil {
		return csmSecrets{}, fmt.Errorf("webhook hmac: %w", err)
	}
	verdict, err := loadOrCreateCSMSecret(csmVerdictSecretFile, cfg.VerdictHMAC)
	if err != nil {
		return csmSecrets{}, fmt.Errorf("verdict hmac: %w", err)
	}
	return csmSecrets{WebUIAdminToken: admin, WebhookHMAC: webhook, VerdictHMAC: verdict}, nil
}

func loadOrCreateCSMSecret(path, configured string) (string, error) {
	if configured = strings.TrimSpace(configured); configured != "" {
		return configured, nil
	}
	if body, err := os.ReadFile(path); err == nil { // #nosec G304 -- agent-managed secret path
		secret := strings.TrimSpace(string(body))
		if secret != "" {
			if err := syncDir(filepath.Dir(path)); err != nil {
				return "", fmt.Errorf("persist secret: %w", err)
			}
			return secret, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil { // #nosec G301 -- secret-bearing dir, root-only
		return "", fmt.Errorf("mkdir csm state: %w", err)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	secret := hex.EncodeToString(buf)
	if err := atomicWrite(path, []byte(secret+"\n"), 0600); err != nil {
		return "", fmt.Errorf("persist secret: %w", err)
	}
	return secret, nil
}

func installCSMProfileDropIn() (bool, error) {
	return installCSMProfileDropInFromTo(csmProfileSourcePath, csmProfileDropInPath)
}

func installCSMProfileDropInFromTo(src, dst string) (bool, error) {
	body, err := os.ReadFile(src) // #nosec G304 -- package profile path is fixed in production and injected in tests
	if err != nil {
		return false, fmt.Errorf("read profile: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil { // #nosec G301 -- CSM conf.d
		return false, fmt.Errorf("mkdir conf.d: %w", err)
	}
	return writeCSMManagedFile(dst, body, 0644)
}

func writeCSMRuntimeEnv(secrets csmSecrets) (bool, error) {
	return writeCSMRuntimeEnvTo(secrets, csmRuntimeEnvPath)
}

func writeCSMRuntimeEnvTo(secrets csmSecrets, path string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil { // #nosec G301 -- CSM config dir
		return false, fmt.Errorf("mkdir runtime env dir: %w", err)
	}
	body := strings.Join(csmRuntimeEnvVars(secrets), "\n") + "\n"
	return writeCSMManagedFile(path, []byte(body), 0600)
}

// csmRuntimeEnvVars returns the KEY=value lines the agent writes into
// /etc/csm/runtime.env and also passes inline to `csm validate` /
// `csm baseline` subprocesses. Systemd reads the file at unit start
// via the EnvironmentFile drop-in; the validate/baseline subprocesses
// are spawned directly by the agent (not via systemd) so they need
// the same env grafted onto cmd.Env, otherwise CSM rejects the
// runtime config with "phpanel webhook enabled but no HMAC secret
// configured".
func csmRuntimeEnvVars(secrets csmSecrets) []string {
	return []string{
		"CSM_PHPANEL_HMAC=" + secrets.WebhookHMAC,
		"CSM_VERDICT_HMAC=" + secrets.VerdictHMAC,
	}
}

func writeCSMSystemdDropIn() (bool, error) {
	return writeCSMSystemdDropInTo(csmSystemdDropInPath)
}

func writeCSMSystemdDropInTo(path string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil { // #nosec G301 -- systemd drop-in dir
		return false, fmt.Errorf("mkdir systemd drop-in dir: %w", err)
	}
	body := "[Service]\nEnvironmentFile=-" + csmRuntimeEnvPath + "\n"
	return writeCSMManagedFile(path, []byte(body), 0644)
}

func writeCSMRuntimeConfig(ctx context.Context, cfg *config.Config, secrets csmSecrets, agentID string, sshPorts []int, vrrpPeers []string) (bool, error) {
	return writeCSMRuntimeConfigTo(ctx, cfg, secrets, agentID, sshPorts, vrrpPeers, csmRuntimeConfigPath, net.DefaultResolver.LookupNetIP)
}

type csmIPLookup func(context.Context, string, string) ([]netip.Addr, error)

// writeCSMRuntimeConfigTo renders the runtime fragment. vrrpPeers, from
// csmVRRPPeers, lists the other database cluster members when this member
// may enable CSM's firewall.
func writeCSMRuntimeConfigTo(ctx context.Context, cfg *config.Config, secrets csmSecrets, agentID string, sshPorts []int, vrrpPeers []string, path string, lookup csmIPLookup) (bool, error) {
	if cfg == nil {
		return false, errors.New("nil config")
	}
	operatorNets, err := parseCSMInfraIPs(cfg.Provisioners.Security.CSMConfig.InfraIPs)
	if err != nil {
		return false, err
	}
	if cfg.DBCluster.IsMember() && len(vrrpPeers) == 0 {
		if err := checkCSMVRRPWithdrawal(path); err != nil {
			return false, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil { // #nosec G301 -- CSM conf.d
		return false, fmt.Errorf("mkdir csm config dir: %w", err)
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "phpanel-agent"
	}
	csmCfg := cfg.Provisioners.Security.CSMConfig

	alertEmail := strings.TrimSpace(csmCfg.AlertEmail)
	if alertEmail == "" {
		alertEmail = "root@" + hostname
	}
	alertFrom := strings.TrimSpace(csmCfg.AlertFrom)
	if alertFrom == "" {
		alertFrom = "csm@" + hostname
	}

	panelBase, err := csmPanelBaseURL(cfg)
	if err != nil {
		return false, err
	}
	webhookURL := firstNonEmpty(csmCfg.WebhookURL, joinURLPath(panelBase, "/api/csm/findings"))
	verdictURL := strings.TrimSpace(csmCfg.VerdictURL)
	if verdictURL == "" && isUUID(agentID) {
		verdictURL = joinURLPath(panelBase, "/api/csm/agents/"+url.PathEscape(agentID)+"/verdict")
	}

	infraIPs := append([]string{}, csmCfg.InfraIPs...)
	// The public HTTP origin may be a reverse proxy, while the control
	// endpoint names the panel that calls the agent's private gRPC port.
	agentHosts := []string{csmPanelHost(cfg, panelBase), endpointHost(cfg.Control.PanelEndpoint)}
	for _, host := range agentHosts {
		if host != "" && !containsString(infraIPs, host) {
			infraIPs = append(infraIPs, host)
		}
	}
	// CSM blocks every SSH login from outside infra_ips, including logins
	// it reads from auth.log at its first start. Blocking without an
	// operator address there locks the operator out of the node.
	autoResponse := csmCfg.AutoResponse
	if autoResponse && !csmListsOperatorAddress(ctx, operatorNets, agentHosts, lookup) {
		slog.Warn("csm: cannot verify an operator address in provisioners.security.csm_config.infra_ips; " +
			"not enabling the firewall and keeping auto_response in dry-run. " +
			"Check the admin addresses in that list and panel/control DNS to enable blocking")
		autoResponse = false
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "hostname: %q\n", hostname)
	// account_roots bounds CSM's account scans, its file remediation and
	// quarantine restore. Panel document roots default to public_html and
	// its subdirectories, so the home itself, with mail and private files,
	// stays out of reach. CSM appends this to the profile's roots.
	if root := csmAccountRoot(cfg.Tenants.HomeBase); root != "" {
		fmt.Fprintf(&sb, "account_roots:\n  - %q\n", root)
	} else if strings.TrimSpace(cfg.Tenants.HomeBase) != "" {
		slog.Warn("csm: tenants.home_base cannot form a CSM account root; tenant document roots are not scanned",
			"home_base", cfg.Tenants.HomeBase)
	}
	sb.WriteString("alerts:\n")
	sb.WriteString("  email:\n")
	sb.WriteString("    enabled: true\n")
	fmt.Fprintf(&sb, "    to: [%q]\n", alertEmail)
	fmt.Fprintf(&sb, "    from: %q\n", alertFrom)
	sb.WriteString("    smtp: \"localhost:25\"\n")
	if webhookURL != "" {
		sb.WriteString("  webhook:\n")
		sb.WriteString("    enabled: true\n")
		sb.WriteString("    type: phpanel\n")
		fmt.Fprintf(&sb, "    url: %q\n", webhookURL)
		sb.WriteString("    hmac_secret_env: CSM_PHPANEL_HMAC\n")
	}
	if len(infraIPs) > 0 {
		sb.WriteString("infra_ips:\n")
		for _, ip := range infraIPs {
			fmt.Fprintf(&sb, "  - %q\n", ip)
		}
	}
	// The web UI listens on loopback only, and the agent is its API client
	// with the agent-local admin token; nothing reaches CSM over the
	// network. The listen scalar overrides the main config; the token list
	// appends to the operator's tokens.
	sb.WriteString("webui:\n")
	sb.WriteString("  enabled: true\n")
	fmt.Fprintf(&sb, "  listen: \"127.0.0.1:%d\"\n", csmCfg.WebUIListenPort())
	sb.WriteString("  tokens:\n")
	sb.WriteString("    - name: phpanel-agent\n")
	fmt.Fprintf(&sb, "      token: %q\n", secrets.WebUIAdminToken)
	sb.WriteString("      scope: admin\n")
	callbacks := []string{webhookURL}
	if autoResponse {
		callbacks = append(callbacks, verdictURL)
	}
	writeCSMFirewall(&sb, cfg, autoResponse, sshPorts, vrrpPeers, callbacks)
	// Point CSM's modsec watcher at the audit log the agent's WAF
	// writes (see internal/host/waf.go). With this stanza CSM's
	// existing event correlation, nftables escalation, and finding
	// delivery consume per-domain WAF events without any new wiring.
	sb.WriteString("web_server:\n")
	sb.WriteString("  modsec_audit_logs:\n")
	fmt.Fprintf(&sb, "    - %s\n", wafAuditLogPath)
	// The profile reads reputation from rspamd's controller. rspamd runs on
	// every mail node to sign DKIM but scores mail only when the mail
	// provisioner's spam engine is rspamd.
	if !strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.Spam), "rspamd") {
		sb.WriteString("reputation:\n  rspamd:\n    enabled: false\n")
	}
	sb.WriteString("auto_response:\n")
	if autoResponse {
		sb.WriteString("  enabled: true\n")
		sb.WriteString("  dry_run: false\n")
		sb.WriteString("  block_ips: true\n")
		sb.WriteString("  block_expiry: \"24h\"\n")
		sb.WriteString("  netblock: true\n")
		sb.WriteString("  netblock_threshold: 3\n")
		sb.WriteString("  permblock: true\n")
		sb.WriteString("  permblock_count: 4\n")
		sb.WriteString("  permblock_interval: \"24h\"\n")
		if verdictURL != "" {
			sb.WriteString("  verdict_callback:\n")
			sb.WriteString("    enabled: true\n")
			fmt.Fprintf(&sb, "    url: %q\n", verdictURL)
			sb.WriteString("    hmac_secret_env: CSM_VERDICT_HMAC\n")
			sb.WriteString("    timeout_sec: 2\n")
		}
	} else {
		sb.WriteString("  enabled: false\n")
		sb.WriteString("  dry_run: true\n")
	}
	// Root-only: the fragment carries the CSM admin token.
	return writeCSMManagedFile(path, []byte(sb.String()), 0600)
}

// parseCSMInfraIPs checks csm_config.infra_ips. CSM skips an entry it cannot
// parse, so a typo would silently drop the operator's exemption, and it
// accepts every port from a listed range, so a /0 would open the host to all.
// Plain addresses become single-address prefixes.
func parseCSMInfraIPs(entries []string) ([]netip.Prefix, error) {
	nets := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, addrErr := netip.ParseAddr(entry)
			if addrErr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("csm: provisioners.security.csm_config.infra_ips: %q is not an IP address or CIDR", entry)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("csm: provisioners.security.csm_config.infra_ips: %q extends outside IPv4-mapped addresses; use an IPv4 CIDR", entry)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("csm: provisioners.security.csm_config.infra_ips: %q covers every address; list the admin addresses instead", entry)
		}
		nets = append(nets, prefix.Masked())
	}
	return nets, nil
}

// csmListsOperatorAddress requires a usable unicast address beyond the panel
// and control hosts. Private operator networks count, but loopback, multicast
// and unspecified addresses do not establish remote operator access.
func csmListsOperatorAddress(ctx context.Context, nets []netip.Prefix, agentHosts []string, lookup csmIPLookup) bool {
	if len(nets) == 0 {
		return false
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	agentAddrs := make(map[netip.Addr]bool, len(agentHosts))
	seen := make(map[string]bool, len(agentHosts))
	for _, host := range agentHosts {
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if addr, err := netip.ParseAddr(host); err == nil {
			agentAddrs[addr.WithZone("").Unmap()] = true
			continue
		}
		// A copied panel IP is not an operator exemption merely because the
		// endpoint names it through DNS. Unknown resolution stays fail-safe.
		addrs, err := lookup(lookupCtx, "ip", host)
		if err != nil || len(addrs) == 0 {
			slog.Warn("csm: cannot verify operator access against panel/control host; keeping auto_response in dry-run", "host", host, "error", err)
			return false
		}
		for _, addr := range addrs {
			agentAddrs[addr.WithZone("").Unmap()] = true
		}
	}
	for _, prefix := range nets {
		addr := prefix.Addr()
		if !addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() {
			continue
		}
		// Stop at the first address outside the panel/control set. This also
		// handles a small range containing only those hosts, and visits at
		// most len(agentAddrs)+1 addresses even for a large operator subnet.
		for prefix.Contains(addr) {
			if !addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() {
				break
			}
			if !agentAddrs[addr] {
				return true
			}
			addr = addr.Next()
		}
	}
	return false
}

// checkCSMVRRPWithdrawal refuses to remove an installed member policy when
// peer discovery or the capability probe fails. Omitting enabled does not
// turn off an operator-enabled firewall, so stripping VRRP could split the
// VIP. Leave the fragment and its pending marker intact for a later retry.
func checkCSMVRRPWithdrawal(path string) error {
	body, err := os.ReadFile(path) // #nosec G304 -- agent-managed CSM runtime fragment
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read previous CSM member policy: %w", err)
	}
	var previous struct {
		Firewall struct {
			Enabled       bool        `yaml:"enabled"`
			ProtocolAllow []yaml.Node `yaml:"protocol_allow"`
		} `yaml:"firewall"`
	}
	if err := yaml.Unmarshal(body, &previous); err != nil {
		// The fragment contains tokens; YAML errors may quote their values.
		return errors.New("cannot verify VRRP safety of the previous CSM member policy")
	}
	if previous.Firewall.Enabled || len(previous.Firewall.ProtocolAllow) > 0 {
		return errors.New("cannot withdraw CSM member VRRP rules without verified capability and peers; leaving the runtime fragment unchanged")
	}
	return nil
}

// writeCSMFirewall renders the firewall stanza. CSM's allowlists are written
// for a cPanel host: SSH is deliberately absent from tcp_in, and nothing
// covers the DAV listener, the database cluster ports or the panel's
// control channel. Both chains drop by default and outbound TCP ends in a
// reset, so a firewall applied without these entries locks the operator out
// of SSH and silences the agent ("connection refused" on every heartbeat).
// CSM appends sequences across conf.d fragments, so these add to the main
// config's lists, and it applies tcp_in to IPv6 when tcp6_in is empty. The
// panel reaches the agent's gRPC port through infra_ips, which CSM accepts
// on every port, so that port is never opened here.
//
// enable is csm_config.auto_response once an operator address is listed in
// infra_ips; it is the single switch for blocking. Without the firewall no CSM
// block is enforced, so it turns the firewall on. Otherwise the stanza only
// declares ports, never enabled: false, so an operator who turns the firewall
// on keeps the node reachable.
//
// A database cluster member turns the firewall on only with vrrpPeers:
// keepalived elects the VIP owner over VRRP (IP protocol 112), which CSM
// passes only through protocol_allow, so without it both members would claim
// the VIP. Knowing the peers also scopes the cluster ports: peers reach them
// through firewall.infra_ips and the member dials them through
// tcp_out_allow, instead of opening the ports to every address. Only the
// HAProxy frontends stay in tcp_in, because web nodes reach them through the
// VIP from addresses the member does not know.
func writeCSMFirewall(sb *strings.Builder, cfg *config.Config, enable bool, sshPorts []int, vrrpPeers, callbacks []string) {
	var in, out []int
	in = appendPorts(in, sshPorts...)
	if cfg.DAV.Enabled {
		if port, err := strconv.Atoi(endpointPort(cfg.DAV.Listen)); err == nil {
			in = appendPorts(in, port)
		}
	}
	control, controlErr := strconv.Atoi(endpointPort(cfg.Control.PanelEndpoint))
	if controlErr == nil {
		out = appendPorts(out, control)
	}
	// CSM's standard HTTP(S) ports already cover callbacks without an
	// explicit port. Custom ports and remote app services need additions.
	for _, callback := range callbacks {
		u, err := url.Parse(callback)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			if port, err := strconv.Atoi(u.Port()); err == nil {
				out = appendRemoteTCPPort(out, u.Hostname(), port)
			}
		}
	}
	if redis := cfg.Apps.Redis; redis.Enabled && redis.Socket == "" {
		out = appendRemoteTCPPort(out, redis.Host, redis.Port)
	}
	if draft := cfg.DAV.Draft; cfg.DAV.Enabled && draft.Enabled {
		out = appendRemoteTCPPort(out, draft.IMAPHost, draft.IMAPPort)
	}
	scoped := false
	if cfg.DBCluster.IsMember() {
		// An operator may keep the firewall enabled in visibility mode.
		// Peer reachability must not depend on automated blocking.
		scoped = len(vrrpPeers) > 0
		if scoped {
			// Web nodes reach the HAProxy frontends through the VIP.
			in = appendPorts(in, haproxy.DefaultWritePort, haproxy.DefaultReadPort)
		} else {
			// Members dial each other on these ports and serve them to
			// peers and web nodes.
			cluster := []int{
				etcd.DefaultClientPort, etcd.DefaultPeerPort,
				haproxy.DefaultWritePort, haproxy.DefaultReadPort,
				patroni.DefaultPGPort, patroni.DefaultRESTPort,
			}
			in = appendPorts(in, cluster...)
			out = appendPorts(out, cluster...)
		}
		if enable && !scoped {
			slog.Warn("csm: not enabling the CSM firewall on a database cluster member; " +
				"CSM cannot pass keepalived VRRP without firewall.protocol_allow and the other members' addresses")
			enable = false
		}
	}
	if !enable && len(in) == 0 && len(out) == 0 {
		return
	}
	sb.WriteString("firewall:\n")
	if enable {
		sb.WriteString("  enabled: true\n")
	}
	writeYAMLPorts(sb, "tcp_in", in)
	writeYAMLPorts(sb, "tcp_out", out)
	// Checked, never merged: csm doctor warns when the effective outbound
	// policy drops a configured service, including explicit IPv6 policies.
	writeYAMLPorts(sb, "required_tcp_out", out)
	if scoped {
		writeCSMClusterPeers(sb, vrrpPeers)
	}
}

// writeCSMClusterPeers lets the other cluster members, and only them, use
// the cluster ports and VRRP. firewall.infra_ips accepts every inbound port
// from them but, unlike the top-level list, keeps CSM's alerts about them.
func writeCSMClusterPeers(sb *strings.Builder, peers []string) {
	sb.WriteString("  infra_ips:\n")
	for _, peer := range peers {
		fmt.Fprintf(sb, "    - %q\n", peer)
	}
	sb.WriteString("  tcp_out_allow:\n")
	for _, peer := range peers {
		for _, r := range [][2]int{
			{etcd.DefaultClientPort, etcd.DefaultPeerPort},
			{patroni.DefaultPGPort, patroni.DefaultPGPort},
			{patroni.DefaultRESTPort, patroni.DefaultRESTPort},
		} {
			fmt.Fprintf(sb, "    - dst: %q\n      port_start: %d\n      port_end: %d\n", peer, r[0], r[1])
		}
	}
	sb.WriteString("  protocol_allow:\n    - protocol: vrrp\n      peers:\n")
	for _, peer := range peers {
		fmt.Fprintf(sb, "        - %q\n", peer)
	}
}

// csmProtocolAllowCapability marks a CSM whose firewall.protocol_allow can
// pass VRRP between named peers.
const csmProtocolAllowCapability = "firewall.protocol_allow.v1"

// csmVRRPPeers returns the other database cluster members' addresses when
// this member may safely use CSM's firewall: CSM supports
// firewall.protocol_allow, and the etcd config the cluster bootstrap wrote
// names every other member by IP address. Otherwise it returns nil; callers
// must not enable the firewall or withdraw installed peer rules. The etcd
// initial-cluster is the full static member list the panel pushed; CSM accepts
// only addresses as peers, and a partial list would still split the VIP.
func csmVRRPPeers(ctx context.Context, cfg *config.Config, run CSMCommandRunner, etcdConfigDir string) []string {
	if !cfg.DBCluster.IsMember() {
		return nil
	}
	if !CSMSupports(ctx, run, nil, csmProtocolAllowCapability) {
		return nil
	}
	hosts, err := etcd.ConfiguredPeerHosts(etcdConfigDir)
	if err != nil {
		slog.Warn("csm: cannot read the database cluster members", "error", err)
		return nil
	}
	if len(hosts) == 0 {
		slog.Warn("csm: no other database cluster members known yet; the next bootstrap after the cluster forms enables the firewall")
		return nil
	}
	peers := make([]string, 0, len(hosts))
	for _, host := range hosts {
		addr, err := netip.ParseAddr(host)
		unmapped := addr.Unmap()
		if err != nil || addr.Zone() != "" || !unmapped.IsGlobalUnicast() {
			slog.Warn("csm: a database cluster member has no usable unicast IP address for VRRP", "member", host)
			return nil
		}
		if peer := unmapped.String(); !slices.Contains(peers, peer) {
			peers = append(peers, peer)
		}
	}
	return peers
}

func appendRemoteTCPPort(ports []int, host string, port int) []int {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return ports
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ports
	}
	return appendPorts(ports, port)
}

func appendPorts(ports []int, add ...int) []int {
	for _, p := range add {
		if p >= 1 && p <= 65535 && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

func writeYAMLPorts(sb *strings.Builder, key string, ports []int) {
	if len(ports) == 0 {
		return
	}
	fmt.Fprintf(sb, "  %s:\n", key)
	for _, p := range ports {
		fmt.Fprintf(sb, "    - %d\n", p)
	}
}

// sshdConfigPath is where sshd reads its configuration.
const sshdConfigPath = "/etc/ssh/sshd_config"

// sshdPorts returns the TCP ports sshd accepts connections on. It asks sshd
// for its effective config (sshd -T), falls back to reading sshd_config and
// its Include drop-ins, and finally to OpenSSH's default 22: a firewall
// applied without the SSH port locks the operator out. Opening a Port that
// every ListenAddress overrides costs less than missing one.
func sshdPorts(ctx context.Context, run CSMCommandRunner, configPath string) []int {
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := run(probeCtx, []string{"sshd", "-T"}, nil)
	if err == nil {
		if ports := sshdEffectivePorts(out); len(ports) > 0 {
			return ports
		}
	}
	ports, readErr := sshdConfigPorts(configPath)
	if readErr != nil {
		slog.Warn("csm: cannot determine sshd ports; declaring 22", "probe_error", err, "error", readErr)
		return []int{22}
	}
	return ports
}

// sshdEffectivePorts reads `sshd -T` output: one lowercase keyword and its
// value per line, with every listen address carrying its port.
func sshdEffectivePorts(out []byte) []int {
	var ports []int
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "port":
			ports = appendPorts(ports, parseSSHDPort(fields[1])...)
		case "listenaddress":
			if _, port, err := net.SplitHostPort(fields[1]); err == nil {
				ports = appendPorts(ports, parseSSHDPort(port)...)
			}
		}
	}
	slices.Sort(ports)
	return ports
}

// sshdConfigPorts parses sshd_config the way sshd does for listen ports:
// Port accumulates, a ListenAddress may carry its own port, Include globs
// resolve against the config directory, and with no Port line the default
// is 22. Match blocks are not interpreted; sshd refuses Port and
// ListenAddress inside them.
func sshdConfigPorts(configPath string) ([]int, error) {
	var ports, listenPorts []int
	seen := map[string]bool{}
	var walk func(path string, depth int) error
	walk = func(path string, depth int) error {
		path = filepath.Clean(path)
		if depth > 16 || seen[path] {
			return nil
		}
		seen[path] = true
		data, err := os.ReadFile(path) // #nosec G304,G703 -- read-only: sshd_config and the drop-ins its root-owned Include lines name, as sshd reads them
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			keyword, args := sshdDirective(line)
			if len(args) == 0 {
				continue
			}
			switch keyword {
			case "include":
				for _, pattern := range args {
					if !filepath.IsAbs(pattern) {
						pattern = filepath.Join(filepath.Dir(configPath), pattern)
					}
					matches, err := filepath.Glob(pattern)
					if err != nil {
						slog.Warn("csm: skipping malformed sshd Include pattern", "pattern", pattern, "error", err)
					}
					for _, m := range matches {
						if err := walk(m, depth+1); err != nil {
							slog.Warn("csm: skipping unreadable sshd include", "path", m, "error", err)
						}
					}
				}
			case "port":
				ports = appendPorts(ports, parseSSHDPort(args[0])...)
			case "listenaddress":
				if _, port, err := net.SplitHostPort(args[0]); err == nil {
					listenPorts = appendPorts(listenPorts, parseSSHDPort(port)...)
				}
			}
		}
		return nil
	}
	if err := walk(configPath, 0); err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		ports = []int{22}
	}
	ports = appendPorts(ports, listenPorts...)
	slices.Sort(ports)
	return ports, nil
}

// sshdDirective splits one sshd_config line into its lowercase keyword and
// arguments. A keyword may be separated by whitespace or "=".
func sshdDirective(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	end := strings.IndexAny(line, " \t=")
	if end <= 0 {
		return "", nil
	}
	rest := strings.TrimLeft(line[end:], " \t")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t")
	if i := strings.Index(rest, " #"); i >= 0 {
		rest = rest[:i]
	}
	args := strings.Fields(rest)
	for i, a := range args {
		args[i] = strings.Trim(a, `"`)
	}
	return strings.ToLower(line[:end]), args
}

func parseSSHDPort(s string) []int {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	return []int{port}
}

// csmAccountRoot returns the account_roots glob for tenant document roots
// under homeBase, or "" when homeBase cannot form one CSM accepts: CSM wants
// an absolute, clean path whose first segment is not a wildcard, and a glob
// character in homeBase would widen the match.
func csmAccountRoot(homeBase string) string {
	home := filepath.Clean(strings.TrimSpace(homeBase))
	if !filepath.IsAbs(home) || home == "/" ||
		strings.ContainsAny(home, `*?[\`) || strings.IndexFunc(home, unicode.IsControl) >= 0 {
		return ""
	}
	return home + "/*/public_html"
}

// writeCSMManagedFile records unfinished work before publishing a managed
// file. Re-rendering verifies or repairs the desired bytes on every attempt;
// a pending marker alone never authorizes arbitrary on-disk content. Markers
// survive validation, rehash and restart failures, and are ignored by CSM and
// systemd because their names end in .pending, not .yaml or .conf.
func writeCSMManagedFile(path string, body []byte, mode os.FileMode) (bool, error) {
	marker := path + ".pending"
	_, pendingErr := os.Stat(marker)
	if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
		return false, fmt.Errorf("csm: read pending update: %w", pendingErr)
	}
	existing, err := os.ReadFile(path) // #nosec G304 -- agent-managed CSM file, regenerated on every attempt
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("csm: read managed file: %w", err)
	}
	if err == nil && bytes.Equal(existing, body) {
		info, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if info.Mode().Perm() == mode.Perm() {
			if pendingErr == nil {
				return true, syncDir(filepath.Dir(path))
			}
			return false, nil
		}
	}
	if _, err := writeIfChanged(marker, []byte("pending\n"), 0600); err != nil {
		return false, fmt.Errorf("csm: record pending update: %w", err)
	}
	// Persist the marker and its directory entry before publishing the file.
	if err := syncCSMPaths(marker, filepath.Dir(marker)); err != nil {
		return false, fmt.Errorf("csm: sync pending update: %w", err)
	}
	if _, err := writeIfChanged(path, body, mode); err != nil {
		return false, err
	}
	return true, nil
}

// syncCSMPaths flushes agent-managed CSM files and directories to disk.
func syncCSMPaths(names ...string) error {
	for _, name := range names {
		f, err := os.Open(name) // #nosec G304 -- agent-managed CSM files and their directories
		if err != nil {
			return err
		}
		syncErr := f.Sync()
		closeErr := f.Close()
		if err := errors.Join(syncErr, closeErr); err != nil {
			return err
		}
	}
	return nil
}

// completeCSMWrites acknowledges updates only after service reconciliation
// succeeds. A failed cleanup leaves safe, repeatable work for the next boot.
func completeCSMWrites(paths ...string) error {
	for _, path := range paths {
		if err := os.Remove(path + ".pending"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("csm: clear pending update: %w", err)
		}
	}
	return nil
}

// writeIfChanged renders body to path with mode, returning true only when the
// rendered bytes differ from what's already on disk. Skipping the rewrite when
// content is identical avoids inode churn that would otherwise force a CSM
// service restart on every bootstrap run.
func writeIfChanged(path string, body []byte, mode os.FileMode) (bool, error) {
	if existing, err := os.ReadFile(path); err == nil { // #nosec G304 -- agent-managed path
		if bytes.Equal(existing, body) {
			if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm() == mode.Perm() {
				return false, syncDir(filepath.Dir(path))
			}
		}
	}
	if err := atomicWrite(path, body, mode); err != nil {
		return false, err
	}
	return true, nil
}

// resolveCSMAgentID returns the CSM-facing agent identifier. Caller
// passes the agent_id already loaded from the bbolt state store; we
// avoid re-opening the DB here because the agent's main process
// already holds an exclusive flock on it (bbolt does file-level
// locking) and a second Open would deadlock the bootstrap goroutine.
// Falls back to the hostname when no agent_id is registered yet
// (first-boot, pre-bootstrap mode).
func resolveCSMAgentID(agentID string) string {
	if id := strings.TrimSpace(agentID); id != "" {
		return id
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		return "phpanel-agent"
	}
	return hostname
}

func csmPanelBaseURL(cfg *config.Config) (string, error) {
	raw := strings.TrimSpace(cfg.Provisioners.Security.CSMConfig.PanelBaseURL)
	if raw == "" {
		raw = panelBaseFromEndpoint(cfg.Control.PanelEndpoint)
	}
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("csm panel_base_url must be an absolute URL, got %q", raw)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("csm panel_base_url must use http or https, got %q", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func panelBaseFromEndpoint(endpoint string) string {
	host := endpointHost(endpoint)
	if host == "" {
		return ""
	}
	return "https://" + hostForURL(host)
}

func csmPanelHost(cfg *config.Config, panelBase string) string {
	if panelBase != "" {
		if u, err := url.Parse(panelBase); err == nil {
			return u.Hostname()
		}
	}
	return endpointHost(cfg.Control.PanelEndpoint)
}

func endpointHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	if strings.Contains(endpoint, "://") {
		if u, err := url.Parse(endpoint); err == nil {
			return u.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(endpoint, "[]")
}

func hostForURL(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func isUUID(value string) bool {
	_, err := uuid.Parse(strings.TrimSpace(value))
	return err == nil
}

func joinURLPath(base, path string) string {
	if base == "" {
		return ""
	}
	return strings.TrimRight(base, "/") + path
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func containsString(values []string, needle string) bool {
	for _, v := range values {
		if v == needle {
			return true
		}
	}
	return false
}

// endpointPort returns the port of a host:port endpoint, such as the
// panel's ControlService address or the DAV listen address. Empty when
// the endpoint is unset or carries no usable port; the caller then
// declares no firewall rule rather than guessing one.
func endpointPort(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	parsed, err := strconv.ParseUint(port, 10, 16)
	if err != nil || parsed == 0 {
		return ""
	}
	return strconv.FormatUint(parsed, 10)
}
