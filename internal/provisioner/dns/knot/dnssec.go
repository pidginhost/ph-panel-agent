package knot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// DNSSECStatusInfo is the operator-facing DNSSEC state for one zone.
type DNSSECStatusInfo struct {
	Zone       string
	Enabled    bool
	Policy     string
	DSRecords  []string
	KeySummary []string
}

// DNSSECStatus reads the zone's signing switch, optional policy, and
// key material the operator needs to publish DS records at the parent.
func (p *Provisioner) DNSSECStatus(ctx context.Context, zone string) (DNSSECStatusInfo, error) {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	if err := validateZone(zone); err != nil {
		return DNSSECStatusInfo{}, err
	}

	enabled, err := p.readDNSSECSigning(ctx, zone)
	if err != nil {
		return DNSSECStatusInfo{}, err
	}
	policy, err := p.readDNSSECPolicy(ctx, zone)
	if err != nil {
		return DNSSECStatusInfo{}, err
	}

	status := DNSSECStatusInfo{
		Zone:    zone,
		Enabled: enabled,
		Policy:  policy,
	}
	if !enabled {
		return status, nil
	}

	ds, err := p.keymgrLines(ctx, zone, "ds")
	if err != nil {
		return DNSSECStatusInfo{}, err
	}
	keys, err := p.keymgrLines(ctx, zone, "list")
	if err != nil {
		return DNSSECStatusInfo{}, err
	}
	status.DSRecords = ds
	status.KeySummary = keys
	return status, nil
}

// SetDNSSEC reconciles Knot's per-zone DNSSEC signing switch. When
// enabling, Knot signs the zone immediately so DS records can be read
// back in the same workflow.
func (p *Provisioner) SetDNSSEC(ctx context.Context, zone string, enabled bool, policy string) (DNSSECStatusInfo, error) {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	if err := validateZone(zone); err != nil {
		return DNSSECStatusInfo{}, err
	}
	policy = strings.TrimSpace(policy)
	if policy != "" {
		if err := validateKnotID("dnssec policy", policy); err != nil {
			return DNSSECStatusInfo{}, err
		}
	}

	if err := p.withConfLock(ctx, func() error {
		if err := p.refuseSecondary(zone); err != nil {
			return err
		}
		_, err := p.confTxnLocked(ctx, func() error { return p.setDNSSECSigning(ctx, zone, enabled, policy) })
		return err
	}); err != nil {
		return DNSSECStatusInfo{}, err
	}

	zoneWithDot := ensureTrailingDot(zone)
	if enabled {
		if err := p.runKnotc(ctx, "-b", "zone-sign", zoneWithDot); err != nil {
			return DNSSECStatusInfo{}, err
		}
	} else if err := p.runKnotc(ctx, "zone-reload", zoneWithDot); err != nil {
		return DNSSECStatusInfo{}, err
	}

	return p.DNSSECStatus(ctx, zone)
}

func (p *Provisioner) setDNSSECSigning(ctx context.Context, zone string, enabled bool, policy string) error {
	if enabled {
		if err := p.runKnotcInTxn(ctx, "conf-set", fmt.Sprintf("zone[%s].dnssec-signing", zone), "on"); err != nil {
			return err
		}
		if policy != "" {
			return p.runKnotcInTxn(ctx, "conf-set", fmt.Sprintf("zone[%s].dnssec-policy", zone), policy)
		}
		return nil
	}
	if err := p.runKnotcInTxn(ctx, "conf-set", fmt.Sprintf("zone[%s].dnssec-signing", zone), "off"); err != nil {
		return err
	}
	return p.runKnotcInTxnAllowMissing(ctx, "conf-unset", fmt.Sprintf("zone[%s].dnssec-policy", zone))
}

// RotateDNSSECKey asks Knot to start an immediate KSK or ZSK rollover.
func (p *Provisioner) RotateDNSSECKey(ctx context.Context, zone, keyType string) error {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	if err := validateZone(zone); err != nil {
		return err
	}
	keyType = strings.ToLower(strings.TrimSpace(keyType))
	if keyType != "ksk" && keyType != "zsk" {
		return fmt.Errorf("key_type must be ksk or zsk")
	}
	return p.withZoneKeys(ctx, zone, func() error {
		return p.runKnotc(ctx, "-b", "zone-key-rollover", ensureTrailingDot(zone), keyType)
	})
}

// ConfirmDNSSECKSKSubmitted tells Knot the parent DS has been
// published for a pending KSK rollover.
func (p *Provisioner) ConfirmDNSSECKSKSubmitted(ctx context.Context, zone string, parentDSTTLSeconds uint32) error {
	zone = strings.TrimSuffix(strings.TrimSpace(zone), ".")
	if err := validateZone(zone); err != nil {
		return err
	}
	args := []string{"zone-ksk-submitted", ensureTrailingDot(zone)}
	if parentDSTTLSeconds > 0 {
		args = append(args, "+ttl", strconv.FormatUint(uint64(parentDSTTLSeconds), 10))
	}
	return p.withZoneKeys(ctx, zone, func() error { return p.runKnotc(ctx, args...) })
}

// withZoneKeys runs a DNSSEC key command holding the zone's transaction
// slot, which a cluster apply waits for, after refusing a secondary copy:
// its signatures come from the primary.
func (p *Provisioner) withZoneKeys(ctx context.Context, zone string, run func() error) error {
	release, err := knotctl.Transactions.Zone(ctx, ensureTrailingDot(zone))
	if err != nil {
		return fmt.Errorf("wait for Knot zone %s: %w", zone, err)
	}
	defer release()
	if err := p.refuseSecondary(zone); err != nil {
		return err
	}
	return run()
}

func (p *Provisioner) readDNSSECSigning(ctx context.Context, zone string) (bool, error) {
	res, err := p.exec.Run(ctx, "knotc", "conf-read", fmt.Sprintf("zone[%s].dnssec-signing", zone))
	if err != nil {
		return false, fmt.Errorf("read dnssec-signing: %w", err)
	}
	if res.ExitCode != 0 {
		if knotConfigNotFound(res) {
			return false, nil
		}
		return false, fmt.Errorf("read dnssec-signing failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	value := strings.ToLower(strings.TrimSpace(res.Stdout))
	return value == "on" || value == "true" || value == "yes", nil
}

func (p *Provisioner) readDNSSECPolicy(ctx context.Context, zone string) (string, error) {
	res, err := p.exec.Run(ctx, "knotc", "conf-read", fmt.Sprintf("zone[%s].dnssec-policy", zone))
	if err != nil {
		return "", fmt.Errorf("read dnssec-policy: %w", err)
	}
	if res.ExitCode != 0 {
		return "", nil
	}
	value := strings.TrimSpace(res.Stdout)
	if value == "-" {
		return "", nil
	}
	return value, nil
}

func (p *Provisioner) keymgrLines(ctx context.Context, zone, action string) ([]string, error) {
	res, err := p.exec.Run(ctx, "keymgr", ensureTrailingDot(zone), action)
	if err != nil {
		return nil, fmt.Errorf("keymgr %s: %w", action, err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("keymgr %s failed (exit %d): %s", action, res.ExitCode, knotctl.Output(res))
	}
	return nonEmptyLines(res.Stdout), nil
}

func (p *Provisioner) runKnotc(ctx context.Context, args ...string) error {
	res, err := p.exec.Run(ctx, "knotc", args...)
	if err != nil {
		return fmt.Errorf("knotc %s: %w", strings.Join(args, " "), err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("knotc %s failed (exit %d): %s", strings.Join(args, " "), res.ExitCode, knotctl.Output(res))
	}
	return nil
}

func (p *Provisioner) runKnotcInTxn(ctx context.Context, args ...string) error {
	if len(args) < 2 {
		return errors.New("incomplete Knot configuration command")
	}
	if isKeySecret(args[1]) {
		switch {
		case args[0] == "conf-set" && len(args) == 3:
			return p.setSecretInTxn(ctx, args[1], args[2])
		case args[0] != "conf-unset" || len(args) != 2:
			return errors.New("invalid Knot key secret command")
		}
	}
	res, err := p.exec.Run(ctx, "knotc", args...)
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	if res.ExitCode != 0 {
		// A rejected secret is echoed in Knot's diagnostic, so neither output
		// stream is safe to include for this configuration item.
		if isKeySecret(args[1]) {
			return fmt.Errorf("%s failed (exit %d)", args[1], res.ExitCode)
		}
		return fmt.Errorf("%s failed (exit %d): %s", args[1], res.ExitCode, knotctl.Output(res))
	}
	return nil
}

func isKeySecret(item string) bool {
	return strings.HasPrefix(item, "key[") && strings.HasSuffix(item, "].secret")
}

// knotcSecretEnv is knotc's whole environment while it reads a secret.
// Interactive knotc saves every command, secret included, to
// $HOME/.knotc_history. A device cannot contain a history file.
var knotcSecretEnv = []string{"HOME=/dev/null", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}

// setSecretInTxn sets a TSIG secret through knotc's standard input, so it
// never appears in /proc/<pid>/cmdline. Reading its input, knotc answers
// each command with OK or an error that echoes the secret and exits 0, so
// the answer is checked and never reported.
func (p *Provisioner) setSecretInTxn(ctx context.Context, item, secret string) error {
	// The cluster protocol supplies one DNS label and a 32-byte key. Check
	// their encoded form before tokenizing them as a knotc command line.
	name := strings.TrimSuffix(strings.TrimPrefix(item, "key["), "].secret")
	if !validLabelRe.MatchString(name) || len(secret) != base64.StdEncoding.EncodedLen(32) {
		return errors.New("invalid Knot key name or secret")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(secret)
	if err != nil || len(raw) != 32 {
		return errors.New("invalid Knot key secret")
	}
	in, ok := p.exec.(platform.InputEnvExecutor)
	if !ok {
		return fmt.Errorf("conf-set %s: the executor cannot pass a secret on standard input", item)
	}
	res, err := in.RunInputEnv(ctx, knotcSecretEnv, "conf-set "+item+" "+secret+"\n", "knotc")
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("conf-set %s: %w", item, ctx.Err())
		}
		return fmt.Errorf("conf-set %s: cannot run knotc", item)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s failed (exit %d)", item, res.ExitCode)
	}
	if res.Stdout != "OK\n" {
		return fmt.Errorf("conf-set %s: knotc did not acknowledge the change", item)
	}
	return nil
}

func (p *Provisioner) runKnotcInTxnAllowMissing(ctx context.Context, args ...string) error {
	res, err := p.exec.Run(ctx, "knotc", args...)
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	if res.ExitCode != 0 && !knotConfigNotFound(res) {
		return fmt.Errorf("%s failed (exit %d): %s", args[1], res.ExitCode, knotctl.Output(res))
	}
	return nil
}

func knotConfigNotFound(res platform.CmdResult) bool {
	text := strings.ToLower(res.Stdout + "\n" + res.Stderr)
	return strings.Contains(text, "not found") || strings.Contains(text, "no such")
}

func ensureTrailingDot(zone string) string {
	if strings.HasSuffix(zone, ".") {
		return zone
	}
	return zone + "."
}

func nonEmptyLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
