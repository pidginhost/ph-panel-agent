package knot

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ZoneExpiryWarning is how close a secondary zone may get to its SOA
// expire before the agent reports that transfers from the primary are
// failing.
const ZoneExpiryWarning = time.Hour

// ZoneHealthInfo holds health status for a single zone.
type ZoneHealthInfo struct {
	Zone      string // "example.com"
	Type      string // "master" or "slave"
	Serial    uint32
	NextEvent string // "notify", "refresh", "none"
	ExpiresIn uint32 // seconds until zone expires (secondary only, 0 if N/A)
	// ExpiryDue is set when the expire event is already due or running:
	// the zone is being expired now.
	ExpiryDue bool
	// Empty is set when Knot holds no contents for the zone (serial "-"):
	// it was never transferred, or it expired.
	Empty   bool
	Details map[string]string
}

// Expiring reports whether z is a secondary zone within ZoneExpiryWarning
// of its SOA expire, past it, or without contents awaiting a transfer.
func (z ZoneHealthInfo) Expiring() bool {
	if z.Type != "slave" {
		return false
	}
	return z.Empty || z.ExpiryDue || (z.ExpiresIn > 0 && time.Duration(z.ExpiresIn)*time.Second < ZoneExpiryWarning)
}

// ZoneHealth returns health info for all configured zones.
func (p *Provisioner) ZoneHealth(ctx context.Context) ([]ZoneHealthInfo, error) {
	res, err := p.exec.Run(ctx, "knotc", "zone-status")
	if err != nil {
		return nil, fmt.Errorf("zone-status: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("zone-status failed (exit %d): %s", res.ExitCode, res.Stderr)
	}
	return ParseZoneHealth(res.Stdout)
}

// ParseZoneHealth parses `knotc zone-status` output into health info.
//
// Knot 3.x prints one line per zone, "[zone.]" followed by " key: value"
// items joined by " |", and leaves out items whose value is "-" except
// serial. The expire event is the "expiration" item; its value is a time
// relative to now (see parseKnotRelativeTime) or, once due, pending(...),
// running(...) or frozen(...). A malformed snapshot returns no partial data.
func ParseZoneHealth(output string) ([]ZoneHealthInfo, error) {
	var zones []ZoneHealthInfo
	seen := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "[") {
			return nil, fmt.Errorf("zone-status: unrecognized status line")
		}
		closeBracket := strings.Index(line, "]")
		if closeBracket < 2 {
			return nil, fmt.Errorf("zone-status: malformed zone name")
		}
		name := strings.TrimSuffix(strings.ToLower(line[1:closeBracket]), ".")
		if name == "" || seen[name] {
			return nil, fmt.Errorf("zone-status: empty or duplicate zone name")
		}
		seen[name] = true
		hasSerial := false
		fields := make(map[string]bool)

		info := ZoneHealthInfo{Zone: name, Details: map[string]string{}}

		rest := line[closeBracket+1:]
		for _, part := range strings.Split(rest, "|") {
			part = strings.TrimSpace(part)
			key, val, ok := strings.Cut(part, ":")
			if !ok {
				return nil, fmt.Errorf("zone-status: malformed field for %s", name)
			}
			key = strings.TrimSpace(key)
			val = strings.TrimSpace(val)
			if key == "" || val == "" || fields[key] {
				return nil, fmt.Errorf("zone-status: empty or duplicate field for %s", name)
			}
			fields[key] = true

			switch key {
			case "role", "type":
				if (val != "master" && val != "slave") || (info.Type != "" && info.Type != val) {
					return nil, fmt.Errorf("zone-status: invalid role for %s", name)
				}
				info.Type = val
			case "serial":
				hasSerial = true
				if val == "-" {
					info.Empty = true
				} else if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					info.Serial = uint32(n)
				} else {
					return nil, fmt.Errorf("zone-status: invalid serial for %s", name)
				}
			case "next-event":
				info.NextEvent = val
			case "expires-in":
				if n, err := strconv.ParseUint(val, 10, 32); err == nil {
					info.ExpiresIn = uint32(n)
				} else {
					return nil, fmt.Errorf("zone-status: invalid expiry for %s", name)
				}
			case "expiration":
				var valid bool
				info.ExpiresIn, info.ExpiryDue, valid = parseExpiration(val)
				if !valid {
					return nil, fmt.Errorf("zone-status: invalid expiration for %s", name)
				}
			default:
				if val != "" {
					info.Details[key] = val
				}
			}
		}

		if info.Type == "" || !hasSerial {
			return nil, fmt.Errorf("zone-status: missing role or serial for %s", name)
		}
		zones = append(zones, info)
	}
	return zones, nil
}

// parseExpiration distinguishes an absent schedule from an unreadable value.
func parseExpiration(val string) (seconds uint32, due, valid bool) {
	if val == "-" || val == "not scheduled" {
		return 0, false, true
	}
	for _, state := range []string{"pending(", "running(", "frozen("} {
		if offset, ok := strings.CutPrefix(val, state); ok {
			offset, closed := strings.CutSuffix(offset, ")")
			if !closed {
				return 0, false, false
			}
			if past, ok := strings.CutPrefix(offset, "-"); ok {
				offset = "+" + past
			}
			_, valid := parseKnotRelativeTime(offset)
			return 0, valid, valid
		}
	}
	left, ok := parseKnotRelativeTime(val)
	if !ok {
		return 0, false, false
	}
	if left <= 0 {
		return 0, true, true
	}
	return uint32(min(left, math.MaxUint32)), false, true // #nosec G115 -- clamped to the uint32 range on this line
}

// knotTimeUnits are the units of Knot's mixed time format
// (unit_names_mixed in src/contrib/time.c).
var knotTimeUnits = map[byte]int64{
	'Y': 365 * 86400,
	'M': 30 * 86400,
	'D': 86400,
	'h': 3600,
	'm': 60,
	's': 1,
}

// parseKnotRelativeTime parses a future time in Knot's mixed format, such
// as "+6D23h59m42s", into seconds.
func parseKnotRelativeTime(val string) (int64, bool) {
	rest, ok := strings.CutPrefix(val, "+")
	if !ok || rest == "" {
		return 0, false
	}
	var total int64
	for rest != "" {
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == 0 || digits == len(rest) {
			return 0, false
		}
		unit, ok := knotTimeUnits[rest[digits]]
		if !ok {
			return 0, false
		}
		n, err := strconv.ParseInt(rest[:digits], 10, 64)
		if err != nil || n > (math.MaxInt64-total)/unit {
			return 0, false
		}
		total += n * unit
		rest = rest[digits+1:]
	}
	return total, true
}
