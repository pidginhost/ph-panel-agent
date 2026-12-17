package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/update"
)

// runCheckRollback tells the rollback unit whether it may restore the
// previous agent binary, subject to the DNS and node profile floors. The binary's version comes from its build
// information; it is never run. The agent is down when the unit runs, so
// the state database is free; a database still in use counts as enrolled.
func runCheckRollback(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("check-rollback", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configFlag := flags.String("config", defaultConfigPath, "agent config path")
	binaryFlag := flags.String("binary", "", "previous agent binary")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitValidationErr
	}
	if flags.NArg() > 0 || strings.TrimSpace(*binaryFlag) == "" {
		fmt.Fprintln(stderr, "check-rollback: --binary is required")
		return exitValidationErr
	}
	version := update.BinaryVersion(*binaryFlag)
	enrolled := func() (bool, error) { return readMarker(*configFlag, dnscluster.ReadEnrolled) }
	profiled := func() (bool, error) {
		if requested, err := config.ProfileRequested(*configFlag); requested || err != nil {
			return requested, err
		}
		return readMarker(*configFlag, func(store *state.Store) (bool, error) {
			profile, err := store.NodeProfile()
			return profile != "", err
		})
	}
	if err := update.CheckNodeFloor(version, enrolled, profiled); err != nil {
		fmt.Fprintf(stderr, "check-rollback: rollback to %q refused: %v\n", version, err)
		return exitValidationErr
	}
	return exitOK
}

// A missing state database means a node that never ran.
func readMarker(configPath string, read func(*state.Store) (bool, error)) (bool, error) {
	// Only state.path: the agent that just failed may have refused a key the
	// previous version still reads, and that must not block its rollback.
	statePath, err := config.StatePath(configPath)
	if err != nil {
		return false, fmt.Errorf("load config: %w", err)
	}
	if _, err := os.Lstat(statePath); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	store, err := state.OpenReadOnly(statePath, time.Second)
	if err != nil {
		return false, fmt.Errorf("open state %s: %w", statePath, err)
	}
	defer store.Close()
	return read(store)
}
