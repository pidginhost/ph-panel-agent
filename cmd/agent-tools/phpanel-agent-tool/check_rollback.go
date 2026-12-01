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

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/update"
)

// runCheckRollback tells the rollback unit whether it may restore the
// previous agent binary: not when that binary is older than 1.2.0 and this
// node is in the DNS cluster. The binary's version comes from its build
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
	if err := update.CheckClusterFloor(version, func() (bool, error) { return enrolledAt(*configFlag) }); err != nil {
		fmt.Fprintf(stderr, "check-rollback: rollback to %q refused: %v\n", version, err)
		return exitValidationErr
	}
	return exitOK
}

// enrolledAt reads the DNS cluster enrollment marker of the agent
// configured at configPath. No state database means a node that never ran.
func enrolledAt(configPath string) (bool, error) {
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
	return dnscluster.ReadEnrolled(store)
}
