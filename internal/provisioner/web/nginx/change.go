package nginx

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// Callers use ErrConfigReverted to restore pending reload state after a
// rejected change has been put back, even if its recheck could not run.
var ErrConfigReverted = errors.New("nginx config change reverted")

// errRecheck marks, along with ErrConfigReverted, a change whose recheck
// could not run: what nginx refused may not be the change's doing.
var errRecheck = errors.New("recheck previous nginx config")

// ConfigChange records config and certificate renewal state for one locked
// mutation. nginx -t reads every vhost on the node, so a rejected file blocks
// other tenants. Validate puts the previous files back before the config lock is
// released, so the failure stays with the pass that caused it. A nil
// *ConfigChange writes without recording.
type ConfigChange struct {
	steps []changeStep
}

type changeStep struct {
	undo, redo func() error
	// accept and end are set for a file on trial only, see recordTrial.
	accept func() error
	end    func()
}

// NewConfigChange starts recording one locked mutation; the caller holds
// LockConfigMutation. Static rules a killed agent left unchecked are
// replaced now, before the change writes anything: its own check must not.
func NewConfigChange() *ConfigChange {
	recoverGuardedRules()
	return &ConfigChange{}
}

// Record adds a mutation the caller made itself. undo restores the state
// before it and redo applies it again.
func (c *ConfigChange) Record(undo, redo func() error) {
	if c != nil {
		c.steps = append(c.steps, changeStep{undo: undo, redo: redo})
	}
}

// recordTrial adds a file that may stay on disk only once nginx -t passed
// with it in place. accept runs then, and fails when the file is not what
// is on disk; undo restores the state before the file, and withdraw
// replaces it with content known to be good. After a failed check the file
// never comes back, where other files do: withdraw is its redo, and runs as
// well when the check could not tell. end runs once, last, however the
// change ends. c is never nil here: a trial needs the check that ends it.
func (c *ConfigChange) recordTrial(undo, withdraw, accept func() error, end func()) {
	c.steps = append(c.steps, changeStep{undo: undo, redo: withdraw, accept: accept, end: end})
}

// Unvalidated reports whether the change holds files nginx -t has not
// checked yet.
func (c *ConfigChange) Unvalidated() bool { return c != nil && len(c.steps) > 0 }

// Write installs content at path through provisioner.WriteFileIfChanged and
// records the entry it replaced.
func (c *ConfigChange) Write(path string, content []byte, mode fs.FileMode) (bool, error) {
	if c == nil {
		return provisioner.WriteFileIfChanged(path, content, mode)
	}
	undo, err := snapshotEntry(path)
	if err != nil {
		return false, err
	}
	changed, err := provisioner.WriteFileIfChanged(path, content, mode)
	if changed {
		c.Record(undo, func() error {
			_, err := provisioner.WriteFileIfChanged(path, content, mode)
			return err
		})
	}
	return changed, err
}

// Remove deletes path if it exists and records what it removed.
func (c *ConfigChange) Remove(path string) (bool, error) {
	if c == nil {
		return removeFileIfExists(path)
	}
	undo, err := snapshotEntry(path)
	if err != nil {
		return false, err
	}
	removed, err := removeFileIfExists(path)
	if removed {
		c.Record(undo, func() error {
			_, err := removeFileIfExists(path)
			return err
		})
	}
	return removed, err
}

// Validate runs nginx -t over the node's config. When it fails, the
// recorded files are put back and the check runs again. If the previous
// config passes, the change is dropped and the error wraps
// ErrConfigReverted. If it fails too, the node was already invalid and the
// revert cannot make it valid, so the change is applied again: that lets
// independent fixes to several broken vhosts each land, where reverting
// every one of them would keep the node invalid forever. An execution failure
// cannot establish whether either config is invalid. Files on trial stay
// only when the first check passed. The change ends here in every case.
func (c *ConfigChange) Validate(ctx context.Context, plat platform.Platform) error {
	if !c.Unvalidated() {
		if plat == nil {
			return nil
		}
		if err := ValidateNode(ctx, plat); err != nil {
			return fmt.Errorf("validate nginx config: %w", err)
		}
		return nil
	}
	defer c.reset()
	var err error
	if plat != nil {
		err = checkNode(ctx, plat)
	}
	if err == nil {
		if err := c.accept(); err != nil {
			return errors.Join(err, c.withdrawTrials())
		}
		return nil
	}
	err = fmt.Errorf("validate nginx config: %w", err)
	if !errors.Is(err, platform.ErrServiceConfigRejected) {
		return errors.Join(err, c.withdrawTrials())
	}
	if undoErr := c.apply(true); undoErr != nil {
		return errors.Join(err, fmt.Errorf("restore previous nginx config: %w", undoErr), c.withdrawTrials())
	}
	recheckErr := checkNode(ctx, plat)
	if recheckErr == nil || !errors.Is(recheckErr, platform.ErrServiceConfigRejected) {
		if recheckErr != nil {
			err = errors.Join(err, fmt.Errorf("%w: %w", errRecheck, recheckErr))
		}
		return fmt.Errorf("%w: %w", ErrConfigReverted, err)
	}
	if redoErr := c.apply(false); redoErr != nil {
		return errors.Join(err, fmt.Errorf("reapply nginx config: %w", redoErr))
	}
	return errors.Join(err, fmt.Errorf("previous nginx config also fails validation: %w", recheckErr))
}

// accept keeps the files on trial, once nginx -t passed with them in place.
func (c *ConfigChange) accept() error {
	var errs []error
	for _, step := range c.steps {
		if step.accept != nil {
			errs = append(errs, step.accept())
		}
	}
	return errors.Join(errs...)
}

// withdrawTrials replaces the files on trial and leaves the others.
func (c *ConfigChange) withdrawTrials() error {
	var errs []error
	for _, step := range c.steps {
		if step.accept != nil {
			errs = append(errs, step.redo())
		}
	}
	return errors.Join(errs...)
}

// abandon ends a change its caller gives up before Validate: what it wrote
// stays, except the files on trial. After Validate it does nothing. Like
// recordTrial it needs a change, not nil.
func (c *ConfigChange) abandon() error {
	defer c.reset()
	return c.withdrawTrials()
}

func (c *ConfigChange) reset() {
	for _, step := range c.steps {
		if step.end != nil {
			step.end()
		}
	}
	c.steps = nil
}

// apply runs every undo in reverse order, or every redo in order, and keeps
// going past failures so one bad entry does not strand the others.
func (c *ConfigChange) apply(undo bool) error {
	var errs []error
	for i := range c.steps {
		if undo {
			errs = append(errs, c.steps[len(c.steps)-1-i].undo())
		} else {
			errs = append(errs, c.steps[i].redo())
		}
	}
	return errors.Join(errs...)
}

// snapshotEntry captures path as it is now and returns a function that puts
// it back. A symbolic link is recorded as a link, never followed.
func snapshotEntry(path string) (func() error, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return func() error {
			_, err := removeFileIfExists(path)
			return err
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			return nil, fmt.Errorf("read link %s: %w", path, err)
		}
		return func() error { return provisioner.ReplaceWithSymlink(target, path) }, nil
	case info.Mode().IsRegular():
		data, err := os.ReadFile(path) // #nosec G304 -- agent-managed nginx config path, read under the config lock
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		mode := info.Mode().Perm()
		return func() error {
			_, err := provisioner.WriteFileIfChanged(path, data, mode)
			return err
		}, nil
	default:
		return nil, fmt.Errorf("%s is not a regular file or symbolic link", path)
	}
}
