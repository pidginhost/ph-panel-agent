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
	// accepted is set for a file on trial only, see recordTrial.
	accepted func()
}

// NewConfigChange starts recording one locked mutation.
func NewConfigChange() *ConfigChange { return &ConfigChange{} }

// Record adds a mutation the caller made itself. undo restores the state
// before it and redo applies it again.
func (c *ConfigChange) Record(undo, redo func() error) {
	if c != nil {
		c.steps = append(c.steps, changeStep{undo: undo, redo: redo})
	}
}

// recordTrial adds a file that may stay on disk only once nginx -t passed
// with it in place. accepted runs then; undo restores the state before the
// file, and withdraw replaces it with content known to be good. After a
// failed check the file never comes back, where other files do: withdraw is
// its redo, and runs as well when the check could not tell.
func (c *ConfigChange) recordTrial(undo, withdraw func() error, accepted func()) {
	if c != nil {
		c.steps = append(c.steps, changeStep{undo: undo, redo: withdraw, accepted: accepted})
	}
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
// only when the first check passed.
func (c *ConfigChange) Validate(ctx context.Context, plat platform.Platform) error {
	if plat == nil {
		c.accept()
		return nil
	}
	err := ValidateNode(ctx, plat)
	if err == nil {
		c.accept()
		return nil
	}
	err = fmt.Errorf("validate nginx config: %w", err)
	if !c.Unvalidated() {
		return err
	}
	if !errors.Is(err, platform.ErrServiceConfigRejected) {
		return errors.Join(err, c.withdrawTrials())
	}
	defer c.reset()
	if undoErr := c.apply(true); undoErr != nil {
		return errors.Join(err, fmt.Errorf("restore previous nginx config: %w", undoErr), c.withdrawTrials())
	}
	recheckErr := ValidateNode(ctx, plat)
	if recheckErr == nil || !errors.Is(recheckErr, platform.ErrServiceConfigRejected) {
		if recheckErr != nil {
			err = errors.Join(err, fmt.Errorf("recheck previous nginx config: %w", recheckErr))
		}
		return fmt.Errorf("%w: %w", ErrConfigReverted, err)
	}
	if redoErr := c.apply(false); redoErr != nil {
		return errors.Join(err, fmt.Errorf("reapply nginx config: %w", redoErr))
	}
	return errors.Join(err, fmt.Errorf("previous nginx config also fails validation: %w", recheckErr))
}

// accept ends the change once nginx -t passed with it in place.
func (c *ConfigChange) accept() {
	if c == nil {
		return
	}
	for _, step := range c.steps {
		if step.accepted != nil {
			step.accepted()
		}
	}
	c.reset()
}

// withdrawTrials replaces the files on trial and leaves the others. A
// caller that gives a change up before Validate runs it; repeating it is
// harmless.
func (c *ConfigChange) withdrawTrials() error {
	if c == nil {
		return nil
	}
	var errs []error
	for _, step := range c.steps {
		if step.accepted != nil {
			errs = append(errs, step.redo())
		}
	}
	return errors.Join(errs...)
}

func (c *ConfigChange) reset() {
	if c != nil {
		c.steps = nil
	}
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
