package provisioner

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSysDevBlock lays out /sys/dev/block for disk vda (253:0) holding
// partition vda1 (253:1), with the same symlinks the kernel creates.
func fakeSysDevBlock(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	disk := filepath.Join(root, "devices", "vda")
	part := filepath.Join(disk, "vda1")
	require.NoError(t, os.MkdirAll(part, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(disk, "dev"), []byte("253:0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(part, "dev"), []byte("253:1\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(part, "partition"), []byte("1\n"), 0o600))
	block := filepath.Join(root, "dev", "block")
	require.NoError(t, os.MkdirAll(block, 0o755))
	require.NoError(t, os.Symlink("../../devices/vda", filepath.Join(block, "253:0")))
	require.NoError(t, os.Symlink("../../devices/vda/vda1", filepath.Join(block, "253:1")))
	return block
}

// io.max rejects a partition with ENODEV, which failed the system stage of
// every tenant whose home sits on a partition.
func TestWholeDiskDeviceMapsPartitionToDisk(t *testing.T) {
	got, err := wholeDiskDevice(fakeSysDevBlock(t), Device{Major: 253, Minor: 1})
	require.NoError(t, err)
	assert.Equal(t, Device{Major: 253, Minor: 0}, got)
}

func TestWholeDiskDeviceKeepsWholeDisk(t *testing.T) {
	got, err := wholeDiskDevice(fakeSysDevBlock(t), Device{Major: 253, Minor: 0})
	require.NoError(t, err)
	assert.Equal(t, Device{Major: 253, Minor: 0}, got)
}

func TestWholeDiskDeviceFailsForUnknownDevice(t *testing.T) {
	_, err := wholeDiskDevice(fakeSysDevBlock(t), Device{Major: 8, Minor: 0})
	assert.Error(t, err)
}

func TestWholeDiskDeviceClasses(t *testing.T) {
	for _, tt := range []struct {
		name      string
		disk      string
		partition string
		device    Device
		parent    Device
	}{
		{"virtio partition", "pci/virtio0/block/vda", "vda1", Device{253, 1}, Device{253, 0}},
		{"SCSI partition", "pci/host0/target0/block/sda", "sda1", Device{8, 1}, Device{8, 0}},
		{"NVMe partition", "pci/nvme/nvme0/nvme0n1", "nvme0n1p1", Device{259, 1}, Device{259, 0}},
		{"loop partition", "virtual/block/loop0", "loop0p1", Device{259, 2}, Device{7, 0}},
		{"md partition", "virtual/block/md0", "md0p1", Device{259, 3}, Device{9, 0}},
		{"device mapper LVM", "virtual/block/dm-0", "", Device{252, 0}, Device{252, 0}},
		{"md RAID", "virtual/block/md0", "", Device{9, 0}, Device{9, 0}},
		{"whole NVMe", "pci/nvme/nvme0/nvme0n1", "", Device{259, 0}, Device{259, 0}},
		{"whole loop", "virtual/block/loop0", "", Device{7, 0}, Device{7, 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			block := filepath.Join(root, "dev", "block")
			disk := filepath.Join(root, "devices", tt.disk)
			dir := filepath.Join(disk, tt.partition)
			require.NoError(t, os.MkdirAll(block, 0o755))
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(disk, "dev"), []byte(fmt.Sprintf("%d:%d\n", tt.parent.Major, tt.parent.Minor)), 0o600))
			if tt.partition != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "dev"), []byte(fmt.Sprintf("%d:%d\n", tt.device.Major, tt.device.Minor)), 0o600))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "partition"), []byte("1\n"), 0o600))
			}
			target, err := filepath.Rel(block, dir)
			require.NoError(t, err)
			require.NoError(t, os.Symlink(target, filepath.Join(block, fmt.Sprintf("%d:%d", tt.device.Major, tt.device.Minor))))

			got, err := wholeDiskDevice(block, tt.device)
			require.NoError(t, err)
			assert.Equal(t, tt.parent, got)
		})
	}
}

func TestWholeDiskDeviceRejectsMalformedParent(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"missing minor", "253:"},
		{"negative", "253:-1\n"},
		{"overflow", "253:4294967296\n"},
		{"major overflow", "4294967296:0\n"},
		{"trailing text", "253:0junk\n"},
		{"extra field", "253:0 1\n"},
		{"multiple devices", "253:0\n8:0\n"},
		{"no block device", "0:0\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := fakeSysDevBlock(t)
			diskFile := filepath.Join(block, "253:0", "dev")
			require.NoError(t, os.WriteFile(diskFile, []byte(tt.raw), 0o600))
			got, err := wholeDiskDevice(block, Device{253, 1})
			require.Error(t, err)
			assert.Zero(t, got, "failed resolution must not return a usable device")
		})
	}
}

func TestWholeDiskDeviceResolutionErrors(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, block string) string
	}{
		{"missing sysfs", func(t *testing.T, block string) string {
			return filepath.Join(t.TempDir(), "missing", "dev", "block")
		}},
		{"dangling device link", func(t *testing.T, block string) string {
			require.NoError(t, os.RemoveAll(filepath.Join(block, "253:0", "vda1")))
			return block
		}},
		{"missing parent dev", func(t *testing.T, block string) string {
			require.NoError(t, os.Remove(filepath.Join(block, "253:0", "dev")))
			return block
		}},
		{"unreadable parent dev", func(t *testing.T, block string) string {
			path := filepath.Join(block, "253:0", "dev")
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Mkdir(path, 0o755))
			return block
		}},
		{"partition inspection error", func(t *testing.T, block string) string {
			path := filepath.Join(block, "253:1", "partition")
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Symlink("partition", path))
			return block
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := tt.setup(t, fakeSysDevBlock(t))
			got, err := wholeDiskDevice(block, Device{253, 1})
			require.Error(t, err)
			assert.Zero(t, got)
		})
	}
}
