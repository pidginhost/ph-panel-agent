package platform

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

var debianLike = map[string]bool{
	"debian": true, "ubuntu": true,
}

var rhelLike = map[string]bool{
	"rhel": true, "centos": true, "almalinux": true, "rocky": true, "fedora": true,
}

// Detect reads /etc/os-release on the current system.
func Detect() (Platform, error) {
	return DetectFromFile("/etc/os-release")
}

// DetectFromFile reads an os-release file and returns the appropriate Platform.
func DetectFromFile(path string) (Platform, error) {
	f, err := os.Open(path) // #nosec G304 -- path is /etc/os-release or a test fixture; agent-controlled
	if err != nil {
		return nil, fmt.Errorf("open os-release: %w", err)
	}
	defer f.Close()

	fields := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[k] = strings.Trim(v, "\"")
	}

	id := fields["ID"]
	version := fields["VERSION_ID"]
	idLike := fields["ID_LIKE"]

	exec := NewRealExecutor()

	if debianLike[id] {
		return NewDebianProvider(id, version, exec), nil
	}
	if rhelLike[id] {
		return NewRHELProvider(id, version, exec), nil
	}
	// Check ID_LIKE for derivatives
	for _, like := range strings.Fields(idLike) {
		if debianLike[like] {
			return NewDebianProvider(id, version, exec), nil
		}
		if rhelLike[like] {
			return NewRHELProvider(id, version, exec), nil
		}
	}

	return nil, fmt.Errorf("unsupported OS: %s", id)
}
