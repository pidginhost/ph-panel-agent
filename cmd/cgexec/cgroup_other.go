//go:build !linux

package main

import "fmt"

func (osSystem) AttachCgroup(_ string, _ int) error {
	return fmt.Errorf("cgroup v2 attachment requires Linux")
}
