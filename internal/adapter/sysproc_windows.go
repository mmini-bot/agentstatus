//go:build windows

package adapter

import (
	"errors"
	"os"
	"syscall"
)

func configureProcessGroup() *syscall.SysProcAttr {
	return nil
}

// SignalGroup is not supported on Windows; Windows support is after 1.0.
func SignalGroup(pid int, sig os.Signal) error {
	return errors.New("process groups are not supported on Windows")
}
