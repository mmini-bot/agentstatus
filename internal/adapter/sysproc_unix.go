//go:build !windows

package adapter

import (
	"errors"
	"os"
	"syscall"
)

func configureProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// SignalGroup sends sig to the child process group rooted at pid.
func SignalGroup(pid int, sig os.Signal) error {
	if pid <= 0 {
		return errors.New("invalid process group id")
	}
	s, ok := sig.(syscall.Signal)
	if !ok {
		return errors.New("unsupported signal")
	}
	if err := syscall.Kill(-pid, s); err != nil {
		return err
	}
	return nil
}
