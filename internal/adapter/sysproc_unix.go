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

// SignalProcessHandle sends sig to the process group of the child process p
// while preserving the Unix process-group termination behavior.
func SignalProcessHandle(p *os.Process, sig os.Signal) error {
	if p == nil {
		return errors.New("invalid process")
	}
	return SignalGroup(p.Pid, sig)
}
