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

// SignalGroup terminates pid on Windows. Windows has no Unix process groups
// and no deliverable SIGTERM/SIGKILL, and reopening a process by numeric PID
// can race with PID reuse. Callers that spawned a child must use
// SignalProcessHandle with the retained os.Process handle instead.
func SignalGroup(pid int, sig os.Signal) error {
	if pid <= 0 {
		return errors.New("invalid process id")
	}
	if sig == nil {
		return errors.New("unsupported signal")
	}
	return errors.New("signal by pid is unsupported on Windows; use SignalProcessHandle")
}

// SignalProcessHandle terminates the direct child process through the handle
// retained by os.Process from spawning it. Descendant processes are not
// terminated.
func SignalProcessHandle(p *os.Process, sig os.Signal) error {
	if p == nil {
		return errors.New("invalid process")
	}
	if sig == nil {
		return errors.New("unsupported signal")
	}
	return p.Kill()
}
