//go:build windows

package supervisor

import (
	"os"
	"syscall"
)

func ownProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}

// terminateProcess stops the process on Windows through os.Process.Kill,
// which uses TerminateProcess. Windows has no SIGTERM equivalent for console
// processes.
func terminateProcess(pid int) {
	killProcess(pid)
}

// killProcess stops the process on Windows through os.Process.Kill, which
// uses TerminateProcess. Descendant processes are not terminated.
func killProcess(pid int) {
	if pid <= 0 {
		return
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = p.Kill()
}

// killProcessGroup is a no-op on Windows. The caller still terminates the
// process leader through its os.Process handle.
func killProcessGroup(pid int) {}

// lockExclusive opens a lock file. Windows support is after 1.0.
func lockExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
}
