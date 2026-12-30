//go:build !windows

package supervisor

import (
	"os"
	"syscall"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func ownProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// terminateProcess sends SIGTERM to the process group rooted at pid and to
// pid itself, ignoring errors.
func terminateProcess(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	_ = syscall.Kill(pid, syscall.SIGTERM)
}

// killProcess sends SIGKILL to the process group rooted at pid and to pid
// itself, ignoring errors.
func killProcess(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// killProcessGroup sends SIGKILL only to the process group rooted at pid,
// ignoring errors. The caller keeps the direct process handle for the leader.
func killProcessGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

type verifiedProcess struct {
	pid   int
	start string
}

func openVerifiedProcess(pid int, start string) (*verifiedProcess, bool) {
	if pid <= 0 || start == "" || !adapter.ProcessAlive(pid, start) {
		return nil, false
	}
	return &verifiedProcess{pid: pid, start: start}, true
}

func (p *verifiedProcess) alive() bool {
	return adapter.ProcessAlive(p.pid, p.start)
}

func (p *verifiedProcess) terminate() {
	terminateProcess(p.pid)
}

func (p *verifiedProcess) kill() {
	killProcess(p.pid)
}

func (p *verifiedProcess) close() {}

// lockExclusive takes an exclusive non-blocking advisory lock on path.
func lockExclusive(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
