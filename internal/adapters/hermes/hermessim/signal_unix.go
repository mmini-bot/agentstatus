//go:build !windows

package hermessim

import (
	"os"
	"syscall"
)

// signalSelf sends sig to the current process.
func signalSelf(sig int) error {
	return syscall.Kill(os.Getpid(), syscall.Signal(sig))
}
