//go:build windows

package supervisor

import (
	"os"
	"syscall"
)

// testKill terminates pid on Windows. Signal numbers are not delivered on
// Windows; this helper only keeps the test package compiling there.
func testKill(pid int, sig syscall.Signal) error {
	if sig == 0 {
		_, err := os.FindProcess(pid)
		return err
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
