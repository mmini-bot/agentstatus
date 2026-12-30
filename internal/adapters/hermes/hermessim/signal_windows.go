//go:build windows

package hermessim

import (
	"errors"
	"os"
)

// signalSelf terminates the current process. Windows does not provide Unix
// signal delivery, so TerminateProcess through os.Process.Kill is the closest
// match.
func signalSelf(sig int) error {
	if sig <= 0 {
		return errors.New("invalid signal")
	}
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		return err
	}
	return p.Kill()
}
