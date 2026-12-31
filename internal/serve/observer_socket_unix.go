//go:build unix

package serve

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// validateOwnerOnlyDir enforces the owner-only runtime directory rule for the
// observer control socket: owned by the current uid and mode exactly 0700.
func validateOwnerOnlyDir(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("observer control socket: directory must not be a symlink")
	}
	if !info.IsDir() {
		return errors.New("observer control socket: parent path is not a directory")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("observer control socket: cannot read directory ownership")
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("observer control socket: directory owner uid %d is not current uid %d", st.Uid, os.Getuid())
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("observer control socket: directory mode %o is not 700", perm)
	}
	return nil
}

// validateSocketOwner requires an existing socket path to be owned by the
// current uid before it may be removed as stale.
func validateSocketOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("observer control socket: cannot read socket ownership")
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("observer control socket: socket owner uid %d is not current uid %d", st.Uid, os.Getuid())
	}
	return nil
}

func isConfirmedStaleSocketErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isMissingSocketErr(err error) bool {
	return errors.Is(err, syscall.ENOENT)
}
