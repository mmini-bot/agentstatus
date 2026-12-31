//go:build !unix

package serve

import (
	"errors"
	"os"
)

func validateOwnerOnlyDir(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("observer control socket: directory must not be a symlink")
	}
	if !info.IsDir() {
		return errors.New("observer control socket: parent path is not a directory")
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return errors.New("observer control socket: directory is not owner-only")
	}
	return nil
}

func validateSocketOwner(os.FileInfo) error { return nil }

func isConfirmedStaleSocketErr(error) bool { return false }

func isMissingSocketErr(error) bool { return false }
