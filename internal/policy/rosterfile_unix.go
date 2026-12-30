//go:build !windows

package policy

import (
	"os"
	"syscall"
)

func openRosterFileNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
