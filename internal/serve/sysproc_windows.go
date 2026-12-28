//go:build windows

package serve

import (
	"os"
)

// acquireFileLock opens a lock file. Windows support is after 1.0.
func acquireFileLock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
}
