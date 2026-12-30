//go:build windows

package policy

import "os"

func openRosterFileNoBlock(path string) (*os.File, error) {
	return os.Open(path)
}
