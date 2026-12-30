//go:build !windows

package adapter

import "os"

// SameUser reports whether p is the same Unix user as the current process.
func (p Peer) SameUser() bool {
	return p.UID == os.Getuid()
}
