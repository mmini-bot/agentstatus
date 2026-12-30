//go:build !windows

package mcpserver

import "syscall"

func testKill(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}
