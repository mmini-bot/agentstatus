//go:build linux

package adapter

import (
	"fmt"
	"net"
	"syscall"
)

// PeerCredentials returns the peer process credentials for a Unix socket
// connection using SO_PEERCRED on Linux.
func PeerCredentials(conn net.Conn) (Peer, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return Peer{}, fmt.Errorf("peer credentials: connection is not a syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", err)
	}
	var cred *syscall.Ucred
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, ctlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", err)
	}
	if ctlErr != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", ctlErr)
	}
	if cred == nil {
		return Peer{}, fmt.Errorf("peer credentials: no credentials returned")
	}
	return Peer{PID: int(cred.Pid), UID: int(cred.Uid), GID: int(cred.Gid)}, nil
}
