//go:build darwin

package adapter

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// Darwin local socket option constants from <sys/un.h>.
const (
	darwinSOLLocal      = 0
	darwinLocalPeerCred = 0x001
	darwinLocalPeerPID  = 0x002
)

// PeerCredentials returns the peer user and group ids through LOCAL_PEERCRED
// using the raw getsockopt syscall, and the peer pid through LOCAL_PEERPID.
// If the kernel does not provide LOCAL_PEERPID the pid is left zero and
// liveness relies on connection close; the uid check still fails closed.
func PeerCredentials(conn net.Conn) (Peer, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return Peer{}, fmt.Errorf("peer credentials: connection is not a syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", err)
	}
	var cred Peer
	var ctlErr error
	if err := raw.Control(func(fd uintptr) {
		// struct xucred starts with u_int cr_version, uid_t cr_uid, short
		// cr_ngroups, followed by gid_t cr_groups[16]. We only need cr_uid.
		var buf [128]byte
		length := uint32(len(buf))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(darwinSOLLocal),
			uintptr(darwinLocalPeerCred),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&length)),
			0,
		)
		if errno != 0 {
			ctlErr = errno
			return
		}
		if length < 8 {
			ctlErr = fmt.Errorf("short xucred")
			return
		}
		cred.UID = int(int32(binary.LittleEndian.Uint32(buf[4:8])))
		// cr_groups begins at offset 12; extract the primary group if present.
		if length >= 16 {
			cred.GID = int(int32(binary.LittleEndian.Uint32(buf[12:16])))
		}
		var pid int32
		plen := uint32(unsafe.Sizeof(pid))
		_, _, perrno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(darwinSOLLocal),
			uintptr(darwinLocalPeerPID),
			uintptr(unsafe.Pointer(&pid)),
			uintptr(unsafe.Pointer(&plen)),
			0,
		)
		if perrno == 0 && plen >= 4 {
			cred.PID = int(pid)
		}
	}); err != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", err)
	}
	if ctlErr != nil {
		return Peer{}, fmt.Errorf("peer credentials: %w", ctlErr)
	}
	return cred, nil
}
