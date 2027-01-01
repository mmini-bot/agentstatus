//go:build windows

package hermes

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	afInet               = 2
	tcpTableOwnerPIDAll  = 5
	errorInsufficientBuf = syscall.Errno(122)
	processQueryLimited  = 0x1000
	processQueryInfo     = 0x0400
	tokenQueryAccess     = 0x0008
	windowsSystemSID     = "S-1-5-18"
	windowsLocalSvcSID   = "S-1-5-19"
	windowsNetworkSvcSID = "S-1-5-20"
)

var (
	attachIphlpapi          = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = attachIphlpapi.NewProc("GetExtendedTcpTable")
)

func getExtendedTCPOwnerTable() ([]byte, error) {
	var size uint32
	r1, _, callErr := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDAll,
		0,
	)
	if r1 != 0 && r1 != uintptr(errorInsufficientBuf) {
		if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
			return nil, fmt.Errorf("GetExtendedTcpTable size query: %w", errno)
		}
		return nil, fmt.Errorf("GetExtendedTcpTable size query failed: %d", r1)
	}
	if size == 0 {
		return nil, errors.New("GetExtendedTcpTable returned an empty table size")
	}
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r1, _, callErr = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afInet,
			tcpTableOwnerPIDAll,
			0,
		)
		runtime.KeepAlive(buf)
		if r1 == 0 {
			if int(size) <= len(buf) {
				return buf[:size], nil
			}
			return buf, nil
		}
		if r1 == uintptr(errorInsufficientBuf) {
			continue
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", errno)
		}
		return nil, fmt.Errorf("GetExtendedTcpTable failed: %d", r1)
	}
	return nil, errors.New("GetExtendedTcpTable: table size kept changing")
}

func resolveTCPPeerPID(conn net.Conn) (int, error) {
	table, err := getExtendedTCPOwnerTable()
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errPeerLookupUnavailable, err)
	}
	pid, err := lookupTCPPeerPIDFromConn(conn, table)
	if err != nil {
		return 0, err
	}
	if err := verifyWindowsProcessSameUser(pid); err != nil {
		return 0, fmt.Errorf("TCP peer pid %d owner verification: %w", pid, err)
	}
	return pid, nil
}

func windowsCurrentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	return windowsTokenUserSID(tok)
}

func windowsTokenUserSID(tok syscall.Token) (string, error) {
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("empty user sid")
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return "", err
	}
	if sid == "" {
		return "", errors.New("empty user sid")
	}
	return sid, nil
}

func verifyWindowsProcessSameUser(pid int) error {
	if pid <= 0 {
		return errors.New("invalid pid")
	}
	want, err := windowsCurrentUserSID()
	if err != nil {
		return fmt.Errorf("reading current user SID: %w", err)
	}
	h, err := syscall.OpenProcess(processQueryLimited|processQueryInfo, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("OpenProcess: %w", err)
	}
	defer syscall.CloseHandle(h)
	var tok syscall.Token
	if err := syscall.OpenProcessToken(h, tokenQueryAccess, &tok); err != nil {
		return fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer tok.Close()
	got, err := windowsTokenUserSID(tok)
	if err != nil {
		return fmt.Errorf("reading process SID: %w", err)
	}
	if isWindowsSystemAccountSID(got) {
		return fmt.Errorf("%w: process SID %s", errWindowsSystemProcess, got)
	}
	if got != want {
		return fmt.Errorf("%w: process SID %s does not match current user %s", errWindowsOtherUser, got, want)
	}
	return nil
}

func isWindowsSystemAccountSID(sid string) bool {
	switch sid {
	case windowsSystemSID, windowsLocalSvcSID, windowsNetworkSvcSID:
		return true
	default:
		return false
	}
}
