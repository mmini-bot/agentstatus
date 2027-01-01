//go:build windows

package hermes

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"unsafe"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func readCryptoRandom(b []byte) error {
	_, err := io.ReadFull(rand.Reader, b)
	return err
}

func checkOwnerUID(path string, info os.FileInfo) error {
	// Windows ownership is enforced with protected DACLs on the files we
	// create rather than Unix uid comparisons.
	return nil
}

func checkPrivateFile(path string, info os.FileInfo) error {
	if err := socketauth.VerifyPrivateFile(path); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func checkPrivateDir(path string, info os.FileInfo) error {
	if err := socketauth.VerifyPrivateDir(path); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func platformModeChecksEnabled() bool { return false }

func defaultAttachTransport() string { return "tcp" }

func currentWindowsUserPrincipal() (string, error) {
	return windowsCurrentUserSID()
}

func ensurePrivateDir(path string) error {
	if path == "" {
		return errors.New("empty directory path")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("directory %s is a symlink", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if err := socketauth.SecurePrivateDir(path); err != nil {
		return err
	}
	return socketauth.VerifyPrivateDir(path)
}

var (
	attachKernel32         = syscall.NewLazyDLL("kernel32.dll")
	procAttachLockFileEx   = attachKernel32.NewProc("LockFileEx")
	procAttachUnlockFileEx = attachKernel32.NewProc("UnlockFileEx")
)

const (
	attachLockFailImmediately = 0x00000001
	attachLockExclusive       = 0x00000002
	errorLockViolation        = syscall.Errno(33)
	errorSharingViolation     = syscall.Errno(32)
)

func tryLockFileEx(f *os.File) (bool, error) {
	var overlapped syscall.Overlapped
	r1, _, callErr := procAttachLockFileEx.Call(
		f.Fd(),
		attachLockExclusive|attachLockFailImmediately,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	if r1 != 0 {
		return true, nil
	}
	if errno, ok := callErr.(syscall.Errno); ok {
		if errno == errorLockViolation || errno == errorSharingViolation {
			return false, nil
		}
		if errno != 0 {
			return false, errno
		}
	}
	return false, errors.New("LockFileEx failed")
}

func unlockFileEx(f *os.File) error {
	var overlapped syscall.Overlapped
	r1, _, callErr := procAttachUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	if r1 == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno != 0 {
			return errno
		}
		return errors.New("UnlockFileEx failed")
	}
	return nil
}

func acquireObserverLock(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	locked, err := tryLockFileEx(f)
	if err != nil {
		_ = f.Close()
		return nil, false, err
	}
	if !locked {
		_ = f.Close()
		return nil, false, nil
	}
	return f, true, nil
}

func observerLockHeld(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	locked, err := tryLockFileEx(f)
	if err != nil {
		return false, err
	}
	if !locked {
		return true, nil
	}
	_ = unlockFileEx(f)
	return false, nil
}

const (
	windowsMSGPeek        = 0x2
	windowsWSAEWOULDBLOCK = syscall.Errno(10035)
	windowsPOLLRDNORM     = 0x0100
	windowsPOLLERR        = 0x0001
	windowsPOLLHUP        = 0x0002
	windowsPOLLNVAL       = 0x0004
)

type windowsWSAPollFD struct {
	fd      uintptr
	events  int16
	revents int16
}

var (
	attachWS2_32      = syscall.NewLazyDLL("ws2_32.dll")
	procAttachWSAPoll = attachWS2_32.NewProc("WSAPoll")
)

// probeWindowsOpen checks socket liveness without blocking. WSAPoll with a
// zero timeout distinguishes an idle open socket from a readable one; only a
// readable socket is peeked with WSARecv(MSG_PEEK), where zero bytes means
// EOF and a pending byte means open. WSAEWOULDBLOCK means open with no data.
func probeWindowsOpen(fd syscall.Handle) bool {
	pfd := windowsWSAPollFD{fd: uintptr(fd), events: windowsPOLLRDNORM}
	r1, _, _ := procAttachWSAPoll.Call(uintptr(unsafe.Pointer(&pfd)), 1, 0)
	if int32(r1) < 0 {
		return false
	}
	if r1 == 0 {
		return true
	}
	if pfd.revents&(windowsPOLLERR|windowsPOLLHUP|windowsPOLLNVAL) != 0 {
		return false
	}
	if pfd.revents&windowsPOLLRDNORM == 0 {
		return true
	}
	var b [1]byte
	buf := syscall.WSABuf{Len: 1, Buf: &b[0]}
	var received uint32
	flags := uint32(windowsMSGPeek)
	err := syscall.WSARecv(fd, &buf, 1, &received, &flags, nil, nil)
	if err != nil {
		return errors.Is(err, windowsWSAEWOULDBLOCK)
	}
	return received > 0
}

// connectionProbe is the injectable nonblocking socket liveness probe.
var connectionProbe = probeWindowsOpen

func connectionStillOpen(conn net.Conn) bool {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	open := false
	err = raw.Control(func(fd uintptr) {
		open = connectionProbe(syscall.Handle(fd))
	})
	return err == nil && open
}
