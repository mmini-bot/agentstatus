//go:build !windows

package hermes

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

func readCryptoRandom(b []byte) error {
	_, err := io.ReadFull(rand.Reader, b)
	return err
}

func checkOwnerUID(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("cannot determine owner of %s", path)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, want %d", path, st.Uid, os.Getuid())
	}
	return nil
}

func checkPrivateFile(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group or others", path)
	}
	return checkOwnerUID(path, info)
}

func checkPrivateDir(path string, info os.FileInfo) error {
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("directory %s has mode %04o, want 0700", path, info.Mode().Perm())
	}
	return checkOwnerUID(path, info)
}

func platformModeChecksEnabled() bool { return true }

func defaultAttachTransport() string { return "unix" }

func currentWindowsUserPrincipal() (string, error) {
	return "", errors.New("Windows user SID is unavailable on this platform")
}

func resolveTCPPeerPID(conn net.Conn) (int, error) {
	return 0, errors.New("TCP peer identity lookup is not supported on this platform")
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
		if err := os.Chmod(path, 0o700); err != nil {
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
	if err := checkOwnerUID(path, info); err != nil {
		return err
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("directory %s has mode %04o, want 0700", path, info.Mode().Perm())
	}
	return nil
}

// acquireObserverLock takes an exclusive non-blocking flock on path. The
// boolean is false when another process currently holds the lock.
func acquireObserverLock(path string) (*os.File, bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(fd), path)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return f, true, nil
}

// observerLockHeld reports whether another open file description currently
// holds the observer flock. It briefly takes and releases the lock when free.
func observerLockHeld(path string) (bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		return false, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return true, nil
	}
	return false, err
}

// connectionStillOpen peeks the underlying socket without blocking. Go Unix
// sockets are non-blocking, so EAGAIN means the peer is still connected and no
// data is pending, while a zero-length read is EOF.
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
		_ = syscall.SetNonblock(int(fd), true)
		var b [1]byte
		n, _, recvErr := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK)
		switch {
		case errors.Is(recvErr, syscall.EAGAIN) || errors.Is(recvErr, syscall.EWOULDBLOCK):
			open = true
		case recvErr == nil && n > 0:
			open = true
		default:
			open = false
		}
	})
	return err == nil && open
}
