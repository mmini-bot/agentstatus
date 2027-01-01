//go:build windows

package hermes

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
)

func readCryptoRandom(b []byte) error {
	_, err := io.ReadFull(rand.Reader, b)
	return err
}

func checkOwnerUID(path string, info os.FileInfo) error {
	return fmt.Errorf("owner checks are not implemented for %s on this platform", path)
}

func ensurePrivateDir(path string) error {
	return errors.New("attach runtime directories are only supported on Unix in this slice")
}

func acquireObserverLock(path string) (*os.File, bool, error) {
	return nil, false, errors.New("attach observer lock is only supported on Unix in this slice")
}

func observerLockHeld(path string) (bool, error) {
	return false, errors.New("observer lock checks are only supported on Unix in this slice")
}

func connectionStillOpen(conn net.Conn) bool { return conn != nil }
