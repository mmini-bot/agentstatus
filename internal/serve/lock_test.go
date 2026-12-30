package serve

import (
	"path/filepath"
	"testing"
)

func TestAcquireFileLockReacquiresAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint.lock")
	first, err := acquireFileLock(path)
	if err != nil {
		t.Fatalf("first acquireFileLock: %v", err)
	}
	second, err := acquireFileLock(path)
	if err == nil {
		_ = second.Close()
		_ = first.Close()
		t.Fatal("second concurrent acquireFileLock succeeded")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("closing first lock: %v", err)
	}
	// The lock file remains on disk, as after a crash; a fresh lock must work.
	reacquired, err := acquireFileLock(path)
	if err != nil {
		t.Fatalf("acquireFileLock after close with existing file: %v", err)
	}
	if err := reacquired.Close(); err != nil {
		t.Fatalf("closing reacquired lock: %v", err)
	}
}
