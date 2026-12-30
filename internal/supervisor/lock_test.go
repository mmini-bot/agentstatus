package supervisor

import (
	"path/filepath"
	"testing"
)

func TestLockExclusiveReacquiresAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "supervisor.lock")
	first, err := lockExclusive(path)
	if err != nil {
		t.Fatalf("first lockExclusive: %v", err)
	}
	second, err := lockExclusive(path)
	if err == nil {
		_ = second.Close()
		_ = first.Close()
		t.Fatal("second concurrent lockExclusive succeeded")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("closing first lock: %v", err)
	}
	// The lock file remains on disk, as after a crash; a fresh lock must work.
	reacquired, err := lockExclusive(path)
	if err != nil {
		t.Fatalf("lockExclusive after close with existing file: %v", err)
	}
	if err := reacquired.Close(); err != nil {
		t.Fatalf("closing reacquired lock: %v", err)
	}
}
