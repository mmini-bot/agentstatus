package hermes

import (
	"path/filepath"
	"testing"
)

func TestObserverLockExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "observer.lock")
	first, ok, err := acquireObserverLock(path)
	if err != nil || !ok {
		t.Fatalf("first lock = (%v, %v)", ok, err)
	}
	second, ok2, err2 := acquireObserverLock(path)
	if err2 != nil {
		t.Fatalf("second lock error: %v", err2)
	}
	if ok2 || second != nil {
		if second != nil {
			_ = second.Close()
		}
		t.Fatal("second lock unexpectedly acquired")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	third, ok3, err3 := acquireObserverLock(path)
	if err3 != nil || !ok3 {
		t.Fatalf("third lock = (%v, %v)", ok3, err3)
	}
	_ = third.Close()
}
