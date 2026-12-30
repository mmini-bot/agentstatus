package policy

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func waitRosterFileCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRosterFileReadBoundedCoversFilesystemStages(t *testing.T) {
	for _, stage := range []string{"open", "stat", "read"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "roster.json")
			if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
				t.Fatal(err)
			}
			release := make(chan struct{})
			started := make(chan struct{}, 1)
			var active atomic.Int32
			stall := func() {
				active.Add(1)
				started <- struct{}{}
				<-release
				active.Add(-1)
			}
			ops := rosterFileOps{}
			switch stage {
			case "open":
				ops.open = func(string) (*os.File, error) {
					stall()
					return nil, errors.New("open released")
				}
			case "stat":
				ops.open = openRosterFileNoBlock
				ops.stat = func(f *os.File) (os.FileInfo, error) {
					stall()
					return f.Stat()
				}
			case "read":
				ops.open = openRosterFileNoBlock
				ops.stat = func(f *os.File) (os.FileInfo, error) { return f.Stat() }
				ops.readAll = func(r io.Reader) ([]byte, error) {
					stall()
					return io.ReadAll(r)
				}
			}
			p := newRosterFileReadPool(1, 30*time.Millisecond, ops)
			data, err := p.read(path, 1024)
			if !errors.Is(err, errRosterFileTimeout) {
				t.Fatalf("stalled %s read error = %v, want timeout", stage, err)
			}
			if data != nil {
				t.Fatalf("stalled %s read returned data %q", stage, data)
			}
			select {
			case <-started:
			default:
				t.Fatalf("%s operation did not start on a worker", stage)
			}

			// The timed-out operation still owns its slot.
			if _, err := p.read(path, 1024); !errors.Is(err, errRosterFileReadBusy) {
				t.Fatalf("read while %s slot occupied = %v, want busy", stage, err)
			}

			close(release)
			waitRosterFileCondition(t, "slot release after "+stage, func() bool {
				return active.Load() == 0 && len(p.slots) == 0
			})
			data, err = p.read(path, 1024)
			if stage == "open" {
				if err == nil || err.Error() != "open released" {
					t.Fatalf("post-release open stage error = %v, want released error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("post-release %s read: %v", stage, err)
			}
			if string(data) != "payload" {
				t.Fatalf("post-release %s read data = %q, want payload", stage, data)
			}
		})
	}
}

func TestRosterFileReadPoolBoundsOutstandingOperations(t *testing.T) {
	const slots = 3
	release := make(chan struct{})
	var started atomic.Int32
	var active atomic.Int32
	ops := rosterFileOps{
		open: func(string) (*os.File, error) {
			started.Add(1)
			active.Add(1)
			<-release
			active.Add(-1)
			return nil, errors.New("released")
		},
	}
	p := newRosterFileReadPool(slots, 25*time.Millisecond, ops)
	for i := 0; i < slots; i++ {
		if _, err := p.read("stalled", 1024); !errors.Is(err, errRosterFileTimeout) {
			t.Fatalf("stalled read %d error = %v, want timeout", i, err)
		}
	}
	if got := started.Load(); got != slots {
		t.Fatalf("started operations = %d, want %d", got, slots)
	}
	if got := active.Load(); got != slots {
		t.Fatalf("active operations after timeouts = %d, want %d", got, slots)
	}

	goroutinesBefore := runtime.NumGoroutine()
	for i := 0; i < 100; i++ {
		if _, err := p.read("stalled", 1024); !errors.Is(err, errRosterFileReadBusy) {
			t.Fatalf("saturated read %d error = %v, want busy", i, err)
		}
	}
	if got := started.Load(); got != slots {
		t.Fatalf("started operations grew to %d after saturated retries, want %d", got, slots)
	}
	if got := active.Load(); got != slots {
		t.Fatalf("active operations grew to %d after saturated retries, want %d", got, slots)
	}
	if goroutinesAfter := runtime.NumGoroutine(); goroutinesAfter > goroutinesBefore+2 {
		t.Fatalf("goroutines grew from %d to %d after saturated retries", goroutinesBefore, goroutinesAfter)
	}

	close(release)
	waitRosterFileCondition(t, "pool drain", func() bool {
		return active.Load() == 0 && len(p.slots) == 0
	})
	if _, err := p.read("stalled", 1024); err == nil || err.Error() != "released" {
		t.Fatalf("post-drain read error = %v, want released error", err)
	}
}

func TestRosterFileReadBoundedEnforcesSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roster.json")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readRosterFileBounded(path, 5)
	if err != nil || string(data) != "12345" {
		t.Fatalf("exact-size read = %q, %v; want 12345, nil", data, err)
	}
	if _, err := readRosterFileBounded(path, 4); !errors.Is(err, errRosterFileTooLarge) {
		t.Fatalf("oversize read error = %v, want too large", err)
	}
}
