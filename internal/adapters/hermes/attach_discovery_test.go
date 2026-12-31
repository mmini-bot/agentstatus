package hermes

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryRecordAtomicWriteAndPermissions(t *testing.T) {
	state := t.TempDir()
	agentDir := filepath.Join(state, "agents", "agent-one")
	if err := ensureAttachStateRoot(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(agentDir, "observer.json")
	rec := newObserverRecord("agent-one", "/tmp/example.sock", strings.Repeat("a", 32), "12345", time.Unix(1700000000, 0).UTC())
	if err := writeObserverRecord(path, rec); err != nil {
		t.Fatalf("writeObserverRecord: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %04o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Lstat(agentDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("record dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	entries, err := os.ReadDir(agentDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vm map[string]any
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatal(err)
	}
	if vm["v"] != float64(1) || vm["transport"] != "unix" {
		t.Fatalf("record = %s", raw)
	}
	if v, ok := vm["token_file"]; !ok || v != nil {
		t.Fatalf("token_file = %v (present %v), want null", v, ok)
	}
	got, err := ReadObserverRecord(path)
	if err != nil {
		t.Fatalf("ReadObserverRecord: %v", err)
	}
	if got.AgentID != "agent-one" || got.Address != "/tmp/example.sock" || got.ObserverInstance != rec.ObserverInstance {
		t.Fatalf("record = %+v", got)
	}
	if got.WrittenAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("written_at = %q", got.WrittenAt)
	}
	// A second write atomically replaces the file and leaves no temp files.
	rec.ObserverInstance = strings.Repeat("b", 32)
	if err := writeObserverRecord(path, rec); err != nil {
		t.Fatalf("second writeObserverRecord: %v", err)
	}
	entries, _ = os.ReadDir(agentDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("temporary file left behind after replace: %s", e.Name())
		}
	}
}

func TestDiscoveryRecordPermissionRejections(t *testing.T) {
	makeRecord := func(t *testing.T) (string, string) {
		t.Helper()
		state := t.TempDir()
		agentDir := filepath.Join(state, "agents", "agent-one")
		if err := ensureAttachStateRoot(state); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(state, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := ensurePrivateDir(agentDir); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(agentDir, "observer.json")
		if err := writeObserverRecord(path, newObserverRecord("agent-one", "/tmp/x.sock", strings.Repeat("c", 32), "1", time.Now())); err != nil {
			t.Fatal(err)
		}
		return path, agentDir
	}
	t.Run("record-mode", func(t *testing.T) {
		path, _ := makeRecord(t)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadObserverRecord(path); err == nil {
			t.Fatal("ReadObserverRecord accepted group/world-readable record")
		}
	})
	t.Run("directory-mode", func(t *testing.T) {
		path, dir := makeRecord(t)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadObserverRecord(path); err == nil {
			t.Fatal("ReadObserverRecord accepted 0755 directory")
		}
	})
	t.Run("version", func(t *testing.T) {
		path, _ := makeRecord(t)
		raw, _ := os.ReadFile(path)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["v"] = 2
		data, _ := json.Marshal(m)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadObserverRecord(path); err == nil {
			t.Fatal("ReadObserverRecord accepted v=2")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		path, dir := makeRecord(t)
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadObserverRecord(link); err == nil {
			t.Fatal("ReadObserverRecord accepted symlink")
		}
	})
}

func TestObserverStateFileAtomicAndPermissions(t *testing.T) {
	state := t.TempDir()
	agentDir := filepath.Join(state, "agents", "agent-one")
	if err := ensureAttachStateRoot(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(agentDir, "observer-state.json")
	st, err := initObserverState(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ObserverID) != 32 || st.Generation != 0 {
		t.Fatalf("initial state = %+v", st)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %04o, want 0600", info.Mode().Perm())
	}
	again, err := initObserverState(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.ObserverID != st.ObserverID {
		t.Fatalf("observer_id changed across load: %q != %q", again.ObserverID, st.ObserverID)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readObserverState(path); err == nil {
		t.Fatal("readObserverState accepted group-readable state")
	}
}

func TestEnsurePrivateDirRejectsSymlinkAndBadMode(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(link); err == nil {
		t.Fatal("ensurePrivateDir accepted symlink")
	}
	if err := os.Chmod(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(realDir); err == nil {
		t.Fatal("ensurePrivateDir accepted 0755")
	}
}
