package vectors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllRequiredVectorsPass(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "roster")
	results, err := RunDir(dir)
	if err != nil {
		t.Fatalf("RunDir(%s): %v", dir, err)
	}
	if len(results) == 0 {
		t.Fatalf("no vectors were run")
	}
	for _, r := range results {
		if !r.Passed {
			t.Errorf("%s", FormatResult(r))
		}
	}
	seenRoster := map[string]bool{}
	seenRequest := map[string]bool{}
	for _, r := range results {
		if strings.HasPrefix(r.Name, "roster/") {
			seenRoster[strings.TrimPrefix(r.Name, "roster/")] = true
		}
		if strings.HasPrefix(r.Name, "request/") {
			seenRequest[strings.TrimPrefix(r.Name, "request/")] = true
		}
	}
	for _, name := range RequiredRosterVectors {
		if !seenRoster[name] {
			t.Errorf("required roster vector %s was not run", name)
		}
	}
	for _, name := range RequiredRequestVectors {
		if !seenRequest[name] {
			t.Errorf("required request vector %s was not run", name)
		}
	}
}

func TestVectorRunnerFailsOnMissingOrEmpty(t *testing.T) {
	// Missing root.
	if _, err := RunDir(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("missing vector directory should fail")
	}
	// Root with anchor and config but empty roster/request directories.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "anchor.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "roster"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "request"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RunDir(root); err == nil {
		t.Fatal("empty vector directories should fail")
	}
	// Missing a required vector.
	src := filepath.Join("..", "..", "testdata", "roster")
	if err := os.WriteFile(filepath.Join(root, "anchor.json"), mustRead(t, filepath.Join(src, "anchor.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.json"), mustRead(t, filepath.Join(src, "config.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Only copy one roster vector and one request vector.
	copyDir(t, filepath.Join(src, "roster", "001-valid"), filepath.Join(root, "roster", "001-valid"))
	copyDir(t, filepath.Join(src, "request", "001-valid"), filepath.Join(root, "request", "001-valid"))
	if _, err := RunDir(root); err == nil {
		t.Fatal("missing required vectors should fail")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
