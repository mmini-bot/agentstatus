package hermes

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPythonShimUnitTests(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found; skipping Hermes shim unit tests")
	}
	dir := filepath.Join("..", "..", "..", "adapters", "hermes", "shim")
	cmd := exec.Command(python, "-I", "-m", "unittest", "-v")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python shim unit tests failed: %v\n%s", err, strings.TrimSpace(string(out)))
	}
}
