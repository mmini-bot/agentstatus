package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestExampleImportsNoInternalPackages(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./examples/fleetview")
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		dep := strings.TrimSpace(line)
		if dep == "" {
			continue
		}
		seen[dep] = true
		if strings.Contains(dep, "/internal/") {
			t.Errorf("examples/fleetview depends on internal package %q", dep)
		}
	}
	for _, want := range []string{
		"github.com/mmini-bot/agentstatus/roster",
		"github.com/mmini-bot/agentstatus/rosterauth",
	} {
		if !seen[want] {
			t.Errorf("examples/fleetview does not depend on public package %q", want)
		}
	}
}
