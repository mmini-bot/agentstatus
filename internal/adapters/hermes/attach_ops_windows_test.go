//go:build windows

package hermes

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func windowsICACLS(t *testing.T) string {
	t.Helper()
	tool := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if _, err := os.Stat(tool); err == nil {
		return tool
	}
	found, err := exec.LookPath("icacls")
	if err != nil {
		t.Skipf("icacls unavailable: %v", err)
	}
	return found
}

func grantEveryoneReadACL(t *testing.T, path string) {
	t.Helper()
	tool := windowsICACLS(t)
	if out, err := exec.Command(tool, path, "/grant", "*S-1-1-0:R").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant Everyone read failed: %v: %s", err, out)
	}
	if err := socketauth.VerifyPrivateFile(path); err == nil {
		t.Fatalf("grantEveryoneReadACL left %s with an owner-only ACL", path)
	}
}

func newWindowsMigrateOpts(t *testing.T, agentID string) (MigrateOptions, string, string, string, string) {
	t.Helper()
	base := t.TempDir()
	local := filepath.Join(base, "localappdata")
	pluginDir := filepath.Join(local, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	opts := MigrateOptions{
		AgentID:      agentID,
		HarnessRef:   "hermes",
		ServiceName:  "agentstatus",
		HomeDir:      filepath.Join(base, "home"),
		LocalAppData: local,
		Platform:     "windows",
		Out:          io.Discard,
		Runner:       makeRunner(new([]string), ""),
	}
	pluginPath := filepath.Join(pluginDir, "observer-shim.json")
	tokenPath := filepath.Join(local, "agentstatus", "agents", agentID, "shim-token")
	servicePath := filepath.Join(local, "agentstatus", "agents", agentID, "observer-task.xml")
	return opts, pluginDir, pluginPath, tokenPath, servicePath
}

func TestWindowsMigrateNativeACLCreateAndReplacement(t *testing.T) {
	opts, _, pluginPath, tokenPath, servicePath := newWindowsMigrateOpts(t, "win-acl-create")
	res, err := RunMigrate(opts)
	if err != nil {
		t.Fatalf("RunMigrate: %v", err)
	}
	if !res.Changed {
		t.Fatal("first migration reported unchanged")
	}
	for _, path := range []string{pluginPath, tokenPath, servicePath} {
		if err := socketauth.VerifyPrivateFile(path); err != nil {
			t.Fatalf("created %s lacks owner-only ACL: %v", path, err)
		}
	}
	tokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tokenBytes))

	// Replace an existing owner-only plugin configuration with fresh content.
	other, _ := json.Marshal(ShimPluginConfig{
		AgentID:            opts.AgentID,
		ObserverRendezvous: filepath.Join(opts.LocalAppData, "agentstatus"),
		ShimToken:          strings.Repeat("a", 64),
	})
	other = append(other, '\n')
	if err := os.WriteFile(pluginPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := socketauth.VerifyPrivateFile(pluginPath); err != nil {
		t.Fatalf("existing secure plugin config ACL: %v", err)
	}
	res, err = RunMigrate(opts)
	if err != nil {
		t.Fatalf("replacement migration: %v", err)
	}
	if !res.Changed {
		t.Fatal("replacement migration reported unchanged")
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg ShimPluginConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ShimToken != token {
		t.Fatalf("replacement plugin token = %q, want %q", cfg.ShimToken, token)
	}
	if err := socketauth.VerifyPrivateFile(pluginPath); err != nil {
		t.Fatalf("replaced plugin config lacks owner-only ACL: %v", err)
	}
}

func TestWindowsMigrateNativeACLRejectsInsecureExistingTargets(t *testing.T) {
	t.Run("insecure existing plugin config", func(t *testing.T) {
		opts, _, pluginPath, tokenPath, servicePath := newWindowsMigrateOpts(t, "win-acl-config")
		existing, _ := json.Marshal(ShimPluginConfig{
			AgentID:            opts.AgentID,
			ObserverRendezvous: filepath.Join(opts.LocalAppData, "agentstatus"),
			ShimToken:          strings.Repeat("b", 64),
		})
		existing = append(existing, '\n')
		if err := os.WriteFile(pluginPath, existing, 0o600); err != nil {
			t.Fatal(err)
		}
		grantEveryoneReadACL(t, pluginPath)
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted plugin config readable by Everyone")
		}
		if got, _ := os.ReadFile(pluginPath); string(got) != string(existing) {
			t.Fatalf("insecure plugin config modified: %q", got)
		}
		for _, p := range []string{tokenPath, servicePath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})

	t.Run("insecure existing shim token file", func(t *testing.T) {
		opts, _, pluginPath, tokenPath, servicePath := newWindowsMigrateOpts(t, "win-acl-token")
		if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := socketauth.SecurePrivateDir(filepath.Dir(tokenPath)); err != nil {
			t.Fatalf("SecurePrivateDir: %v", err)
		}
		if err := writeFileAtomic(tokenPath, []byte(strings.Repeat("c", 64)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		grantEveryoneReadACL(t, tokenPath)
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted shim token readable by Everyone")
		}
		for _, p := range []string{pluginPath, servicePath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})
}
