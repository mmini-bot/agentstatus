package hermes

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWindowsTaskCollisionGuardIsCanonicalAndCaseInsensitive(t *testing.T) {
	for _, ref := range []string{
		`\AgentStatus\Observer-Agent-Build`,
		`agentstatus/observer-agent-build`,
		`\\AGENTSTATUS\\OBSERVER-AGENT-BUILD\\`,
		`agentstatus\observer-agent-build`,
	} {
		t.Run(ref, func(t *testing.T) {
			cfg := windowsTestConfig(t.TempDir())
			cfg.HarnessRef = ref
			if _, err := RenderWindowsTaskXML(cfg); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Fatalf("RenderWindowsTaskXML with collision %q error = %v", ref, err)
			}
			if _, err := windowsTaskCreateCommand(cfg, true); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Fatalf("windowsTaskCreateCommand with collision %q error = %v", ref, err)
			}
			if _, err := windowsTaskRunCommand(cfg); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Fatalf("windowsTaskRunCommand with collision %q error = %v", ref, err)
			}
			var cmds []string
			if _, err := InstallObserverService(InstallObserverOptions{
				Config: cfg, Plan: true, Start: true, Out: io.Discard, Runner: makeRunner(&cmds, ""),
			}); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Fatalf("InstallObserverService with collision %q error = %v", ref, err)
			}
			if len(cmds) != 0 {
				t.Fatalf("collision ran commands: %v", cmds)
			}
		})
	}
	cfg := windowsTestConfig(t.TempDir())
	if _, err := RenderWindowsTaskXML(cfg); err != nil {
		t.Fatalf("non-colliding harness ref rejected: %v", err)
	}
}

func TestWindowsTaskPrincipalFromProcessTokenSID(t *testing.T) {
	cfg := windowsTestConfig(t.TempDir())
	cfg.WindowsUser = ""
	xmlText, err := RenderWindowsTaskXML(cfg)
	if runtime.GOOS != "windows" {
		if err == nil {
			t.Fatalf("RenderWindowsTaskXML used environment fallback instead of failing on non-Windows:\n%s", xmlText)
		}
		if strings.Contains(xmlText, "<UserId>user</UserId>") {
			t.Fatalf("RenderWindowsTaskXML emitted literal fallback user:\n%s", xmlText)
		}
		return
	}
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML on Windows: %v", err)
	}
	if !strings.Contains(xmlText, "<UserId>S-1-") {
		t.Fatalf("Windows task principal is not derived from process token SID:\n%s", xmlText)
	}
}

func TestValidateAttachTCPAddressRequiresNumericIPv4Loopback(t *testing.T) {
	if err := validateAttachTCPAddress("127.0.0.1:53122"); err != nil {
		t.Fatalf("valid IPv4 loopback rejected: %v", err)
	}
	for _, addr := range []string{
		"localhost:53122",
		"[::1]:53122",
		"::1:53122",
		"192.0.2.1:53122",
		"0.0.0.0:53122",
		"127.000.000.001:53122",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1:abc",
	} {
		if err := validateAttachTCPAddress(addr); err == nil {
			t.Fatalf("validateAttachTCPAddress(%q) accepted non-numeric/non-IPv4/non-loopback address", addr)
		}
	}
}

func TestMigrateWindowsUnsafeExistingTargetLeavesOthersUntouched(t *testing.T) {
	newOpts := func(t *testing.T) (MigrateOptions, string, string, string, string) {
		t.Helper()
		base := t.TempDir()
		local := filepath.Join(base, "localappdata")
		pluginDir := filepath.Join(local, "hermes", "plugins", "agentstatus")
		if err := os.MkdirAll(pluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		opts := MigrateOptions{
			AgentID:      "agent-win-unsafe",
			HarnessRef:   "hermes",
			ServiceName:  "agentstatus",
			WindowsUser:  `DOMAIN\ops`,
			HomeDir:      filepath.Join(base, "home"),
			LocalAppData: local,
			Platform:     "windows",
			Out:          io.Discard,
			Runner:       makeRunner(new([]string), ""),
		}
		pluginPath := filepath.Join(pluginDir, "observer-shim.json")
		tokenPath := filepath.Join(local, "agentstatus", "agents", opts.AgentID, "shim-token")
		servicePath := filepath.Join(local, "agentstatus", "agents", opts.AgentID, "observer-task.xml")
		return opts, pluginDir, pluginPath, tokenPath, servicePath
	}
	setRejectFile := func(t *testing.T, rejectPath string) {
		t.Helper()
		old := verifyWindowsPrivateFile
		verifyWindowsPrivateFile = func(path string) error {
			if filepath.Clean(path) == filepath.Clean(rejectPath) {
				return errors.New("simulated insecure Windows ACL")
			}
			return nil
		}
		t.Cleanup(func() { verifyWindowsPrivateFile = old })
	}

	t.Run("insecure existing plugin config", func(t *testing.T) {
		opts, _, pluginPath, tokenPath, servicePath := newOpts(t)
		existing, _ := json.Marshal(ShimPluginConfig{
			AgentID:            opts.AgentID,
			ObserverRendezvous: filepath.Join(opts.LocalAppData, "agentstatus"),
			ShimToken:          strings.Repeat("d", 64),
		})
		existing = append(existing, '\n')
		if err := os.WriteFile(pluginPath, existing, 0o600); err != nil {
			t.Fatal(err)
		}
		setRejectFile(t, pluginPath)
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted unsafe existing plugin config")
		}
		if got, _ := os.ReadFile(pluginPath); string(got) != string(existing) {
			t.Fatalf("insecure plugin config was modified: %q", got)
		}
		for _, p := range []string{tokenPath, servicePath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})

	t.Run("insecure existing shim token file", func(t *testing.T) {
		opts, pluginDir, pluginPath, tokenPath, servicePath := newOpts(t)
		if err := ensurePrivateDir(filepath.Dir(tokenPath)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pluginDir, 0o755); err != nil {
			t.Fatal(err)
		}
		token := strings.Repeat("e", 64) + "\n"
		if err := writeFileAtomic(tokenPath, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		setRejectFile(t, tokenPath)
		if _, err := RunMigrate(opts); err == nil {
			t.Fatal("migrate accepted unsafe existing shim token file")
		}
		if got, _ := os.ReadFile(tokenPath); string(got) != token {
			t.Fatalf("insecure shim token file was modified: %q", got)
		}
		for _, p := range []string{pluginPath, servicePath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("failed preflight wrote %s: %v", p, err)
			}
		}
	})
}

func TestWindowsTaskRegistrationWhenSchtasksAvailable(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("schtasks task registration test runs on Windows")
	}
	if _, err := exec.LookPath("schtasks"); err != nil {
		t.Skipf("schtasks unavailable: %v", err)
	}
	base := t.TempDir()
	cfg := windowsTestConfig(base)
	cfg.WindowsUser = ""
	cfg.AgentID = "task-reg-" + time.Now().Format("150405.000000000")
	cfg.ServiceName = "agentstatus"
	if exe, err := os.Executable(); err == nil {
		cfg.Binary = exe
	}
	xmlText, err := RenderWindowsTaskXML(cfg)
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML: %v", err)
	}
	xmlPath := cfg.WindowsTaskXMLPath()
	if err := os.MkdirAll(filepath.Dir(xmlPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xmlPath, encodeWindowsTaskXML(xmlText), 0o600); err != nil {
		t.Fatal(err)
	}
	createCmd, err := windowsTaskCreateCommand(cfg, false)
	if err != nil {
		t.Fatalf("windowsTaskCreateCommand: %v", err)
	}
	taskName := cfg.WindowsTaskName()
	defer func() { _ = exec.Command("schtasks", "/Delete", "/TN", taskName, "/F").Run() }()
	if out, err := exec.Command(createCmd.Name, createCmd.Args...).CombinedOutput(); err != nil {
		t.Fatalf("schtasks create failed: %v: %s", err, out)
	}
	exists, err := windowsTaskExists(nil, taskName)
	if err != nil || !exists {
		t.Fatalf("registered task probe = (%v, %v), want registered", exists, err)
	}
}
