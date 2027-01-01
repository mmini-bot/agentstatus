package hermes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"
	"unicode"

	"github.com/mmini-bot/agentstatus/internal/serve"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

const (
	ObserverServiceScopeUser   = "user"
	ObserverServiceScopeSystem = "system"
)

// ObserverServiceConfig describes our own observer service definition. It
// never names, edits, or wraps a harness service definition.
type ObserverServiceConfig struct {
	AgentID         string
	ServiceName     string
	RuntimeDir      string
	AdapterSocket   string
	ShimTokenFile   string
	HarnessRef      string
	HarnessImage    string
	IdentitySource  string
	Corroborate     string
	StateDir        string
	Scope           string
	SupervisorScope string
	ServiceUser     string
	Binary          string
	HomeDir         string
	WindowsUser     string
	LocalAppData    string
	UID             int
	Platform        string
}

func (c *ObserverServiceConfig) withDefaults() error {
	if err := validateAttachAgentID(strings.TrimSpace(c.AgentID)); err != nil {
		return err
	}
	c.AgentID = strings.TrimSpace(c.AgentID)
	c.ServiceName = strings.TrimSpace(c.ServiceName)
	if c.ServiceName == "" {
		return errors.New("--service-name is required")
	}
	if err := validateServiceName(c.ServiceName); err != nil {
		return err
	}
	c.RuntimeDir = strings.TrimSpace(c.RuntimeDir)
	if c.RuntimeDir == "" {
		return errors.New("--runtime-dir is required")
	}
	c.AdapterSocket = strings.TrimSpace(c.AdapterSocket)
	if c.AdapterSocket == "" {
		return errors.New("--adapter-socket is required")
	}
	c.ShimTokenFile = strings.TrimSpace(c.ShimTokenFile)
	if c.ShimTokenFile == "" {
		return errors.New("--shim-token-file is required")
	}
	c.HarnessRef = strings.TrimSpace(c.HarnessRef)
	if c.HarnessRef == "" {
		return errors.New("--harness-ref is required")
	}
	c.HarnessImage = strings.TrimSpace(c.HarnessImage)
	c.IdentitySource = strings.ToLower(strings.TrimSpace(c.IdentitySource))
	if c.IdentitySource != "" && c.IdentitySource != "token" && c.IdentitySource != "peer_cred" {
		return fmt.Errorf("invalid identity source %q (want token)", c.IdentitySource)
	}
	if c.Platform == "" {
		c.Platform = runtime.GOOS
	}
	if strings.TrimSpace(c.Corroborate) == "" {
		c.Corroborate = defaultCorroborateModeForPlatform(c.Platform)
	}
	mode, err := ParseCorroborateMode(c.Corroborate)
	if err != nil {
		return err
	}
	c.Corroborate = mode
	if c.Scope == "" {
		c.Scope = ObserverServiceScopeUser
	}
	switch c.Scope {
	case ObserverServiceScopeUser, ObserverServiceScopeSystem:
	default:
		return fmt.Errorf("invalid scope %q (want user or system)", c.Scope)
	}
	if c.Platform == "darwin" && c.Scope == ObserverServiceScopeSystem {
		return errors.New("system scope is not supported for launchd LaunchAgents")
	}
	if c.HomeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolving home directory: %w", err)
		}
		c.HomeDir = home
	}
	if c.Platform == "windows" {
		if c.LocalAppData == "" {
			c.LocalAppData = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		}
		if c.LocalAppData == "" {
			c.LocalAppData = filepath.Join(c.HomeDir, "AppData", "Local")
		}
	}
	if c.Binary == "" {
		if c.Platform == "windows" {
			c.Binary = WindowsDefaultBinaryPath(c.effectiveLocalAppData())
		} else {
			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("resolving current executable: %w", err)
			}
			c.Binary = exe
		}
	}
	if c.UID == 0 {
		c.UID = os.Getuid()
	}
	return validateObserverServiceFields(c)
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasSystemdUnitSuffix(name string) bool {
	for _, suf := range []string{
		".service", ".socket", ".device", ".mount", ".automount", ".swap",
		".target", ".path", ".timer", ".slice", ".scope",
	} {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

func normalizeSystemdUnitRef(ref string) string {
	if ref == "" || hasSystemdUnitSuffix(ref) {
		return ref
	}
	return ref + ".service"
}

func validateHarnessRef(platform, ref string) error {
	if ref == "" {
		return errors.New("harness reference must not be empty")
	}
	if len(ref) > 255 {
		return errors.New("harness reference must be at most 255 bytes")
	}
	if containsControlChars(ref) {
		return errors.New("harness reference contains control characters")
	}
	if strings.IndexFunc(ref, unicode.IsSpace) >= 0 {
		return fmt.Errorf("harness reference %q must not contain whitespace", ref)
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '@' || c == ':'
		if platform == "linux" {
			if !ok {
				return fmt.Errorf("harness reference %q contains invalid character %q", ref, c)
			}
			continue
		}
		if platform == "darwin" {
			if !ok || c == '@' || c == ':' {
				return fmt.Errorf("harness reference %q contains invalid character %q", ref, c)
			}
			continue
		}
		if platform == "windows" && (c == '\\' || c == '/') {
			continue
		}
		if !ok {
			return fmt.Errorf("harness reference %q contains invalid character %q", ref, c)
		}
	}
	return nil
}

func validateServiceUser(user string) error {
	if user == "" {
		return nil
	}
	if len(user) > 64 {
		return errors.New("service user must be at most 64 bytes")
	}
	if containsControlChars(user) {
		return errors.New("service user contains control characters")
	}
	if strings.IndexFunc(user, unicode.IsSpace) >= 0 {
		return fmt.Errorf("service user %q must not contain whitespace", user)
	}
	first := user[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') ||
		(first >= '0' && first <= '9') || first == '_') {
		return fmt.Errorf("service user %q contains invalid character %q", user, first)
	}
	for i := 1; i < len(user); i++ {
		c := user[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("service user %q contains invalid character %q", user, c)
	}
	return nil
}

func validateObserverServiceFields(c *ObserverServiceConfig) error {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"agent_id", c.AgentID},
		{"service_name", c.ServiceName},
		{"runtime_dir", c.RuntimeDir},
		{"adapter_socket", c.AdapterSocket},
		{"shim_token_file", c.ShimTokenFile},
		{"harness_ref", c.HarnessRef},
		{"harness_image", c.HarnessImage},
		{"identity_source", c.IdentitySource},
		{"state_dir", c.StateDir},
		{"service_user", c.ServiceUser},
		{"binary", c.Binary},
		{"home_dir", c.HomeDir},
		{"windows_user", c.WindowsUser},
		{"local_app_data", c.LocalAppData},
		{"corroborate", c.Corroborate},
		{"scope", c.Scope},
		{"supervisor_scope", c.SupervisorScope},
		{"platform", c.Platform},
	} {
		if containsControlChars(field.value) {
			return fmt.Errorf("%s contains control characters", field.name)
		}
	}
	if err := ValidateSupervisorScope(c.SupervisorScope); err != nil {
		return err
	}
	if strings.TrimSpace(c.ServiceUser) != c.ServiceUser {
		return fmt.Errorf("service user %q must not have leading or trailing whitespace", c.ServiceUser)
	}
	if err := validateServiceUser(c.ServiceUser); err != nil {
		return err
	}
	if c.Platform == "linux" {
		c.HarnessRef = normalizeSystemdUnitRef(c.HarnessRef)
	}
	if err := validateHarnessRef(c.Platform, c.HarnessRef); err != nil {
		return err
	}
	return nil
}

func validateServiceName(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("service name must not be empty, . or ..")
	}
	if len(name) > 128 {
		return errors.New("service name must be at most 128 bytes")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("service name %q contains invalid character %q", name, c)
	}
	return nil
}

// LaunchdLabel returns the launchd job label.
func (c ObserverServiceConfig) LaunchdLabel() string {
	return c.ServiceName + ".observer." + c.AgentID
}

// LaunchdPlistPath returns ~/Library/LaunchAgents/<svc>.observer.<id>.plist.
func (c ObserverServiceConfig) LaunchdPlistPath() string {
	return filepath.Join(c.HomeDir, "Library", "LaunchAgents", c.LaunchdLabel()+".plist")
}

// LaunchdLogDir returns ~/Library/Logs/<svc>.
func (c ObserverServiceConfig) LaunchdLogDir() string {
	return filepath.Join(c.HomeDir, "Library", "Logs", c.ServiceName)
}

// LaunchdStdoutLogPath returns the launchd stdout log file path.
func (c ObserverServiceConfig) LaunchdStdoutLogPath() string {
	return filepath.Join(c.LaunchdLogDir(), "observer-"+c.AgentID+".out.log")
}

// LaunchdStderrLogPath returns the launchd stderr log file path.
func (c ObserverServiceConfig) LaunchdStderrLogPath() string {
	return filepath.Join(c.LaunchdLogDir(), "observer-"+c.AgentID+".err.log")
}

// SystemdUnitName returns <svc>-observer@<id>.service, the instantiated unit name.
func (c ObserverServiceConfig) SystemdUnitName() string {
	return c.ServiceName + "-observer@" + c.AgentID + ".service"
}

// SystemdUnitPath returns the instantiated unit path for the configured scope.
func (c ObserverServiceConfig) SystemdUnitPath() string {
	if c.Scope == ObserverServiceScopeSystem {
		return filepath.Join("/etc/systemd/system", c.SystemdUnitName())
	}
	return filepath.Join(c.HomeDir, ".config", "systemd", "user", c.SystemdUnitName())
}

// AttachArgs returns the sidecar attach arguments for our service definition.
func (c ObserverServiceConfig) AttachArgs() []string {
	args := []string{
		c.Binary, "adapter", "hermes", "attach",
		"--agent-id", c.AgentID,
		"--adapter-socket", c.AdapterSocket,
		"--runtime-dir", c.RuntimeDir,
		"--shim-token-file", c.ShimTokenFile,
		"--harness-ref", c.HarnessRef,
		"--corroborate", c.Corroborate,
	}
	if c.StateDir != "" {
		args = append(args, "--state-dir", c.StateDir)
	}
	if c.SupervisorScope != "" {
		args = append(args, "--supervisor-scope", c.SupervisorScope)
	}
	if c.Platform == "windows" {
		if c.ServiceName != "" {
			args = append(args, "--service-name", c.ServiceName)
		}
		if c.IdentitySource != "" {
			args = append(args, "--identity-source", c.IdentitySource)
		}
		if c.HarnessImage != "" {
			args = append(args, "--harness-image", c.HarnessImage)
		}
	}
	return args
}

func xmlPlString(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;")
	return r.Replace(s)
}

var launchdPlistTemplate = template.Must(template.New("launchd-plist").Funcs(template.FuncMap{
	"xml": xmlPlString,
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{xml .Label}}</string>
	<key>ProgramArguments</key>
	<array>
{{- range .Args}}
		<string>{{xml .}}</string>
{{- end}}
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>{{xml .Stdout}}</string>
	<key>StandardErrorPath</key>
	<string>{{xml .Stderr}}</string>
</dict>
</plist>
`))

// RenderLaunchdPlist renders our LaunchAgent plist. It performs no I/O.
func RenderLaunchdPlist(cfg ObserverServiceConfig) (string, error) {
	cfg.Platform = "darwin"
	if cfg.Scope == ObserverServiceScopeSystem {
		return "", errors.New("system scope is not supported for launchd LaunchAgents")
	}
	if err := cfg.withDefaults(); err != nil {
		return "", err
	}
	if cfg.LaunchdLabel() == cfg.HarnessRef {
		return "", fmt.Errorf("observer service label %q collides with harness reference", cfg.LaunchdLabel())
	}
	data := struct {
		Label  string
		Args   []string
		Stdout string
		Stderr string
	}{
		Label:  cfg.LaunchdLabel(),
		Args:   cfg.AttachArgs(),
		Stdout: cfg.LaunchdStdoutLogPath(),
		Stderr: cfg.LaunchdStderrLogPath(),
	}
	var b strings.Builder
	if err := launchdPlistTemplate.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// systemdEscapeLiteral neutralizes systemd specifier (%x) and environment
// variable ($VAR) expansion so an argument is passed literally.
func systemdEscapeLiteral(s string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	s = strings.ReplaceAll(s, "$", "$$")
	return s
}

func systemdQuoteArg(s string) string {
	s = systemdEscapeLiteral(s)
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\r\"'\\;") {
		return s
	}
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t")
	return `"` + r.Replace(s) + `"`
}

func renderSystemdExecStart(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = systemdQuoteArg(a)
	}
	// systemd does not perform shell expansion or variable splitting; pass the
	// arguments directly after ExecStart= with literal % and $ characters.
	return strings.Join(quoted, " ")
}

// shellQuote renders a literal shell word safely.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || strings.IndexByte("@%+=:,./_-", c) >= 0 {
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func uniqueHeredocDelimiter(content string) string {
	delim := "AGENTSTATUS_EOF"
	lines := strings.Split(content, "\n")
	for {
		collision := false
		for _, line := range lines {
			if strings.TrimSuffix(line, "\r") == delim {
				collision = true
				break
			}
		}
		if !collision {
			return delim
		}
		delim += "_"
	}
}

func renderSystemdSystemScopeCommand(path, content string) string {
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	delim := uniqueHeredocDelimiter(content)
	return fmt.Sprintf("sudo tee %s >/dev/null <<'%s'\n%s%s", shellQuote(path), delim, content, delim)
}

var systemdUnitTemplate = template.Must(template.New("systemd-unit").Parse(`[Unit]
Description=AgentStatus observer for {{.AgentID}}
After={{.HarnessRef}}
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart={{.ExecStart}}
Restart=always
RestartSec=2
{{- if .ServiceUser}}
User={{.ServiceUser}}
{{- end}}

[Install]
WantedBy={{.WantedBy}}
`))

// RenderSystemdUnit renders our instantiated systemd unit. It performs no I/O.
func RenderSystemdUnit(cfg ObserverServiceConfig) (string, error) {
	if cfg.Platform == "darwin" {
		return "", errors.New("systemd unit rendering is not available on darwin")
	}
	if cfg.Platform == "" {
		cfg.Platform = "linux"
	}
	if err := cfg.withDefaults(); err != nil {
		return "", err
	}
	if cfg.SystemdUnitName() == cfg.HarnessRef {
		return "", fmt.Errorf("observer service unit %q collides with harness reference", cfg.SystemdUnitName())
	}
	wantedBy := "default.target"
	if cfg.Scope == ObserverServiceScopeSystem {
		wantedBy = "multi-user.target"
	}
	data := struct {
		AgentID     string
		HarnessRef  string
		ExecStart   string
		ServiceUser string
		WantedBy    string
	}{
		AgentID:     cfg.AgentID,
		HarnessRef:  cfg.HarnessRef,
		ExecStart:   renderSystemdExecStart(cfg.AttachArgs()),
		ServiceUser: strings.TrimSpace(cfg.ServiceUser),
		WantedBy:    wantedBy,
	}
	var b strings.Builder
	if err := systemdUnitTemplate.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// CommandRunner executes an installation command and forwards its output.
type CommandRunner func(io.Writer, io.Writer, string, ...string) error

// DefaultCommandRunner runs a command from PATH.
func DefaultCommandRunner(stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

type serviceCommand struct {
	Name string
	Args []string
	// Display is the shell-style rendering printed by --plan and system scope.
	Display string
	// Sudo commands are only printed, never executed.
	Sudo bool
}

// InstallObserverOptions controls install-observer and migration service
// installation.
type InstallObserverOptions struct {
	Config ObserverServiceConfig
	Plan   bool
	Force  bool
	Start  bool
	// Reload runs daemon-reload for a user systemd unit even when not starting.
	Reload bool
	// StartUnchanged is retained for compatibility; Start itself now reconciles
	// the actual supervisor state even when the definition is unchanged.
	StartUnchanged bool
	// ActiveCheck optionally reports whether the supervisor already has the
	// service active/loaded. Nil uses the platform probe.
	ActiveCheck func() (bool, error)
	// PlanWithoutStart suppresses start commands in Plan output unless Start
	// is explicitly set (used by migration plans without --start-observer).
	PlanWithoutStart bool
	Out              io.Writer
	Runner           CommandRunner
	// Stdout/Stderr receive child command output; Out receives plan/status lines.
	Stdout io.Writer
	Stderr io.Writer
}

func (opts InstallObserverOptions) serviceActive(cfg ObserverServiceConfig) (bool, error) {
	if opts.ActiveCheck != nil {
		return opts.ActiveCheck()
	}
	switch cfg.Platform {
	case "darwin":
		err := opts.Runner(io.Discard, io.Discard, "launchctl", "print", fmt.Sprintf("gui/%d/%s", cfg.UID, cfg.LaunchdLabel()))
		if err == nil {
			return true, nil
		}
		return false, err
	case "linux":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "systemctl", "--user", "is-active", "--quiet", cfg.SystemdUnitName())
		if err := cmd.Run(); err == nil {
			return true, nil
		} else {
			return false, err
		}
	case "windows":
		exists, err := windowsTaskExists(opts.Runner, cfg.WindowsTaskName())
		if err != nil {
			return false, err
		}
		return exists, nil
	default:
		return false, nil
	}
}

// InstallObserverResult describes what install-observer planned or applied.
type InstallObserverResult struct {
	TargetPath string
	Content    string
	Changed    bool
	Files      []string
	Commands   []string
}

func writeServiceFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(path, data, mode)
}

func readExistingService(path string) (string, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", true, fmt.Errorf("existing service definition %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", true, err
	}
	decoded, err := decodeWindowsTaskXML(data)
	if err != nil {
		return "", true, err
	}
	return decoded, true, nil
}

// InstallObserverService renders and installs only our own observer service
// definition. It never touches harness files or definitions.
func InstallObserverService(opts InstallObserverOptions) (InstallObserverResult, error) {
	var res InstallObserverResult
	cfg := opts.Config
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS
	}
	if cfg.Scope == "" {
		cfg.Scope = ObserverServiceScopeUser
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Stdout == nil {
		opts.Stdout = opts.Out
	}
	if opts.Stderr == nil {
		opts.Stderr = opts.Out
	}
	if opts.Runner == nil {
		opts.Runner = DefaultCommandRunner
	}

	var (
		path    string
		content string
		err     error
		dirs    []string
		cmds    []serviceCommand
	)
	switch cfg.Platform {
	case "darwin":
		callCfg := cfg
		// withDefaults for rendering also fills Binary/HomeDir/UID.
		if err := callCfg.withDefaults(); err != nil {
			return res, err
		}
		cfg = callCfg
		content, err = RenderLaunchdPlist(cfg)
		if err != nil {
			return res, err
		}
		path = cfg.LaunchdPlistPath()
		dirs = []string{filepath.Dir(path), cfg.LaunchdLogDir()}
		if opts.Start || (opts.Plan && !opts.PlanWithoutStart) {
			cmds = append(cmds, serviceCommand{
				Name:    "launchctl",
				Args:    []string{"bootstrap", fmt.Sprintf("gui/%d", cfg.UID), path},
				Display: fmt.Sprintf("launchctl bootstrap gui/%d %s", cfg.UID, path),
			})
		}
	case "linux":
		if err := cfg.withDefaults(); err != nil {
			return res, err
		}
		content, err = RenderSystemdUnit(cfg)
		if err != nil {
			return res, err
		}
		path = cfg.SystemdUnitPath()
		unit := cfg.SystemdUnitName()
		if cfg.Scope == ObserverServiceScopeSystem {
			// System scope is printed as exact sudo commands, never executed or
			// written by this process.
			res.TargetPath = path
			res.Content = content
			res.Files = []string{path}
			commands := []string{
				renderSystemdSystemScopeCommand(path, content),
				"sudo systemctl daemon-reload",
			}
			if opts.Start || (opts.Plan && !opts.PlanWithoutStart) {
				commands = append(commands, "sudo systemctl enable --now "+shellQuote(unit))
			}
			res.Commands = commands
			if opts.Plan {
				fmt.Fprintf(opts.Out, "file: %s\n%s", path, content)
			}
			for _, c := range commands {
				fmt.Fprintln(opts.Out, c)
			}
			return res, nil
		}
		dirs = []string{filepath.Dir(path)}
		if opts.Start || opts.Reload || opts.Plan {
			cmds = append(cmds, serviceCommand{
				Name:    "systemctl",
				Args:    []string{"--user", "daemon-reload"},
				Display: "systemctl --user daemon-reload",
			})
		}
		if opts.Start || (opts.Plan && !opts.PlanWithoutStart) {
			cmds = append(cmds, serviceCommand{
				Name:    "systemctl",
				Args:    []string{"--user", "enable", "--now", unit},
				Display: "systemctl --user enable --now " + unit,
			})
		}
	case "windows":
		if err := cfg.withDefaults(); err != nil {
			return res, err
		}
		content, err = RenderWindowsTaskXML(cfg)
		if err != nil {
			return res, err
		}
		path = cfg.WindowsTaskXMLPath()
		createCmd, err := windowsTaskCreateCommand(cfg, opts.Force)
		if err != nil {
			return res, err
		}
		runCmd, err := windowsTaskRunCommand(cfg)
		if err != nil {
			return res, err
		}
		if cfg.Scope == ObserverServiceScopeSystem {
			// System scope on Windows only prints the XML and exact schtasks
			// commands; it never writes or executes anything.
			res.TargetPath = path
			res.Content = content
			res.Files = []string{path}
			commands := []string{createCmd.Display}
			if opts.Start || (opts.Plan && !opts.PlanWithoutStart) {
				commands = append(commands, runCmd.Display)
			}
			res.Commands = commands
			fmt.Fprintf(opts.Out, "file: %s\n%s", path, content)
			for _, c := range commands {
				fmt.Fprintln(opts.Out, c)
			}
			return res, nil
		}
		dirs = []string{filepath.Dir(path)}
		if opts.Start || opts.Reload || opts.Plan {
			cmds = append(cmds, createCmd)
		}
		if opts.Start || (opts.Plan && !opts.PlanWithoutStart) {
			cmds = append(cmds, runCmd)
		}
	default:
		return res, fmt.Errorf("observer service installation is not supported on %s", cfg.Platform)
	}

	res.TargetPath = path
	res.Content = content
	res.Files = []string{path}
	for _, c := range cmds {
		res.Commands = append(res.Commands, c.Display)
	}

	existing, exists, readErr := readExistingService(path)
	if readErr != nil && !opts.Force {
		return res, readErr
	}
	if exists && existing == content {
		if opts.Plan {
			fmt.Fprintf(opts.Out, "file: %s (unchanged)\n%s", path, content)
			for _, c := range cmds {
				fmt.Fprintf(opts.Out, "command: %s\n", c.Display)
			}
			return res, nil
		}
		if !opts.Start && !opts.Reload {
			// Identical definition and no activation requested: nothing to do.
			return res, nil
		}
		if opts.Start {
			if active, _ := opts.serviceActive(cfg); active {
				// The supervisor already has the desired job loaded/active;
				// avoid a duplicate bootstrap/enable.
				return res, nil
			}
		}
		// Reconcile supervisor state independently of file equality: retry
		// activation after a previous definition-write-then-activation failure.
		for _, c := range cmds {
			if err := opts.Runner(opts.Stdout, opts.Stderr, c.Name, c.Args...); err != nil {
				if cfg.Platform == "windows" {
					return res, fmt.Errorf("registering observer scheduled task %s with schtasks failed: %w", cfg.WindowsTaskName(), err)
				}
				return res, err
			}
		}
		return res, nil
	}
	if exists && !opts.Force {
		return res, fmt.Errorf("refusing to overwrite existing service definition %s without --force", path)
	}
	res.Changed = true
	if opts.Plan {
		fmt.Fprintf(opts.Out, "file: %s\n%s", path, content)
		for _, c := range cmds {
			fmt.Fprintf(opts.Out, "command: %s\n", c.Display)
		}
		return res, nil
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return res, fmt.Errorf("creating %s: %w", d, err)
		}
	}
	// Logs stay private; launchd writes them as the current user.
	if cfg.Platform == "darwin" {
		_ = os.Chmod(cfg.LaunchdLogDir(), 0o700)
	}
	mode := os.FileMode(0o644)
	data := []byte(content)
	if cfg.Platform == "windows" {
		data = encodeWindowsTaskXML(content)
	}
	if err := writeServiceFile(path, data, mode); err != nil {
		return res, err
	}
	if opts.Start && cfg.Platform == "darwin" && (exists || opts.ActiveCheck != nil) {
		if active, _ := opts.serviceActive(cfg); active {
			// The job is already loaded; do not bootstrap it a second time.
			return res, nil
		}
	}
	for _, c := range cmds {
		if c.Sudo {
			fmt.Fprintln(opts.Out, c.Display)
			continue
		}
		if err := opts.Runner(opts.Stdout, opts.Stderr, c.Name, c.Args...); err != nil {
			if cfg.Platform == "windows" {
				return res, fmt.Errorf("registering observer scheduled task %s with schtasks failed: %w", cfg.WindowsTaskName(), err)
			}
			return res, err
		}
	}
	return res, nil
}

// ShimPluginConfig is the observer-shim.json written beside the installed shim.
type ShimPluginConfig struct {
	AgentID            string `json:"agent_id"`
	ObserverRendezvous string `json:"observer_rendezvous"`
	ShimToken          string `json:"shim_token"`
}

// MigrateOptions controls the parent-mode to attach-mode migration.
type MigrateOptions struct {
	AgentID         string
	Plan            bool
	StartObserver   bool
	PluginDir       string
	StateDir        string
	RuntimeDir      string
	AdapterSocket   string
	ShimTokenFile   string
	HarnessRef      string
	HarnessImage    string
	IdentitySource  string
	ServiceName     string
	Corroborate     string
	StateDirSet     bool
	Scope           string
	SupervisorScope string
	ServiceUser     string
	Binary          string
	HomeDir         string
	WindowsUser     string
	LocalAppData    string
	UID             int
	Platform        string
	Out             io.Writer
	Runner          CommandRunner
	Stdout          io.Writer
	Stderr          io.Writer
}

// MigrateResult records the paths and steps of a migration.
type MigrateResult struct {
	PluginConfigPath string
	TokenPath        string
	ServicePath      string
	Steps            []string
	Files            []string
	Commands         []string
	Changed          bool
}

func resolvePluginDir(opts *MigrateOptions) string {
	if strings.TrimSpace(opts.PluginDir) != "" {
		return filepath.Clean(opts.PluginDir)
	}
	if env := strings.TrimSpace(os.Getenv("AGENTSTATUS_HERMES_PLUGIN_DIR")); env != "" {
		return filepath.Clean(env)
	}
	home := opts.HomeDir
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	local := strings.TrimSpace(opts.LocalAppData)
	if local == "" {
		local = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if local == "" && home != "" {
		local = filepath.Join(home, "AppData", "Local")
	}
	var candidates []string
	if hh := strings.TrimSpace(os.Getenv("HERMES_HOME")); hh != "" {
		candidates = append(candidates, filepath.Join(hh, "plugins", "agentstatus"))
	}
	if opts.Platform == "windows" && local != "" {
		candidates = append(candidates,
			filepath.Join(local, "hermes", "plugins", "agentstatus"),
			filepath.Join(local, "Programs", "hermes", "plugins", "agentstatus"),
		)
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".hermes", "plugins", "agentstatus"),
			filepath.Join(home, ".config", "hermes", "plugins", "agentstatus"),
			filepath.Join(home, "Library", "Application Support", "Hermes", "plugins", "agentstatus"),
			filepath.Join(home, ".local", "share", "hermes", "plugins", "agentstatus"),
		)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return filepath.Join(".", "observer-shim.json")
}

func envOr(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

// RunMigrate performs idempotent parent-mode to attach-mode migration steps.
// It writes only our observer service definition, the shim plugin config
// beside the installed shim, and the owner-only shim token file. It never
// edits harness files or the harness service definition.
func RunMigrate(opts MigrateOptions) (MigrateResult, error) {
	var res MigrateResult
	if err := validateAttachAgentID(strings.TrimSpace(opts.AgentID)); err != nil {
		return res, err
	}
	opts.AgentID = strings.TrimSpace(opts.AgentID)
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Stdout == nil {
		opts.Stdout = opts.Out
	}
	if opts.Stderr == nil {
		opts.Stderr = opts.Out
	}
	if opts.Platform == "" {
		opts.Platform = runtime.GOOS
	}
	if opts.HomeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return res, fmt.Errorf("resolving home directory: %w", err)
		}
		opts.HomeDir = home
	}
	if opts.UID == 0 {
		opts.UID = os.Getuid()
	}
	if opts.Platform == "windows" {
		if opts.LocalAppData == "" {
			opts.LocalAppData = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		}
		if opts.LocalAppData == "" && opts.HomeDir != "" {
			opts.LocalAppData = filepath.Join(opts.HomeDir, "AppData", "Local")
		}
	}

	// Prefer values from an existing observer.conf.json when flags are absent.
	var existingConf ObserverConf
	confKnown := false
	defaultState := DefaultAttachStateDir()
	if opts.Platform == "windows" && opts.LocalAppData != "" {
		defaultState = filepath.Join(opts.LocalAppData, AttachServiceName)
	}
	if opts.StateDir == "" {
		opts.StateDir = defaultState
	}
	if conf, err := ReadObserverConf(attachConfPath(opts.StateDir, opts.AgentID)); err == nil {
		existingConf = conf
		confKnown = true
	}
	if confKnown {
		if opts.RuntimeDir == "" {
			opts.RuntimeDir = existingConf.RuntimeDir
		}
		if opts.AdapterSocket == "" {
			opts.AdapterSocket = existingConf.AdapterSocket
		}
		if opts.ShimTokenFile == "" {
			opts.ShimTokenFile = existingConf.ShimTokenFile
		}
		if opts.HarnessRef == "" {
			opts.HarnessRef = existingConf.HarnessRef
		}
		if opts.HarnessImage == "" {
			opts.HarnessImage = existingConf.HarnessImage
		}
		if opts.IdentitySource == "" {
			opts.IdentitySource = existingConf.IdentitySource
		}
		if opts.ServiceName == "" {
			opts.ServiceName = existingConf.ServiceName
		}
		if opts.Corroborate == "" {
			opts.Corroborate = existingConf.Corroborate
		}
		if opts.SupervisorScope == "" {
			opts.SupervisorScope = existingConf.SupervisorScope
		}
	}
	if opts.RuntimeDir == "" {
		if opts.Platform == "windows" && opts.LocalAppData != "" {
			opts.RuntimeDir = filepath.Join(opts.LocalAppData, AttachServiceName, "runtime")
		} else {
			opts.RuntimeDir = DefaultAttachRuntimeDir()
		}
	}
	if opts.ServiceName == "" {
		opts.ServiceName = "agentstatus"
	}
	if opts.HarnessRef == "" {
		if opts.Platform == "linux" {
			opts.HarnessRef = "hermes.service"
		} else {
			opts.HarnessRef = "hermes"
		}
	}
	if opts.Corroborate == "" {
		opts.Corroborate = defaultCorroborateModeForPlatform(opts.Platform)
	}
	if opts.Scope == "" {
		opts.Scope = ObserverServiceScopeUser
	}
	if opts.AdapterSocket == "" {
		opts.AdapterSocket = filepath.Join(opts.RuntimeDir, "agents", opts.AgentID, "adapter.sock")
	}
	if opts.ShimTokenFile == "" {
		opts.ShimTokenFile = filepath.Join(opts.StateDir, "agents", opts.AgentID, "shim-token")
	}

	pluginDir := resolvePluginDir(&opts)
	pluginConfigPath := filepath.Join(pluginDir, "observer-shim.json")
	res.PluginConfigPath = pluginConfigPath
	res.TokenPath = opts.ShimTokenFile

	// Resolve or generate the 256-bit shim token.
	token, tokenExists, err := func() (string, bool, error) {
		if _, statErr := os.Lstat(opts.ShimTokenFile); statErr == nil {
			tok, rerr := readShimTokenFile(opts.ShimTokenFile)
			if rerr != nil {
				return "", true, rerr
			}
			return tok, true, nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", false, statErr
		}
		if env := strings.TrimSpace(os.Getenv("AGENTSTATUS_HERMES_SHIM_TOKEN")); validShimToken(env) {
			return env, false, nil
		}
		tok, rerr := randomHexBytes(32)
		if rerr != nil {
			return "", false, rerr
		}
		return tok, false, nil
	}()
	if err != nil {
		return res, fmt.Errorf("shim token: %w", err)
	}

	pluginConfig := ShimPluginConfig{
		AgentID:            opts.AgentID,
		ObserverRendezvous: opts.StateDir,
		ShimToken:          token,
	}
	pluginJSON, err := json.MarshalIndent(pluginConfig, "", "  ")
	if err != nil {
		return res, err
	}
	pluginJSON = append(pluginJSON, '\n')

	// Preflight the whole configuration and every target before any write.
	serviceCfg := ObserverServiceConfig{
		AgentID:         opts.AgentID,
		ServiceName:     opts.ServiceName,
		RuntimeDir:      opts.RuntimeDir,
		AdapterSocket:   opts.AdapterSocket,
		ShimTokenFile:   opts.ShimTokenFile,
		HarnessRef:      opts.HarnessRef,
		HarnessImage:    opts.HarnessImage,
		IdentitySource:  opts.IdentitySource,
		Corroborate:     opts.Corroborate,
		StateDir:        opts.StateDir,
		Scope:           opts.Scope,
		SupervisorScope: opts.SupervisorScope,
		ServiceUser:     opts.ServiceUser,
		Binary:          opts.Binary,
		HomeDir:         opts.HomeDir,
		WindowsUser:     opts.WindowsUser,
		LocalAppData:    opts.LocalAppData,
		UID:             opts.UID,
		Platform:        opts.Platform,
	}
	serviceCfg, serviceContent, servicePath, err := prepareObserverServiceConfig(serviceCfg)
	if err != nil {
		return res, err
	}
	if err := preflightPluginConfig(pluginConfigPath, opts.AgentID); err != nil {
		return res, err
	}
	collisionTargets := []string{pluginConfigPath, opts.ShimTokenFile, servicePath}
	if serviceCfg.Platform == "darwin" {
		// The launchd log directory and every file inside it are write
		// targets too; no other target may equal, contain, or live under it.
		collisionTargets = append(collisionTargets, serviceCfg.LaunchdLogDir())
	}
	if err := ensureDistinctTargets(serviceCfg.Platform, collisionTargets...); err != nil {
		return res, err
	}
	if existing, exists, rerr := readExistingService(servicePath); rerr != nil {
		return res, rerr
	} else if exists && existing != serviceContent {
		return res, fmt.Errorf("refusing to overwrite existing conflicting service definition %s", servicePath)
	}
	if err := preflightMigrationTargets(opts, serviceCfg, pluginDir, pluginConfigPath, servicePath, tokenExists); err != nil {
		return res, err
	}

	res.Steps = append(res.Steps,
		"write plugin configuration "+pluginConfigPath,
		"ensure shim token file "+opts.ShimTokenFile,
		"install observer service definition",
	)
	if opts.StartObserver {
		res.Steps = append(res.Steps, "start observer service")
	} else {
		res.Steps = append(res.Steps, "leave observer service stopped (use --start-observer to start it)")
	}
	res.Steps = append(res.Steps, "restore the harness canonical definition through the harness's own installer or restart path")

	res.Files = append(res.Files, pluginConfigPath, opts.ShimTokenFile)

	if opts.Plan {
		fmt.Fprintln(opts.Out, "plan: migrate to attach mode (no files written, no commands run)")
		for i, step := range res.Steps {
			fmt.Fprintf(opts.Out, "step %d: %s\n", i+1, step)
		}
		for _, f := range res.Files {
			fmt.Fprintf(opts.Out, "target file: %s\n", f)
		}
		redactedConfig := pluginConfig
		redactedConfig.ShimToken = "[redacted]"
		redactedJSON, err := json.MarshalIndent(redactedConfig, "", "  ")
		if err != nil {
			return res, err
		}
		redactedJSON = append(redactedJSON, '\n')
		fmt.Fprintf(opts.Out, "target plugin config: %s\n%s", pluginConfigPath, redactedJSON)
		if !tokenExists {
			fmt.Fprintf(opts.Out, "target token file: %s (new 64-hex token)\n", opts.ShimTokenFile)
		}
		installRes, ierr := InstallObserverService(InstallObserverOptions{
			Config:           serviceCfg,
			Plan:             true,
			Force:            false,
			Start:            opts.StartObserver,
			PlanWithoutStart: true,
			Out:              opts.Out,
			Runner:           opts.Runner,
			Stdout:           opts.Stdout,
			Stderr:           opts.Stderr,
		})
		if ierr != nil {
			return res, ierr
		}
		res.ServicePath = installRes.TargetPath
		res.Commands = installRes.Commands
		res.Files = append(res.Files, installRes.Files...)
		fmt.Fprintln(opts.Out, "operator instruction: restore the harness canonical definition through the harness's own restart or installer path; this tool never edits harness files or the harness service definition.")
		return res, nil
	}

	// Step 1: ensure owner-only shim token file.
	if !tokenExists {
		agentDir := filepath.Dir(opts.ShimTokenFile)
		if err := ensurePrivateDir(agentDir); err != nil {
			return res, fmt.Errorf("shim token directory: %w", err)
		}
		if err := writeFileAtomic(opts.ShimTokenFile, []byte(token+"\n"), 0o600); err != nil {
			return res, fmt.Errorf("writing shim token file: %w", err)
		}
	} else if info, statErr := os.Lstat(opts.ShimTokenFile); statErr == nil && platformModeChecksEnabled() && info.Mode().Perm() != 0o600 {
		if err := os.Chmod(opts.ShimTokenFile, 0o600); err != nil {
			return res, err
		}
	}

	// Step 2: write or refresh observer-shim.json beside the installed shim.
	changedPlugin, err := writeOrRefreshPluginConfig(pluginDir, pluginConfigPath, pluginJSON)
	if err != nil {
		return res, fmt.Errorf("plugin configuration: %w", err)
	}
	if changedPlugin {
		res.Changed = true
	}

	// Step 3: install observer service definition, starting only when asked.
	installRes, err := InstallObserverService(InstallObserverOptions{
		Config:         serviceCfg,
		Plan:           false,
		Force:          false,
		Start:          opts.StartObserver,
		StartUnchanged: opts.StartObserver,
		Out:            opts.Out,
		Runner:         opts.Runner,
		Stdout:         opts.Stdout,
		Stderr:         opts.Stderr,
	})
	if err != nil {
		return res, err
	}
	res.ServicePath = installRes.TargetPath
	res.Commands = installRes.Commands
	res.Files = append(res.Files, installRes.Files...)
	if installRes.Changed {
		res.Changed = true
	}
	for i, step := range res.Steps {
		fmt.Fprintf(opts.Out, "step %d: %s\n", i+1, step)
		if i == len(res.Steps)-1 {
			fmt.Fprintln(opts.Out, "operator instruction: restore the harness canonical definition through the harness's own restart or installer path (for example rerun the harness installer or restart the harness service); this tool never edits harness files or the harness service definition.")
		}
	}
	return res, nil
}

func prepareObserverServiceConfig(cfg ObserverServiceConfig) (ObserverServiceConfig, string, string, error) {
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS
	}
	if cfg.Scope == "" {
		cfg.Scope = ObserverServiceScopeUser
	}
	switch cfg.Platform {
	case "darwin":
		if err := cfg.withDefaults(); err != nil {
			return cfg, "", "", err
		}
		content, err := RenderLaunchdPlist(cfg)
		if err != nil {
			return cfg, "", "", err
		}
		return cfg, content, cfg.LaunchdPlistPath(), nil
	case "linux":
		if err := cfg.withDefaults(); err != nil {
			return cfg, "", "", err
		}
		content, err := RenderSystemdUnit(cfg)
		if err != nil {
			return cfg, "", "", err
		}
		return cfg, content, cfg.SystemdUnitPath(), nil
	case "windows":
		if err := cfg.withDefaults(); err != nil {
			return cfg, "", "", err
		}
		content, err := RenderWindowsTaskXML(cfg)
		if err != nil {
			return cfg, "", "", err
		}
		return cfg, content, cfg.WindowsTaskXMLPath(), nil
	default:
		return cfg, "", "", fmt.Errorf("observer service installation is not supported on %s", cfg.Platform)
	}
}

func preflightPluginConfig(path, agentID string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("existing plugin configuration %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var existing ShimPluginConfig
	if err := json.Unmarshal(data, &existing); err != nil {
		return fmt.Errorf("refusing to overwrite conflicting plugin configuration %s: %w", path, err)
	}
	if existing.AgentID != agentID {
		return fmt.Errorf("refusing to overwrite conflicting plugin configuration %s for agent %q (want %q)", path, existing.AgentID, agentID)
	}
	return nil
}

func canonicalTargetPath(path, platform string) string {
	clean := filepath.Clean(path)
	if abs, err := filepath.Abs(path); err == nil {
		clean = filepath.Clean(abs)
	}
	if platform == "darwin" || platform == "windows" {
		// Default macOS and Windows volumes are case-insensitive, so fold
		// case to catch collisions such as Logs/AGENTSTATUS and Logs/agentstatus.
		clean = strings.ToLower(clean)
	}
	return clean
}

func ensureDistinctTargets(platform string, paths ...string) error {
	seen := make(map[string]string, len(paths))
	for _, p := range paths {
		key := canonicalTargetPath(p, platform)
		if prev, ok := seen[key]; ok {
			return fmt.Errorf("target paths collide: %s and %s both resolve to %s", prev, p, key)
		}
		for prevKey, prev := range seen {
			if pathWithinTarget(key, prevKey) || pathWithinTarget(prevKey, key) {
				return fmt.Errorf("target paths collide: %s (%s) and %s (%s) overlap", prev, prevKey, p, key)
			}
		}
		seen[key] = p
	}
	return nil
}

func pathWithinTarget(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func preflightDirectory(path, label string, mustExist bool) error {
	clean := filepath.Clean(path)
	missing := false
	cur := clean
	for {
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if mustExist {
				return fmt.Errorf("%s %s does not exist", label, cur)
			}
			missing = true
			parent := filepath.Dir(cur)
			if parent == cur {
				return fmt.Errorf("%s %s does not exist and cannot be created", label, cur)
			}
			cur = parent
			continue
		}
		if err != nil {
			return fmt.Errorf("%s %s: %w", label, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s %s is a symlink", label, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s %s is not a directory", label, cur)
		}
		if !platformModeChecksEnabled() {
			return nil
		}
		owned := checkOwnerUID(cur, info) == nil
		if !missing && !owned {
			return fmt.Errorf("%s %s is not owned by the current user", label, cur)
		}
		perm := info.Mode().Perm()
		if owned {
			if perm&0o300 != 0o300 {
				return fmt.Errorf("%s %s is not writable (mode %04o)", label, cur, perm)
			}
		} else if perm&0o003 != 0o003 {
			return fmt.Errorf("%s %s is not writable (mode %04o)", label, cur, perm)
		}
		return nil
	}
}

func preflightExistingFile(path, label string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s %s is not a regular file", label, path)
	}
	if !platformModeChecksEnabled() {
		if runtime.GOOS == "windows" {
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return fmt.Errorf("%s %s is not writable: %w", label, path, err)
			}
			_ = f.Close()
		}
		return nil
	}
	if err := checkOwnerUID(path, info); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if info.Mode().Perm()&0o200 == 0 {
		return fmt.Errorf("%s %s is not writable (mode %04o)", label, path, info.Mode().Perm())
	}
	return nil
}

// Windows ACL verification seams. On Unix these default to no-ops from
// socketauth; Unix tests can replace them to simulate Windows ACL failures.
var (
	verifyWindowsPrivateFile = socketauth.VerifyPrivateFile
	verifyWindowsPrivateDir  = socketauth.VerifyPrivateDir
)

func preflightWindowsPrivateFile(platform, path, label string) error {
	if platform != "windows" {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s %s is not a regular file", label, path)
	}
	if err := verifyWindowsPrivateFile(path); err != nil {
		return fmt.Errorf("%s %s has insecure Windows ACL: %w", label, path, err)
	}
	return nil
}

func preflightWindowsPrivateDir(platform, path, label string) error {
	if platform != "windows" {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s %s is not a directory", label, path)
	}
	if err := verifyWindowsPrivateDir(path); err != nil {
		return fmt.Errorf("%s %s has insecure Windows ACL: %w", label, path, err)
	}
	return nil
}

func preflightMigrationTargets(opts MigrateOptions, cfg ObserverServiceConfig, pluginDir, pluginConfigPath, servicePath string, tokenExists bool) error {
	if err := preflightDirectory(pluginDir, "plugin directory", true); err != nil {
		return err
	}
	tokenDir := filepath.Dir(opts.ShimTokenFile)
	if tokenExists {
		if err := preflightDirectory(tokenDir, "shim token directory", true); err != nil {
			return err
		}
		if err := preflightWindowsPrivateDir(cfg.Platform, tokenDir, "shim token directory"); err != nil {
			return err
		}
	} else {
		if info, err := os.Lstat(tokenDir); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("shim token directory %s is a symlink", tokenDir)
			}
			if !info.IsDir() {
				return fmt.Errorf("shim token directory %s is not a directory", tokenDir)
			}
			if err := preflightWindowsPrivateDir(cfg.Platform, tokenDir, "shim token directory"); err != nil {
				return err
			}
			if platformModeChecksEnabled() {
				if err := checkOwnerUID(tokenDir, info); err != nil {
					return fmt.Errorf("shim token directory: %w", err)
				}
				if info.Mode().Perm() != 0o700 {
					return fmt.Errorf("shim token directory %s has mode %04o, want 0700", tokenDir, info.Mode().Perm())
				}
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := preflightDirectory(tokenDir, "shim token directory", false); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("shim token directory %s: %w", tokenDir, err)
		}
	}
	writeService := !((cfg.Platform == "linux" || cfg.Platform == "windows") && cfg.Scope == ObserverServiceScopeSystem)
	if writeService {
		if err := preflightDirectory(filepath.Dir(servicePath), "service directory", false); err != nil {
			return err
		}
	}
	if cfg.Platform == "darwin" {
		if err := preflightDirectory(cfg.LaunchdLogDir(), "launchd log directory", false); err != nil {
			return err
		}
		if err := preflightExistingFile(cfg.LaunchdStdoutLogPath(), "launchd stdout log file"); err != nil {
			return err
		}
		if err := preflightExistingFile(cfg.LaunchdStderrLogPath(), "launchd stderr log file"); err != nil {
			return err
		}
	}
	if err := preflightExistingFile(pluginConfigPath, "plugin configuration"); err != nil {
		return err
	}
	if err := preflightWindowsPrivateFile(cfg.Platform, pluginConfigPath, "plugin configuration"); err != nil {
		return err
	}
	if err := preflightExistingFile(opts.ShimTokenFile, "shim token file"); err != nil {
		return err
	}
	if err := preflightWindowsPrivateFile(cfg.Platform, opts.ShimTokenFile, "shim token file"); err != nil {
		return err
	}
	if writeService {
		if err := preflightExistingFile(servicePath, "observer service definition"); err != nil {
			return err
		}
	}
	return nil
}

func writeOrRefreshPluginConfig(dir, path string, data []byte) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("%s is not a regular file", path)
		}
		existing, rerr := os.ReadFile(path)
		if rerr != nil {
			return false, rerr
		}
		if string(existing) == string(data) {
			if platformModeChecksEnabled() && info.Mode().Perm() != 0o600 {
				if cerr := os.Chmod(path, 0o600); cerr != nil {
					return false, cerr
				}
				return true, nil
			}
			return false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// DoctorCheck is one doctor verification result.
type DoctorCheck struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Reason string `json:"reason,omitempty"`
}

// DoctorReport is the full doctor result.
type DoctorReport struct {
	Pass   bool          `json:"pass"`
	Checks []DoctorCheck `json:"checks"`
}

// DoctorOptions controls doctor verification. Zero values use platform
// defaults and real OS/supervisor/endpoint probes.
type DoctorOptions struct {
	AgentID          string
	StateDir         string
	RuntimeDir       string
	Platform         string
	Supervisor       SupervisorReader
	IdentityReader   IdentityReader
	EndpointSnapshot func() (map[string]any, error)
	TaskExists       func(taskName string) (bool, error)
}

func checkEventSocket(rec ObserverRecord) error {
	if rec.Transport == "tcp" {
		return checkTCPEventSocket(rec)
	}
	if err := verifyAttachSocket(rec.Address); err != nil {
		return err
	}
	dir := filepath.Dir(rec.Address)
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("socket directory %s is not a real directory", dir)
	}
	return checkPrivateDir(dir, info)
}

func checkTCPEventSocket(rec ObserverRecord) error {
	if err := validateAttachTCPAddress(rec.Address); err != nil {
		return err
	}
	if rec.TokenFile == nil || strings.TrimSpace(*rec.TokenFile) == "" {
		return errors.New("discovery record is missing token_file")
	}
	tokenPath := *rec.TokenFile
	info, err := os.Lstat(tokenPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("event token file %s is not a regular file", tokenPath)
	}
	if err := checkPrivateFile(tokenPath, info); err != nil {
		return err
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return err
	}
	if !validShimToken(strings.TrimSpace(string(data))) {
		return fmt.Errorf("event token file %s does not contain a 64-hex token", tokenPath)
	}
	return nil
}

func doctorEndpointSnapshot(agentID, runtimeDir string) (map[string]any, error) {
	socket := serve.LayoutFor(runtimeDir, agentID).StatusSocket
	conn, err := dialUnixStatus(socket)
	if err != nil {
		return nil, fmt.Errorf("endpoint status socket unreachable: %w", err)
	}
	if conn == nil {
		return nil, errors.New("endpoint status socket unavailable")
	}
	defer conn.Close()
	snap, err := conn.snapshot()
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func validateDoctorEndpointSnapshot(snap map[string]any) error {
	return validateDoctorEndpointSnapshotForPlatform(snap, runtime.GOOS, "peer_cred")
}

func validateDoctorEndpointSnapshotForPlatform(snap map[string]any, platform string, sourceOverride ...string) error {
	configuredSource := "peer_cred"
	if len(sourceOverride) > 0 && sourceOverride[0] != "" {
		configuredSource = sourceOverride[0]
	}
	if snap == nil {
		return errors.New("endpoint snapshot unavailable")
	}
	sup, _ := snap["supervision"].(string)
	if sup != "external" {
		return fmt.Errorf("endpoint supervision is %q, want %q", sup, "external")
	}
	obs, _ := snap["observation"].(string)
	if obs != "full" {
		return fmt.Errorf("endpoint observation is %q, want %q", obs, "full")
	}
	v, ok := snap["identity_source"]
	if !ok {
		return errors.New("endpoint snapshot is missing identity_source")
	}
	src, ok := v.(string)
	if configuredSource == "token" && platform != "windows" {
		return fmt.Errorf("configured identity source %q is not valid on %s", configuredSource, platform)
	}
	if !ok || src != configuredSource {
		return fmt.Errorf("endpoint identity_source is %q, want configured %q", src, configuredSource)
	}
	if src == "token" {
		v, ok = snap["identity_corroborated"]
		if !ok {
			return errors.New("endpoint snapshot is missing identity_corroborated for token identity")
		}
		corroborated, ok := v.(bool)
		if !ok {
			return errors.New("endpoint identity_corroborated is not a boolean")
		}
		if !corroborated {
			return errors.New("endpoint reports uncorroborated token identity")
		}
	}
	v, ok = snap["observer_connected"]
	if !ok {
		return errors.New("endpoint snapshot is missing observer_connected")
	}
	connected, ok := v.(bool)
	if !ok || !connected {
		return errors.New("endpoint reports observer disconnected")
	}
	v, ok = snap["shim_connected"]
	if !ok {
		return errors.New("endpoint snapshot is missing shim_connected")
	}
	connected, ok = v.(bool)
	if !ok || !connected {
		return errors.New("endpoint reports shim disconnected")
	}
	if obs, ok := snap["observer"].(map[string]any); ok {
		if v, exists := obs["shim_connected"]; exists {
			connected, ok := v.(bool)
			if !ok || !connected {
				return errors.New("endpoint observer object reports shim disconnected")
			}
		}
	}
	return nil
}

func readDoctorBoundIdentity(path string) (*PersistedIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := checkPrivateFile(path, info); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st ObserverStateFile
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return st.LastIdentity, nil
}

// RunDoctor checks observer liveness, discovery permissions, live bound
// identity with matching start token, required corroboration, and an endpoint
// snapshot with external supervision, full observation, and a peer-credential
// binding.
func RunDoctor(opts DoctorOptions) DoctorReport {
	report := DoctorReport{Pass: true}
	add := func(name string, pass bool, reason string) {
		if !pass {
			report.Pass = false
		}
		report.Checks = append(report.Checks, DoctorCheck{Name: name, Pass: pass, Reason: reason})
	}
	if err := validateAttachAgentID(strings.TrimSpace(opts.AgentID)); err != nil {
		add("arguments", false, err.Error())
		return report
	}
	platform := opts.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = DefaultAttachStateDir()
	}
	runtimeDir := opts.RuntimeDir
	if runtimeDir == "" {
		runtimeDir = serve.DefaultRuntimeDir()
	}

	// 1. Observer lock is held by a live process.
	if held, err := observerLockHeld(attachLockPath(stateDir, opts.AgentID)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			add("observer_lock", false, "observer lock file is missing (observer not running)")
		} else {
			add("observer_lock", false, "observer lock unreadable: "+err.Error())
		}
	} else if !held {
		add("observer_lock", false, "observer lock is not held (observer not running)")
	} else {
		add("observer_lock", true, "")
	}

	// 2. Discovery record exists with required ownership/mode.
	rec, recErr := ReadObserverRecord(attachRecordPath(stateDir, opts.AgentID))
	if recErr != nil {
		add("discovery_record", false, recErr.Error())
		add("event_socket", false, "no discovery record")
	} else {
		add("discovery_record", true, "")
		// 3. Event socket is owner-only inside a 0700 owner directory.
		if err := checkEventSocket(rec); err != nil {
			add("event_socket", false, err.Error())
		} else {
			add("event_socket", true, "")
		}
	}

	// 4. A bound identity (pid + start token) is persisted and still refers
	// to the live process with the same start token.
	var bound *PersistedIdentity
	lastID, stErr := readDoctorBoundIdentity(attachStatePath(stateDir, opts.AgentID))
	if stErr != nil {
		add("bound_identity", false, "observer state: "+stErr.Error())
	} else if lastID == nil || lastID.PID <= 0 || strings.TrimSpace(lastID.StartToken) == "" {
		add("bound_identity", false, "observer state has no bound identity (pid and start token)")
	} else {
		idReader := opts.IdentityReader
		if idReader == nil {
			idReader = OSIdentityReader{}
		}
		switch {
		case !idReader.Alive(lastID.PID):
			add("bound_identity", false, fmt.Sprintf("bound harness pid %d is not alive", lastID.PID))
		default:
			tok, tokErr := idReader.StartToken(lastID.PID)
			if tokErr != nil {
				add("bound_identity", false, fmt.Sprintf("bound harness pid %d start token unreadable: %v", lastID.PID, tokErr))
			} else if tok != lastID.StartToken {
				add("bound_identity", false, fmt.Sprintf("bound harness pid %d start token does not match the current process", lastID.PID))
			} else {
				bound = lastID
				add("bound_identity", true, "")
			}
		}
	}

	// 5. Corroboration when required (mode from observer.conf.json).
	conf, confErr := ReadObserverConf(attachConfPath(stateDir, opts.AgentID))
	mode := defaultCorroborateModeForPlatform(platform)
	harnessRef := ""
	harnessImage := ""
	serviceName := "agentstatus"
	identitySource := ""
	if confErr == nil {
		mode = conf.Corroborate
		harnessRef = conf.HarnessRef
		harnessImage = conf.HarnessImage
		identitySource = conf.IdentitySource
		if strings.TrimSpace(conf.ServiceName) != "" {
			serviceName = conf.ServiceName
		}
	}
	if identitySource == "token" {
		// Token identity source always requires supervisor corroboration.
		mode = CorroborateRequired
	}
	if mode == CorroborateOff {
		add("corroboration", true, "skipped (corroborate off)")
	} else if mode == CorroboratePreferred {
		add("corroboration", true, "not required (corroborate preferred)")
	} else if confErr != nil {
		add("corroboration", false, "observer config unreadable for required corroboration: "+confErr.Error())
	} else if bound == nil {
		add("corroboration", false, "no bound harness identity to corroborate")
	} else if strings.TrimSpace(harnessRef) == "" {
		add("corroboration", false, "observer config has no harness_ref for required corroboration")
	} else {
		reader := opts.Supervisor
		if reader == nil {
			if platform == "windows" {
				reader = &WindowsSupervisorReader{ImageGlob: harnessImage}
			} else {
				reader = DefaultSupervisorReader(conf.SupervisorScope)
			}
		}
		ok, err := reader.Corroborate(bound.PID, harnessRef)
		if err != nil {
			add("corroboration", false, "supervisor state unreadable: "+err.Error())
		} else if !ok {
			add("corroboration", false, fmt.Sprintf("harness pid %d is not corroborated by %s", bound.PID, harnessRef))
		} else {
			add("corroboration", true, "")
		}
	}

	// 6. Endpoint snapshot must be reachable and show external supervision
	// with full observation and a current peer-credential binding.
	var snap map[string]any
	var snapErr error
	if opts.EndpointSnapshot != nil {
		snap, snapErr = opts.EndpointSnapshot()
	} else {
		snap, snapErr = doctorEndpointSnapshot(opts.AgentID, runtimeDir)
	}
	if snapErr != nil {
		add("endpoint_snapshot", false, "endpoint snapshot unreadable: "+snapErr.Error())
	} else if snap == nil {
		add("endpoint_snapshot", false, "endpoint snapshot unavailable")
	} else {
		configuredSource := "peer_cred"
		if confErr == nil && strings.TrimSpace(identitySource) != "" {
			configuredSource = strings.ToLower(strings.TrimSpace(identitySource))
		}
		if err := validateDoctorEndpointSnapshotForPlatform(snap, platform, configuredSource); err != nil {
			add("endpoint_snapshot", false, err.Error())
		} else {
			add("endpoint_snapshot", true, "")
		}
	}

	// 7. On Windows the observer is a Task Scheduler task; verify that the
	// task is registered.
	if platform == "windows" || opts.TaskExists != nil {
		task := `\` + serviceName + `\observer-` + opts.AgentID
		check := opts.TaskExists
		if check == nil {
			check = func(name string) (bool, error) {
				return windowsTaskExists(nil, name)
			}
		}
		exists, err := check(task)
		if err != nil {
			add("scheduled_task", false, fmt.Sprintf("scheduled task %s probe failed: %v", task, err))
		} else if !exists {
			add("scheduled_task", false, fmt.Sprintf("scheduled task %s is not registered", task))
		} else {
			add("scheduled_task", true, "")
		}
	}
	return report
}
