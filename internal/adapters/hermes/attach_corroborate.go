package hermes

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Corroboration modes for attach-mode shim identities.
const (
	CorroborateRequired  = "required"
	CorroboratePreferred = "preferred"
	CorroborateOff       = "off"

	// DefaultCorroborateMode is the CLI and installer default on Unix.
	DefaultCorroborateMode = CorroborateRequired

	// maxDescendantHops bounds the launchd parent-pid walk.
	maxDescendantHops = 16
)

// ParseCorroborateMode validates a corroboration mode. An empty value selects
// DefaultCorroborateMode.
func ParseCorroborateMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return DefaultCorroborateMode, nil
	}
	switch m {
	case CorroborateRequired, CorroboratePreferred, CorroborateOff:
		return m, nil
	default:
		return "", fmt.Errorf("invalid corroborate mode %q (want required, preferred, or off)", mode)
	}
}

// SupervisorReader corroborates a candidate harness pid against the native
// supervisor named by harnessRef (systemd unit or launchd label). Any error
// means unreadable supervisor state and must be treated as not corroborated.
type SupervisorReader interface {
	Corroborate(pid int, harnessRef string) (bool, error)
}

// SupervisorPIDReader is an optional capability of a SupervisorReader that
// resolves the currently running harness pid from the native supervisor. Any
// error means unreadable or ambiguous supervisor state and must fail closed.
type SupervisorPIDReader interface {
	ResolveHarnessPID(harnessRef string) (int, error)
}

// SupervisorReaderFunc adapts a function to SupervisorReader.
type SupervisorReaderFunc func(pid int, harnessRef string) (bool, error)

func (f SupervisorReaderFunc) Corroborate(pid int, harnessRef string) (bool, error) {
	return f(pid, harnessRef)
}

// DefaultSupervisorReader selects the native supervisor for the current Unix
// platform. scope is "user", "system", or "" (auto for systemd).
func DefaultSupervisorReader(scope string) SupervisorReader {
	switch runtime.GOOS {
	case "linux":
		return &SystemdSupervisorReader{Scope: scope}
	case "darwin":
		return &LaunchdSupervisorReader{}
	case "windows":
		return &WindowsSupervisorReader{}
	default:
		return SupervisorReaderFunc(func(int, string) (bool, error) {
			return false, fmt.Errorf("supervisor corroboration is not supported on %s", runtime.GOOS)
		})
	}
}

// defaultCorroborateModeForPlatform returns the default corroboration mode:
// required on Unix and preferred on Windows (design Q5).
func defaultCorroborateModeForPlatform(platform string) string {
	if platform == "windows" {
		return CorroboratePreferred
	}
	return CorroborateRequired
}

// DefaultCorroborateModeForPlatform returns the default corroboration mode for
// the named platform (required on Unix, preferred on Windows).
func DefaultCorroborateModeForPlatform(platform string) string {
	return defaultCorroborateModeForPlatform(platform)
}

func defaultCommandOutput(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return out, err
	}
	return out, nil
}

// ParseSystemdMainPID parses the output of
// systemctl [--user] show -p MainPID --value UNIT. The output must contain a
// single value: extra lines are ambiguous and rejected.
func ParseSystemdMainPID(output string) (int, error) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || trimmed == "-" {
		return 0, errors.New("empty systemd MainPID")
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return 0, fmt.Errorf("systemd MainPID output has unexpected extra lines")
	}
	if strings.HasPrefix(trimmed, "MainPID=") {
		trimmed = strings.TrimPrefix(trimmed, "MainPID=")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(trimmed))
	if err != nil {
		return 0, fmt.Errorf("invalid systemd MainPID %q", output)
	}
	if pid <= 0 {
		return 0, fmt.Errorf("systemd MainPID is not running (%d)", pid)
	}
	return pid, nil
}

// ValidateSupervisorScope validates the systemd supervisor scope hint. An
// empty value selects auto (user then system); any non-empty value must name a
// known scope alias.
func ValidateSupervisorScope(scope string) error {
	_, err := parseSystemdScopes(scope)
	return err
}

func parseSystemdScopes(scope string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "":
		return []string{"user", "system"}, nil
	case "user", "user-systemd", "systemd-user":
		return []string{"user"}, nil
	case "system", "system-systemd", "systemd-system":
		return []string{"system"}, nil
	default:
		return nil, fmt.Errorf("invalid supervisor scope %q (want user, system, or empty)", scope)
	}
}

func systemdUnitNames(unit string) []string {
	unit = strings.TrimSpace(unit)
	if unit == "" {
		return nil
	}
	names := []string{unit}
	if !strings.HasSuffix(unit, ".service") {
		names = append(names, unit+".service")
	}
	return names
}

func cgroupPathMatchesUnit(content, unit string, match func(path, last string) bool) bool {
	names := systemdUnitNames(unit)
	if len(names) == 0 || match == nil {
		return false
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		path := line
		if len(parts) == 3 {
			path = parts[2]
		}
		path = strings.TrimRight(strings.TrimSpace(path), "/")
		if path == "" {
			continue
		}
		last := path
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			last = path[i+1:]
		}
		for _, name := range names {
			if last == name && match(path, last) {
				return true
			}
		}
	}
	return false
}

// CgroupMatchesUnit reports whether any cgroup path in /proc/<pid>/cgroup ends
// in /<unit>. A bare unit name also matches the corresponding .service unit.
// It does not check the manager hierarchy; prefer CgroupMatchesUnitForScope.
func CgroupMatchesUnit(content, unit string) bool {
	return cgroupPathMatchesUnit(content, unit, func(string, string) bool { return true })
}

func cgroupPathInScope(path, scope string, uid int) bool {
	switch scope {
	case "system":
		return strings.HasPrefix(path, "/system.slice/")
	case "user":
		if uid < 0 {
			return false
		}
		return strings.HasPrefix(path, "/user.slice/user-"+strconv.Itoa(uid)+".slice/")
	default:
		return false
	}
}

// CgroupMatchesUnitForScope reports whether a cgroup path matches unit within
// the hierarchy of the selected systemd manager. User-scope units must live
// under /user.slice/user-<uid>.slice/ and system-scope units under
// /system.slice/.
func CgroupMatchesUnitForScope(content, unit, scope string, uid int) bool {
	if scope != "user" && scope != "system" {
		return false
	}
	return cgroupPathMatchesUnit(content, unit, func(path, _ string) bool {
		return cgroupPathInScope(path, scope, uid)
	})
}

// SystemdSupervisorReader corroborates a pid using systemd MainPID and the
// process cgroup path. Tests inject RunCommand and ReadFile.
type SystemdSupervisorReader struct {
	// Scope is "user", "system", or "" to try the user manager then the system manager.
	Scope      string
	RunCommand func(name string, args ...string) ([]byte, error)
	ReadFile   func(path string) ([]byte, error)
	// ProcRoot defaults to /proc.
	ProcRoot string
	// UID is the user whose user manager is selected. Zero defaults to os.Getuid().
	UID int
}

func (r *SystemdSupervisorReader) run(name string, args ...string) ([]byte, error) {
	if r.RunCommand != nil {
		return r.RunCommand(name, args...)
	}
	return defaultCommandOutput(name, args...)
}

func (r *SystemdSupervisorReader) readFile(path string) ([]byte, error) {
	if r.ReadFile != nil {
		return r.ReadFile(path)
	}
	return os.ReadFile(path)
}

func (r *SystemdSupervisorReader) Corroborate(pid int, harnessRef string) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid harness pid")
	}
	unit := strings.TrimSpace(harnessRef)
	if unit == "" {
		return false, errors.New("empty harness ref")
	}
	scopes, scopeErr := parseSystemdScopes(r.Scope)
	if scopeErr != nil {
		return false, scopeErr
	}
	uid := r.UID
	if uid == 0 {
		uid = os.Getuid()
	}
	var lastCmdErr error
	mainMatched := false
	anyCmdOK := false
	for _, scope := range scopes {
		var args []string
		if scope == "user" {
			args = append(args, "--user")
		}
		args = append(args, "show", "-p", "MainPID", "--value", unit)
		out, err := r.run("systemctl", args...)
		if err != nil {
			lastCmdErr = err
			continue
		}
		anyCmdOK = true
		mainPID, perr := ParseSystemdMainPID(string(out))
		if perr != nil {
			lastCmdErr = perr
			continue
		}
		if mainPID == pid {
			mainMatched = true
			break
		}
	}
	if mainMatched {
		return true, nil
	}
	procRoot := r.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	cgroup, readErr := r.readFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if readErr != nil {
		if lastCmdErr != nil && !anyCmdOK {
			return false, fmt.Errorf("supervisor unreadable: %v; cgroup unreadable: %w", lastCmdErr, readErr)
		}
		return false, fmt.Errorf("cgroup unreadable: %w", readErr)
	}
	for _, scope := range scopes {
		if CgroupMatchesUnitForScope(string(cgroup), unit, scope, uid) {
			return true, nil
		}
	}
	if !anyCmdOK && lastCmdErr != nil {
		// systemctl unavailable, but cgroup was readable and did not match
		// the selected manager hierarchy.
		return false, fmt.Errorf("supervisor unreadable and cgroup does not match %q: %v", unit, lastCmdErr)
	}
	return false, nil
}

// ResolveHarnessPID returns the running MainPID for the systemd unit named by
// harnessRef. It tries the configured manager scopes in order and fails closed
// when no scope reports a running MainPID.
func (r *SystemdSupervisorReader) ResolveHarnessPID(harnessRef string) (int, error) {
	unit := strings.TrimSpace(harnessRef)
	if unit == "" {
		return 0, errors.New("empty harness ref")
	}
	scopes, scopeErr := parseSystemdScopes(r.Scope)
	if scopeErr != nil {
		return 0, scopeErr
	}
	var lastErr error
	for _, scope := range scopes {
		var args []string
		if scope == "user" {
			args = append(args, "--user")
		}
		args = append(args, "show", "-p", "MainPID", "--value", unit)
		out, err := r.run("systemctl", args...)
		if err != nil {
			lastErr = err
			continue
		}
		pid, perr := ParseSystemdMainPID(string(out))
		if perr != nil {
			lastErr = perr
			continue
		}
		return pid, nil
	}
	if lastErr == nil {
		lastErr = errors.New("systemd MainPID unavailable")
	}
	return 0, fmt.Errorf("systemd supervisor discovery for %q: %w", unit, lastErr)
}

func launchctlUnquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		return s[1 : len(s)-1]
	}
	return s
}

func launchctlParsePIDValue(s string) (int, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ";")
	s = strings.TrimSpace(s)
	s = launchctlUnquote(s)
	if s == "" {
		return 0, errors.New("empty launchctl PID")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid launchctl PID %q", s)
		}
	}
	pid, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid launchctl PID %q", s)
	}
	if pid <= 0 {
		return 0, fmt.Errorf("launchctl job is not running (PID %d)", pid)
	}
	return pid, nil
}

func launchctlTabularResult(output, label string) (int, error) {
	var found []int
	for _, raw := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) != 3 {
			continue
		}
		// Tabular form: PID Status Label. Ignore rows for other labels.
		if label != "" && fields[2] != label {
			continue
		}
		if fields[1] != "-" {
			validStatus := true
			neg := strings.HasPrefix(fields[1], "-")
			digits := fields[1]
			if neg {
				digits = digits[1:]
			}
			if digits == "" {
				validStatus = false
			}
			for i := 0; i < len(digits); i++ {
				if digits[i] < '0' || digits[i] > '9' {
					validStatus = false
					break
				}
			}
			if !validStatus {
				continue
			}
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		found = append(found, pid)
	}
	if len(found) == 1 {
		return found[0], nil
	}
	if len(found) > 1 {
		return 0, fmt.Errorf("ambiguous launchctl output: multiple matching rows")
	}
	return 0, fmt.Errorf("launchctl output has no running PID%s: %q", labelSuffix(label), strings.TrimSpace(output))
}

func labelSuffix(label string) string {
	if label == "" {
		return ""
	}
	return " for label " + strconv.Quote(label)
}

// ParseLaunchctlPID parses the PID from `launchctl list <label>` output.
func ParseLaunchctlPID(output string) (int, error) {
	return parseLaunchctlPIDForLabel(output, "")
}

// ParseLaunchctlPIDForLabel parses the PID from `launchctl list <label>`
// output and rejects output that belongs to a different label or is ambiguous.
func ParseLaunchctlPIDForLabel(output, label string) (int, error) {
	return parseLaunchctlPIDForLabel(output, label)
}

func launchctlTopLevelDepth(output string) int {
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			return 1
		}
		if strings.HasSuffix(line, "{") {
			eq := strings.IndexByte(line, '=')
			if eq > 0 {
				key := launchctlUnquote(strings.TrimSpace(line[:eq]))
				if strings.ContainsAny(key, "/:") {
					return 1
				}
			}
		}
		return 0
	}
	return 0
}

func launchctlDelimiterDelta(line string) int {
	delta := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '{', '(':
			delta++
		case '}', ')':
			delta--
		}
	}
	return delta
}

func launchctlTrimLeadingClosers(line string, depth *int) string {
	for {
		line = strings.TrimLeft(line, " \t\r;")
		if line == "" {
			return ""
		}
		c := line[0]
		if c != '}' && c != ')' {
			return line
		}
		if *depth > 0 {
			*depth--
		}
		line = line[1:]
	}
}

func parseLaunchctlPIDForLabel(output, label string) (int, error) {
	var pids []int
	var sawLabel string
	topDepth := launchctlTopLevelDepth(output)
	depth := 0
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		rest := launchctlTrimLeadingClosers(line, &depth)
		if rest != "" && depth == topDepth {
			if eq := strings.IndexByte(rest, '='); eq >= 0 {
				keyPart := strings.TrimSpace(rest[:eq])
				if keyPart != "" {
					key := launchctlUnquote(keyPart)
					val := strings.TrimSpace(rest[eq+1:])
					switch key {
					case "PID":
						pid, err := launchctlParsePIDValue(val)
						if err != nil {
							return 0, err
						}
						pids = append(pids, pid)
					case "Label":
						sawLabel = launchctlUnquote(strings.TrimSuffix(val, ";"))
					}
				}
			}
		}
		if rest != "" {
			depth += launchctlDelimiterDelta(rest)
			if depth < 0 {
				depth = 0
			}
		}
	}
	if sawLabel != "" && label != "" && sawLabel != label {
		return 0, fmt.Errorf("launchctl output is for label %q, want %q", sawLabel, label)
	}
	if len(pids) > 1 {
		return 0, errors.New("ambiguous launchctl output: multiple PID fields")
	}
	if len(pids) == 1 {
		return pids[0], nil
	}
	return launchctlTabularResult(output, label)
}

// IsDescendantWithin walks the parent chain from pid toward ancestor, at most
// maxHops parent edges. A parent lookup error fails closed.
func IsDescendantWithin(pid, ancestor int, parentOf func(int) (int, error), maxHops int) (bool, error) {
	if pid <= 0 || ancestor <= 0 {
		return false, nil
	}
	if pid == ancestor {
		return true, nil
	}
	if maxHops <= 0 {
		return false, nil
	}
	cur := pid
	seen := map[int]bool{cur: true}
	for i := 0; i < maxHops; i++ {
		parent, err := parentOf(cur)
		if err != nil {
			return false, err
		}
		if parent <= 1 || parent == cur || seen[parent] {
			return false, nil
		}
		if parent == ancestor {
			return true, nil
		}
		seen[parent] = true
		cur = parent
	}
	return false, nil
}

func readParentPID(pid int) (int, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
		if err != nil {
			return 0, err
		}
		text := string(data)
		end := strings.LastIndexByte(text, ')')
		if end < 0 || end+2 > len(text) {
			return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
		}
		fields := strings.Fields(text[end+2:])
		// After comm: state is field 3, ppid is field 4 (index 1).
		if len(fields) < 2 {
			return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0, fmt.Errorf("malformed ppid in /proc/%d/stat", pid)
		}
		return ppid, nil
	default:
		out, err := defaultCommandOutput("ps", "-o", "ppid=", "-p", strconv.Itoa(pid))
		if err != nil {
			return 0, err
		}
		ppid, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			return 0, fmt.Errorf("invalid ppid for %d: %q", pid, strings.TrimSpace(string(out)))
		}
		return ppid, nil
	}
}

// LaunchdSupervisorReader corroborates a pid against a launchd label. Tests
// inject RunCommand and ParentOf.
type LaunchdSupervisorReader struct {
	RunCommand func(name string, args ...string) ([]byte, error)
	ParentOf   func(pid int) (int, error)
}

func (r *LaunchdSupervisorReader) run(name string, args ...string) ([]byte, error) {
	if r.RunCommand != nil {
		return r.RunCommand(name, args...)
	}
	return defaultCommandOutput(name, args...)
}

func (r *LaunchdSupervisorReader) parentOf(pid int) (int, error) {
	if r.ParentOf != nil {
		return r.ParentOf(pid)
	}
	return readParentPID(pid)
}

func (r *LaunchdSupervisorReader) Corroborate(pid int, harnessRef string) (bool, error) {
	if pid <= 0 {
		return false, errors.New("invalid harness pid")
	}
	label := strings.TrimSpace(harnessRef)
	if label == "" {
		return false, errors.New("empty harness ref")
	}
	out, err := r.run("launchctl", "list", label)
	if err != nil {
		return false, fmt.Errorf("launchctl list %s: %w", label, err)
	}
	mainPID, err := ParseLaunchctlPIDForLabel(string(out), label)
	if err != nil {
		return false, err
	}
	ok, err := IsDescendantWithin(pid, mainPID, r.parentOf, maxDescendantHops)
	if err != nil {
		return false, fmt.Errorf("parent-pid walk failed: %w", err)
	}
	return ok, nil
}

// ResolveHarnessPID returns the running PID for the launchd label named by
// harnessRef.
func (r *LaunchdSupervisorReader) ResolveHarnessPID(harnessRef string) (int, error) {
	label := strings.TrimSpace(harnessRef)
	if label == "" {
		return 0, errors.New("empty harness ref")
	}
	out, err := r.run("launchctl", "list", label)
	if err != nil {
		return 0, fmt.Errorf("launchctl list %s: %w", label, err)
	}
	pid, err := ParseLaunchctlPIDForLabel(string(out), label)
	if err != nil {
		return 0, err
	}
	return pid, nil
}
