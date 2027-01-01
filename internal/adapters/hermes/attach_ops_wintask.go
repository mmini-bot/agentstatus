package hermes

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"unicode/utf16"
)

// WindowsDefaultBinDir returns the default per-user directory for the
// installed agentstatus binary and observer task XML on Windows.
func WindowsDefaultBinDir(localAppData string) string {
	return filepath.Join(localAppData, "Programs", AttachServiceName)
}

// WindowsDefaultBinaryPath returns the default per-user agentstatus.exe path.
func WindowsDefaultBinaryPath(localAppData string) string {
	return filepath.Join(WindowsDefaultBinDir(localAppData), "agentstatus.exe")
}

func (c ObserverServiceConfig) effectiveLocalAppData() string {
	if strings.TrimSpace(c.LocalAppData) != "" {
		return c.LocalAppData
	}
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		return local
	}
	if c.HomeDir != "" {
		return filepath.Join(c.HomeDir, "AppData", "Local")
	}
	return ""
}

func (c ObserverServiceConfig) effectiveWindowsUser() (string, error) {
	if strings.TrimSpace(c.WindowsUser) != "" {
		return strings.TrimSpace(c.WindowsUser), nil
	}
	sid, err := currentWindowsUserPrincipal()
	if err != nil {
		return "", fmt.Errorf("resolving current Windows user from process token: %w", err)
	}
	if strings.TrimSpace(sid) == "" {
		return "", errors.New("current Windows user token has an empty SID")
	}
	return strings.TrimSpace(sid), nil
}

// WindowsTaskName returns the Task Scheduler task path for this observer.
func (c ObserverServiceConfig) WindowsTaskName() string {
	return `\` + c.ServiceName + `\observer-` + c.AgentID
}

// canonicalWindowsTaskPath normalizes a Task Scheduler path for
// case-insensitive comparison. Windows task paths are case-insensitive,
// tolerate either slash direction, and ignore repeated separators and a
// missing leading separator.
func canonicalWindowsTaskPath(path string) string {
	p := strings.TrimSpace(path)
	p = strings.ReplaceAll(p, "/", `\`)
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	p = strings.TrimRight(p, `\`)
	if p == "" {
		return `\`
	}
	if !strings.HasPrefix(p, `\`) {
		p = `\` + p
	}
	return strings.ToLower(p)
}

func windowsTaskCollisionError(cfg ObserverServiceConfig) error {
	if strings.TrimSpace(cfg.HarnessRef) == "" {
		return nil
	}
	task := cfg.WindowsTaskName()
	if canonicalWindowsTaskPath(task) == canonicalWindowsTaskPath(cfg.HarnessRef) {
		return fmt.Errorf("observer service task %q collides with harness reference %q", task, cfg.HarnessRef)
	}
	return nil
}

// WindowsTaskXMLPath returns the XML file used to register the observer task.
func (c ObserverServiceConfig) WindowsTaskXMLPath() string {
	stateDir := strings.TrimSpace(c.StateDir)
	if stateDir == "" {
		stateDir = filepath.Join(c.effectiveLocalAppData(), AttachServiceName)
	}
	return filepath.Join(attachAgentDir(stateDir, c.AgentID), "observer-task.xml")
}

// windowsQuoteArg renders one argument using Windows CRT command-line quoting.
func windowsQuoteArg(s string) string {
	if s == "" {
		return `""`
	}
	needQuote := strings.ContainsAny(s, " \t\n\v\r\"")
	if !needQuote {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range s {
		if r == '\\' {
			backslashes++
			continue
		}
		if r == '"' {
			b.WriteString(strings.Repeat(`\`, backslashes*2+1))
			b.WriteByte('"')
			backslashes = 0
			continue
		}
		if backslashes > 0 {
			b.WriteString(strings.Repeat(`\`, backslashes))
			backslashes = 0
		}
		b.WriteRune(r)
	}
	if backslashes > 0 {
		b.WriteString(strings.Repeat(`\`, backslashes*2))
	}
	b.WriteByte('"')
	return b.String()
}

func renderWindowsArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = windowsQuoteArg(a)
	}
	return strings.Join(quoted, " ")
}

var windowsTaskTemplate = template.Must(template.New("windows-task").Funcs(template.FuncMap{
	"xml": xmlPlString,
}).Parse(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AgentStatus observer for {{xml .AgentID}}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Repetition>
        <Interval>PT1M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <UserId>{{xml .User}}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{{xml .User}}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{{xml .Binary}}</Command>
      <Arguments>{{xml .Arguments}}</Arguments>
    </Exec>
  </Actions>
</Task>
`))

// RenderWindowsTaskXML renders the Task Scheduler XML for the observer. It
// performs no I/O.
func RenderWindowsTaskXML(cfg ObserverServiceConfig) (string, error) {
	cfg.Platform = "windows"
	if err := cfg.withDefaults(); err != nil {
		return "", err
	}
	if err := windowsTaskCollisionError(cfg); err != nil {
		return "", err
	}
	args := cfg.AttachArgs()
	if len(args) == 0 {
		return "", fmt.Errorf("observer task has no command")
	}
	user, err := cfg.effectiveWindowsUser()
	if err != nil {
		return "", err
	}
	data := struct {
		AgentID   string
		User      string
		Binary    string
		Arguments string
	}{
		AgentID:   cfg.AgentID,
		User:      user,
		Binary:    args[0],
		Arguments: renderWindowsArgs(args[1:]),
	}
	var b strings.Builder
	if err := windowsTaskTemplate.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// encodeWindowsTaskXML encodes rendered Task Scheduler XML as UTF-16LE with a
// byte order mark, matching the declaration emitted by the template. Task
// Scheduler rejects UTF-16 text without a BOM and rejects a declaration that
// disagrees with the file encoding.
func encodeWindowsTaskXML(content string) []byte {
	units := utf16.Encode([]rune(content))
	data := make([]byte, 2+2*len(units))
	data[0] = 0xFF
	data[1] = 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[2+2*i:], u)
	}
	return data
}

// decodeWindowsTaskXML decodes Task Scheduler XML written as UTF-16LE with a
// BOM. UTF-8 and other text without the UTF-16LE BOM is returned unchanged so
// existing service definitions and fixtures still compare correctly.
func decodeWindowsTaskXML(data []byte) (string, error) {
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xFE {
		return string(data), nil
	}
	if (len(data)-2)%2 != 0 {
		return "", errors.New("UTF-16LE task XML has an odd byte length")
	}
	units := make([]uint16, (len(data)-2)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[2+2*i:])
	}
	return string(utf16.Decode(units)), nil
}

func windowsTaskCreateCommand(cfg ObserverServiceConfig, force bool) (serviceCommand, error) {
	if err := windowsTaskCollisionError(cfg); err != nil {
		return serviceCommand{}, err
	}
	xmlPath := cfg.WindowsTaskXMLPath()
	task := cfg.WindowsTaskName()
	args := []string{"/Create", "/TN", task, "/XML", xmlPath}
	display := "schtasks /Create /TN " + windowsQuoteArg(task) + " /XML " + windowsQuoteArg(xmlPath)
	if force {
		args = append(args, "/F")
		display += " /F"
	}
	return serviceCommand{
		Name:    "schtasks",
		Args:    args,
		Display: display,
	}, nil
}

func windowsTaskRunCommand(cfg ObserverServiceConfig) (serviceCommand, error) {
	if err := windowsTaskCollisionError(cfg); err != nil {
		return serviceCommand{}, err
	}
	task := cfg.WindowsTaskName()
	return serviceCommand{
		Name:    "schtasks",
		Args:    []string{"/Run", "/TN", task},
		Display: "schtasks /Run /TN " + windowsQuoteArg(task),
	}, nil
}

func windowsTaskExists(runner CommandRunner, task string) (bool, error) {
	if runner == nil {
		runner = DefaultCommandRunner
	}
	err := runner(discardWriter{}, discardWriter{}, "schtasks", "/Query", "/TN", task)
	if err == nil {
		return true, nil
	}
	return false, err
}
