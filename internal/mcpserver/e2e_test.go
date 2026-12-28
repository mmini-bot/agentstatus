package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

var agentstatusBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "agentstatus-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e temp dir: %v\n", err)
		os.Exit(1)
	}
	bin := filepath.Join(dir, "agentstatus")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/agentstatus")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e build failed: %v\n%s\n", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	agentstatusBin = bin
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		// macOS TMPDIR is long and Unix socket paths are limited to 104 bytes.
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "asmcp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type runProc struct {
	cmd     *exec.Cmd
	stderr  *lockedBuffer
	stdout  *lockedBuffer
	urlCh   chan string
	done    chan struct{}
	waitErr error
	exit    int
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func startRunProcess(t *testing.T, args []string, stdout io.Writer) *runProc {
	t.Helper()
	cmd := exec.Command(agentstatusBin, args...)
	p := &runProc{
		cmd:    cmd,
		stderr: &lockedBuffer{},
		urlCh:  make(chan string, 1),
		done:   make(chan struct{}),
	}
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = io.Discard
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting agentstatus: %v", err)
	}
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			p.stderr.Write([]byte(line + "\n"))
			for _, field := range strings.Fields(line) {
				if strings.HasPrefix(field, "http://") && strings.HasSuffix(field, "/mcp") {
					select {
					case p.urlCh <- field:
					default:
					}
				}
			}
		}
		io.Copy(p.stderr, stderrPipe)
	}()
	go func() {
		p.waitErr = cmd.Wait()
		p.exit = exitCodeFromErr(p.waitErr)
		close(p.done)
	}()
	t.Cleanup(func() {
		select {
		case <-p.done:
			return
		default:
		}
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			if p.cmd.Process != nil {
				_ = p.cmd.Process.Kill()
			}
			<-p.done
		}
	})
	return p
}

func (p *runProc) waitURL(t *testing.T, timeout time.Duration) string {
	t.Helper()
	select {
	case u := <-p.urlCh:
		return u
	case <-p.done:
		t.Fatalf("agentstatus exited before printing URL (exit %d): %s", p.exit, p.stderr.String())
		return ""
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for endpoint URL: %s", p.stderr.String())
		return ""
	}
}

func (p *runProc) waitDone(t *testing.T, timeout time.Duration) int {
	t.Helper()
	select {
	case <-p.done:
		return p.exit
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for agentstatus to exit: %s", p.stderr.String())
		return -1
	}
}

func (p *runProc) terminate(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
		return p.exit
	default:
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-p.done:
		return p.exit
	case <-time.After(3 * time.Second):
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.done
		return p.exit
	}
}

func e2ePolicyFile(t *testing.T, agentID, token string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	entry := policy.NewEntry("e2e", policy.LevelProgress, token, []string{agentID}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestE2EHTTPRunInitializeAndResourceRead(t *testing.T) {
	token := "ast_e2e_http_secret"
	policyPath := e2ePolicyFile(t, "agent-e2e", token)
	proc := startRunProcess(t, []string{
		"run",
		"--agent-id", "agent-e2e",
		"--token-file", policyPath,
		"--http", "127.0.0.1:0",
		"--retention", "2s",
		"--", "sleep", "30",
	}, nil)
	url := proc.waitURL(t, 5*time.Second)

	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             url,
		HTTPClient:           &http.Client{Transport: authRoundTripper{token: token}},
		DisableStandaloneSSE: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v (stderr=%s)", err, proc.stderr.String())
	}
	defer session.Close()

	res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI})
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if len(res.Contents) != 1 {
		t.Fatalf("contents = %d", len(res.Contents))
	}
	var snap map[string]any
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &snap); err != nil {
		t.Fatalf("snapshot JSON: %v; text=%s", err, res.Contents[0].Text)
	}
	if snap["schema"] != float64(1) || snap["agent_id"] != "agent-e2e" || snap["level"] != "progress" {
		t.Errorf("snapshot metadata = %v", snap)
	}
	avail, ok := snap["availability"].(map[string]any)
	if !ok {
		t.Fatalf("availability missing: %v", snap)
	}
	if eff := avail["effective"]; eff != endpoint.StateBusy && eff != endpoint.StateAvailable {
		t.Errorf("effective = %v, want busy or available", eff)
	}
	if _, ok := snap["progress"]; !ok {
		t.Errorf("progress block missing at level 2: %v", snap)
	}
	if _, ok := snap["runtime"]; ok {
		t.Errorf("runtime exposed at level 2: %v", snap)
	}
	if _, ok := snap["withheld"]; !ok {
		t.Errorf("withheld missing: %v", snap)
	}

	// Also exercise get_status fields narrowing and whoami over the real binary.
	toolRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_status", Arguments: map[string]any{"fields": []string{"agent_id", "runtime.pid"}}})
	if err != nil {
		t.Fatalf("get_status: %v", err)
	}
	var status map[string]any
	text := toolRes.Content[0].(*mcp.TextContent).Text
	if err := json.Unmarshal([]byte(text), &status); err != nil {
		t.Fatalf("get_status JSON: %v", err)
	}
	if status["agent_id"] != "agent-e2e" {
		t.Errorf("get_status agent_id = %v", status["agent_id"])
	}
	if _, ok := status["runtime"]; ok {
		t.Errorf("get_status widened to runtime: %v", status)
	}
	whoRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatalf("whoami: %v", err)
	}
	var who map[string]any
	if err := json.Unmarshal([]byte(whoRes.Content[0].(*mcp.TextContent).Text), &who); err != nil {
		t.Fatalf("whoami JSON: %v", err)
	}
	if who["principal"] != "e2e" || who["level"] != "progress" {
		t.Errorf("whoami = %v", who)
	}
	_ = session.Close()
	code := proc.terminate(t)
	if want := 128 + int(syscall.SIGTERM); code != want {
		t.Errorf("interrupted wrapper exit code = %d, want %d (128+SIGTERM)", code, want)
	}
}

func TestE2ERunGoneRetentionAndExitStatus(t *testing.T) {
	token := "ast_e2e_gone_secret"
	policyPath := e2ePolicyFile(t, "agent-gone", token)
	var stdout lockedBuffer
	start := time.Now()
	proc := startRunProcess(t, []string{
		"run",
		"--agent-id", "agent-gone",
		"--token-file", policyPath,
		"--http", "127.0.0.1:0",
		"--retention", "1200ms",
		"--", "sh", "-c", "printf hello; exit 7",
	}, &stdout)
	url := proc.waitURL(t, 5*time.Second)

	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-client", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             url,
		HTTPClient:           &http.Client{Transport: authRoundTripper{token: token}},
		DisableStandaloneSSE: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect during gone retention: %v (stderr=%s)", err, proc.stderr.String())
	}
	var snap map[string]any
	deadline := time.Now().Add(time.Second)
	for {
		res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI})
		if err != nil {
			t.Fatalf("ReadResource during retention: %v", err)
		}
		if err := json.Unmarshal([]byte(res.Contents[0].Text), &snap); err != nil {
			t.Fatal(err)
		}
		avail, _ := snap["availability"].(map[string]any)
		if avail != nil && avail["effective"] == endpoint.StateGone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("snapshot never became gone during retention: %v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, ok := snap["runtime"]; ok {
		t.Errorf("runtime exposed at level 2: %v", snap)
	}
	_ = session.Close()
	code := proc.waitDone(t, 5*time.Second)
	elapsed := time.Since(start)
	if code != 7 {
		t.Errorf("run exit code = %d, want 7 (stderr=%s)", code, proc.stderr.String())
	}
	if elapsed < 900*time.Millisecond {
		t.Errorf("endpoint exited before retention elapsed: %v", elapsed)
	}
	if stdout.String() != "hello" {
		t.Errorf("child stdout not forwarded unchanged: %q", stdout.String())
	}
}

func TestE2EStdioRoundTrip(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "stdio-child.pid")
	cmd := exec.Command(agentstatusBin,
		"run",
		"--stdio",
		"--agent-id", "agent-stdio",
		"--stdio-level", "2",
		"--retention", "2s",
		"--heartbeat-interval", "100ms",
		"--", "sh", "-c", `echo $$ > "$1"; exec sleep 30`, "sh", pidFile,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stderrBuf := &lockedBuffer{}
	go io.Copy(stderrBuf, stderrPipe)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})

	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-stdio-client", Version: "1"}, nil)
	transport := &mcp.IOTransport{Reader: stdoutPipe, Writer: stdin}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("stdio Connect: %v (stderr=%s)", err, stderrBuf.String())
	}
	defer session.Close()
	res, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: StatusURI})
	if err != nil {
		t.Fatalf("stdio ReadResource: %v", err)
	}
	var snap map[string]any
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &snap); err != nil {
		t.Fatal(err)
	}
	if snap["agent_id"] != "agent-stdio" || snap["level"] != "progress" {
		t.Errorf("stdio snapshot metadata = %v", snap)
	}
	avail, _ := snap["availability"].(map[string]any)
	if avail == nil || (avail["effective"] != endpoint.StateBusy && avail["effective"] != endpoint.StateAvailable) {
		t.Errorf("stdio availability = %v", snap["availability"])
	}
	if _, ok := snap["runtime"]; ok {
		t.Errorf("stdio level 2 leaked runtime: %v", snap)
	}
	whoRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatalf("stdio whoami: %v", err)
	}
	var who map[string]any
	if err := json.Unmarshal([]byte(whoRes.Content[0].(*mcp.TextContent).Text), &who); err != nil {
		t.Fatal(err)
	}
	if who["principal"] != "stdio" || who["level"] != "progress" {
		t.Errorf("stdio whoami = %v", who)
	}
	_ = session.Close()
	_ = stdin.Close()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("wrapper did not exit after stdio transport terminated")
	}
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() != 128+int(syscall.SIGTERM) {
		t.Errorf("stdio transport termination exit code = %d, want %d", cmd.ProcessState.ExitCode(), 128+int(syscall.SIGTERM))
	}
	if data, err := os.ReadFile(pidFile); err == nil {
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 0 {
			t.Fatalf("bad child pid file %q", data)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			err := syscall.Kill(pid, 0)
			if errors.Is(err, syscall.ESRCH) {
				break
			}
			if time.Now().After(deadline) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Fatalf("child pid %d still alive after stdio termination", pid)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func TestE2EHTTPBindFailureDoesNotLaunchChild(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pidFile := filepath.Join(t.TempDir(), "bind-child.pid")
	cmd := exec.Command(agentstatusBin,
		"run",
		"--agent-id", "agent-bind",
		"--http", ln.Addr().String(),
		"--", "sh", "-c", `echo $$ > "$1"; exec sleep 30`, "sh", pidFile,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("bind failure should fail; output=%s", out)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("bind failure error = %v, output=%s, want exit 1", err, out)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Errorf("child launched despite HTTP bind failure (stat err=%v)", err)
	}
}

func TestE2EInterruptDuringStartupCleansUpChild(t *testing.T) {
	for i := 0; i < 3; i++ {
		pidFile := filepath.Join(t.TempDir(), "early-child.pid")
		cmd := exec.Command(agentstatusBin,
			"run",
			"--agent-id", fmt.Sprintf("agent-early-%d", i),
			"--http", "127.0.0.1:0",
			"--", "sh", "-c", `echo $$ > "$1"; exec sleep 30`, "sh", pidFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()

		// Wait for the child to publish its PID before interrupting so the
		// test cannot pass without ever launching a child.
		var childPID int
		publishDeadline := time.Now().Add(4 * time.Second)
		for {
			data, err := os.ReadFile(pidFile)
			if err == nil {
				if pid, perr := strconv.Atoi(strings.TrimSpace(string(data))); perr == nil && pid > 0 {
					childPID = pid
					break
				}
			}
			select {
			case err := <-done:
				_ = cmd.Process.Kill()
				t.Fatalf("wrapper exited before publishing child pid: %v", err)
			default:
			}
			if time.Now().After(publishDeadline) {
				_ = cmd.Process.Kill()
				<-done
				t.Fatal("child pid was not published during startup")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			_ = cmd.Process.Kill()
			<-done
			t.Fatalf("signaling wrapper: %v", err)
		}
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Fatal("wrapper did not exit after early SIGTERM")
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			if errors.Is(syscall.Kill(childPID, 0), syscall.ESRCH) {
				break
			}
			if time.Now().After(deadline) {
				_ = syscall.Kill(childPID, syscall.SIGKILL)
				t.Fatalf("child pid %d left running after early interrupt", childPID)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
