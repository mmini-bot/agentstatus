package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

func captureTokenNew(t *testing.T, args []string) (stdout, stderr string, code int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	doneOut := make(chan string)
	doneErr := make(chan string)
	go func() { b, _ := io.ReadAll(outR); doneOut <- string(b) }()
	go func() { b, _ := io.ReadAll(errR); doneErr <- string(b) }()
	code = tokenNewCLI(args)
	outW.Close()
	errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	stdout = <-doneOut
	stderr = <-doneErr
	outR.Close()
	errR.Close()
	return stdout, stderr, code
}

func TestTokenNewPrintsTokenOnceAndStoresOnlyHash(t *testing.T) {
	stdout, stderr, code := captureTokenNew(t, []string{"--name", "ci", "--level", "progress", "--agent", "agent-1", "--valid-for", "1h"})
	if code != 0 {
		t.Fatalf("token new exit = %d, stderr=%q", code, stderr)
	}
	if strings.Count(stderr, "ast_") != 1 {
		t.Fatalf("token should be printed exactly once to stderr, got %q", stderr)
	}
	line := ""
	for _, l := range strings.Split(stderr, "\n") {
		if strings.Contains(l, "ast_") {
			line = l
			break
		}
	}
	idx := strings.Index(line, "ast_")
	if idx < 0 {
		t.Fatalf("no token in stderr: %q", stderr)
	}
	token := strings.TrimSpace(line[idx:])
	var entry policy.Entry
	if err := json.Unmarshal([]byte(stdout), &entry); err != nil {
		t.Fatalf("stdout is not a token entry JSON: %v\n%s", err, stdout)
	}
	if entry.Name != "ci" || entry.Level != policy.LevelProgress {
		t.Errorf("entry = %+v", entry)
	}
	if entry.SHA256OfToken != policy.HashToken(token) {
		t.Errorf("entry hash does not match printed token")
	}
	if strings.Contains(stdout, token) {
		t.Errorf("stdout entry contains the raw token")
	}
	if len(entry.Agents) != 1 || entry.Agents[0] != "agent-1" {
		t.Errorf("agents = %v", entry.Agents)
	}
	if entry.NotBefore.IsZero() || entry.NotAfter.IsZero() {
		t.Errorf("validity window missing: %+v", entry)
	}
	if strings.Contains(entry.SHA256OfToken, token) {
		t.Errorf("hash field contains token")
	}
}

func TestTokenNewRejectsBadInput(t *testing.T) {
	for _, args := range [][]string{
		{"--level", "9"},
		{"--level", "-1"},
		{"--valid-for", "-1h"},
		{"--valid-for", "-1ms"},
		{"--name", "  "},
	} {
		if _, _, code := captureTokenNew(t, args); code != 2 {
			t.Errorf("args %v: exit = %d, want 2", args, code)
		}
	}
}

func TestRunFlagsValidateLoopbackAndStdio(t *testing.T) {
	if _, code := parseRunFlags([]string{"--http", "0.0.0.0:0", "--", "true"}); code != 2 {
		t.Errorf("non-loopback --http should fail with exit 2, got %d", code)
	}
	if _, code := parseRunFlags([]string{"--stdio", "--http", "127.0.0.1:0", "--", "true"}); code != 2 {
		t.Errorf("--stdio with --http should fail with exit 2, got %d", code)
	}
	opts, code := parseRunFlags([]string{"--stdio", "--", "sleep", "1"})
	if code >= 0 || opts == nil || !opts.stdio {
		t.Errorf("--stdio alone should parse, got code=%d opts=%+v", code, opts)
	}
	if _, code := parseRunFlags([]string{"--stdio-level", "3", "--stdio", "--", "true"}); code != 2 {
		t.Errorf("--stdio-level 3 should fail in M1, got %d", code)
	}
	opts, code = parseRunFlags([]string{"--http", "localhost:0", "--", "true"})
	if code >= 0 || opts == nil {
		t.Fatalf("localhost should parse, got code=%d opts=%+v", code, opts)
	}
	if opts.httpAddr != "127.0.0.1:0" {
		t.Errorf("localhost --http normalized to %q, want 127.0.0.1:0", opts.httpAddr)
	}
}

func TestTopUsageDoesNotFail(t *testing.T) {
	var b bytes.Buffer
	old := os.Stdout
	oldErr := os.Stderr
	// Just ensure printing helpers do not panic.
	_ = b
	_ = old
	_ = oldErr
	if realMain([]string{"--help"}) != 0 {
		t.Errorf("--help should exit 0")
	}
}

func TestRunStartupCleanupTimeoutIsTerminal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM is not delivered on Windows")
	}
	oldRun := adapterRun
	oldOutcomeTimeout := startupOutcomeTimeout
	oldCleanupTimeout := startupCleanupTimeout
	defer func() {
		adapterRun = oldRun
		startupOutcomeTimeout = oldOutcomeTimeout
		startupCleanupTimeout = oldCleanupTimeout
	}()

	started := make(chan struct{})
	release := make(chan struct{})
	released := false
	releaseAdapter := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer releaseAdapter()
	adapterRun = func(ctx context.Context, cfg adapter.Config) (*adapter.Result, error) {
		close(started)
		<-release
		return nil, context.Canceled
	}
	startupOutcomeTimeout = 50 * time.Millisecond
	startupCleanupTimeout = 50 * time.Millisecond

	stderrFile, err := os.CreateTemp(t.TempDir(), "agentstatus-stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = stderrFile
	defer func() {
		os.Stderr = oldStderr
		_ = stderrFile.Close()
	}()

	codeCh := make(chan int, 1)
	go func() {
		codeCh <- runCLI([]string{
			"--agent-id", "agent-timeout",
			"--http", "127.0.0.1:0",
			"--", "sleep", "30",
		})
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("adapter runner did not start")
	}
	if err := testKill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("sending SIGTERM: %v", err)
	}
	select {
	case code := <-codeCh:
		if code == 0 {
			t.Fatal("startup cleanup timeout returned success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runCLI entered serving after startup cleanup timeout")
	}
	releaseAdapter()

	if _, err := stderrFile.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(stderrFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "timed out waiting for child cleanup") {
		t.Errorf("stderr missing cleanup error: %q", text)
	}
	if strings.Contains(text, "MCP endpoint listening") {
		t.Errorf("startup cleanup timeout fell through into serving: %q", text)
	}
}
