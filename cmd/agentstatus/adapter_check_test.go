package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

const cmdCheckHelperEnv = "CMD_ADAPTER_CHECK_HELPER_MODE"

const (
	leakStdoutSentinel = "ADAPTER_CHECK_CHILD_STDOUT_SECRET_SENTINEL_9f3a"
	leakStderrSentinel = "ADAPTER_CHECK_CHILD_STDERR_SECRET_SENTINEL_7b2c"
)

func TestAdapterCheckCmdHelper(t *testing.T) {
	mode := os.Getenv(cmdCheckHelperEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "well", "leaky":
		if mode == "leaky" {
			fmt.Fprintln(os.Stdout, leakStdoutSentinel)
			fmt.Fprintln(os.Stderr, leakStderrSentinel)
		}
		sock := os.Getenv(adapter.AdapterSocketEnv)
		conn, err := net.DialTimeout("unix", sock, 2*time.Second)
		if err != nil {
			os.Exit(1)
		}
		r := bufio.NewReader(conn)
		send := func(line string) {
			if _, err := conn.Write([]byte(line + "\n")); err != nil {
				os.Exit(1)
			}
			if _, err := r.ReadBytes('\n'); err != nil {
				os.Exit(1)
			}
		}
		send(fmt.Sprintf(`{"type":"hello","adapter":"cmd-fake","version":"0.1.0","signals":["heartbeat"],"agent_pid":%d}`, os.Getpid()))
		send(`{"type":"heartbeat","seq":1,"state":"busy"}`)
		time.Sleep(20 * time.Second)
	case "no_hello":
		sock := os.Getenv(adapter.AdapterSocketEnv)
		conn, err := net.DialTimeout("unix", sock, 2*time.Second)
		if err != nil {
			os.Exit(1)
		}
		r := bufio.NewReader(conn)
		if _, err := conn.Write([]byte(`{"type":"heartbeat","state":"busy"}` + "\n")); err != nil {
			os.Exit(1)
		}
		_, _ = r.ReadBytes('\n')
		time.Sleep(100 * time.Millisecond)
	case "wrapper":
		code := runCLI([]string{"--agent-id", "agent-adapter-check", "--", "sleep", "5"})
		os.Exit(code)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(1)
	}
	os.Exit(0)
}

func adapterCheckCommand(mode string) []string {
	return []string{os.Args[0], "-test.run=^TestAdapterCheckCmdHelper$"}
}

func TestAdapterCheckJSONOutputShape(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%v", strict), func(t *testing.T) {
			t.Setenv(cmdCheckHelperEnv, "well")
			args := []string{"--duration", "300ms", "--json"}
			if strict {
				args = append([]string{"--strict"}, args...)
			}
			args = append(args, "--")
			args = append(args, adapterCheckCommand("well")...)
			var stdout, stderr bytes.Buffer
			code := adapterCheckCLIWithIO(args, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			var got struct {
				Pass       bool  `json:"pass"`
				Strict     bool  `json:"strict"`
				DurationMS int64 `json:"duration_ms"`
				Checks     []struct {
					Name   string `json:"name"`
					Pass   bool   `json:"pass"`
					Detail string `json:"detail"`
				} `json:"checks"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
			}
			if !got.Pass {
				t.Errorf("report pass = false")
			}
			if got.Strict != strict {
				t.Errorf("report strict = %v, want %v", got.Strict, strict)
			}
			if got.DurationMS < 0 {
				t.Errorf("duration_ms = %d", got.DurationMS)
			}
			names := make(map[string]bool)
			for _, check := range got.Checks {
				names[check.Name] = check.Pass
			}
			for _, want := range []string{"hello_first", "schema", "ingestion", "declared_signals", "heartbeat_interval"} {
				pass, ok := names[want]
				if !ok {
					t.Errorf("checks missing %q: %v", want, names)
				} else if !pass {
					t.Errorf("check %q did not pass", want)
				}
			}
			if strict {
				pass, ok := names["coalescing"]
				if !ok || !pass {
					t.Errorf("strict report coalescing = %v (present=%v)", pass, ok)
				}
			} else if _, ok := names["coalescing"]; ok {
				t.Errorf("non-strict report included coalescing")
			}
			if stderr.Len() != 0 {
				t.Errorf("unexpected stderr: %q", stderr.String())
			}
		})
	}
}

func TestAdapterCheckDiscardsChildOutput(t *testing.T) {
	for _, jsonMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%v", jsonMode), func(t *testing.T) {
			t.Setenv(cmdCheckHelperEnv, "leaky")
			args := []string{"--duration", "300ms"}
			if jsonMode {
				args = append(args, "--json")
			}
			args = append(args, "--")
			args = append(args, adapterCheckCommand("leaky")...)
			var stdout, stderr bytes.Buffer
			code := adapterCheckCLIWithIO(args, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			combined := stdout.String() + stderr.String()
			for _, sentinel := range []string{leakStdoutSentinel, leakStderrSentinel} {
				if strings.Contains(combined, sentinel) {
					t.Errorf("child output sentinel %q leaked into CLI output; stdout=%q stderr=%q",
						sentinel, stdout.String(), stderr.String())
				}
			}
			if jsonMode {
				var report struct {
					Pass bool `json:"pass"`
				}
				if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
					t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
				}
				if !report.Pass {
					t.Errorf("report pass = false")
				}
			} else if !strings.Contains(stdout.String(), "adapter-check: PASS") {
				t.Errorf("text report missing PASS: %q", stdout.String())
			}
		})
	}
}

func TestAdapterCheckTextOutputAndExitCodes(t *testing.T) {
	t.Setenv(cmdCheckHelperEnv, "no_hello")
	var stdout, stderr bytes.Buffer
	code := adapterCheckCLIWithIO([]string{
		"--duration", "300ms", "--",
		os.Args[0], "-test.run=^TestAdapterCheckCmdHelper$",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("violating adapter exit = %d, want 1; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "FAIL hello_first") {
		t.Errorf("text output missing FAIL hello_first: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "adapter-check: FAIL") {
		t.Errorf("text output missing summary: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := adapterCheckCLIWithIO([]string{"--duration", "0s", "--", "true"}, &stdout, &stderr); code != 2 {
		t.Errorf("invalid duration exit = %d, want 2", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := adapterCheckCLIWithIO([]string{}, &stdout, &stderr); code != 2 {
		t.Errorf("missing command exit = %d, want 2", code)
	}
}

func TestGenericWrapperAdapterModePassesAdapterCheckStrict(t *testing.T) {
	t.Setenv(cmdCheckHelperEnv, "wrapper")
	var stdout, stderr bytes.Buffer
	args := []string{
		"--strict", "--duration", "2400ms", "--",
		os.Args[0], "-test.run=^TestAdapterCheckCmdHelper$",
	}
	code := adapterCheckCLIWithIO(args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("generic wrapper failed adapter-check --strict (exit=%d)\nstdout:\n%s\nstderr:\n%s",
			code, stdout.String(), stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "PASS heartbeat_interval") || !strings.Contains(text, "PASS coalescing") {
		t.Errorf("strict report missing expected PASS lines:\n%s", text)
	}
	if !strings.Contains(text, "adapter-check: PASS") {
		t.Errorf("report did not end in PASS:\n%s", text)
	}
}
