// Package hermessim plays the Hermes shim side and the harness child side
// against the sidecar using recorded JSONL event fixtures and a re-executed
// test binary helper.
package hermessim

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// Helper environment variable names used by the simulator test helper.
const (
	EnvHelperSpec   = "HERMES_SIM_HELPER_SPEC"
	EnvEventsSocket = "AGENTSTATUS_HERMES_EVENTS"
)

// HelperSpec describes one simulated harness child and its optional shim.
type HelperSpec struct {
	Connect              bool   `json:"connect"`
	Fixture              string `json:"fixture"`
	ConnectDelayMS       int    `json:"connect_delay_ms"`
	LineDelayMS          int    `json:"line_delay_ms"`
	HoldMS               int    `json:"hold_ms"`
	CloseShimAfterReplay bool   `json:"close_shim_after_replay"`
	ExitCode             int    `json:"exit_code"`
	Signal               int    `json:"signal"`
	ExitDelayMS          int    `json:"exit_delay_ms"`
	WriteStdout          string `json:"write_stdout"`
	WriteStderr          string `json:"write_stderr"`
}

// Connect opens a stream connection to the sidecar event socket.
func Connect(socketPath string) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, socketPath); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// ReplayLines writes the fixture file lines verbatim to conn. It preserves
// malformed lines and sends one newline-terminated event per line.
func ReplayLines(ctx context.Context, conn net.Conn, fixturePath string, delay time.Duration, onLine func(int, string)) error {
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			return err
		}
		if onLine != nil {
			onLine(i, line)
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return nil
}

// ReplayFile connects to the event socket, writes the fixture lines with the
// given inter-line delay, and closes the connection.
func ReplayFile(ctx context.Context, socketPath, fixturePath string, delay time.Duration) error {
	conn, err := Connect(socketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	return ReplayLines(ctx, conn, fixturePath, delay, nil)
}

// ParseHelperSpec decodes a HelperSpec from JSON.
func ParseHelperSpec(raw string) (HelperSpec, error) {
	var spec HelperSpec
	if strings.TrimSpace(raw) == "" {
		return spec, fmt.Errorf("empty helper spec")
	}
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return spec, err
	}
	return spec, nil
}

// RunHelper runs one simulated harness child according to the HelperSpec in
// EnvHelperSpec and returns the process exit code. A requested signal kills
// the current process and never returns.
func RunHelper() int {
	spec, err := ParseHelperSpec(os.Getenv(EnvHelperSpec))
	if err != nil {
		fmt.Fprintf(os.Stderr, "hermessim: %v\n", err)
		return 1
	}
	if spec.WriteStdout != "" {
		fmt.Fprint(os.Stdout, spec.WriteStdout)
	}
	if spec.WriteStderr != "" {
		fmt.Fprint(os.Stderr, spec.WriteStderr)
	}
	var conn net.Conn
	if spec.Connect {
		if spec.ConnectDelayMS > 0 {
			time.Sleep(time.Duration(spec.ConnectDelayMS) * time.Millisecond)
		}
		socketPath := os.Getenv(EnvEventsSocket)
		if socketPath == "" {
			fmt.Fprintln(os.Stderr, "hermessim: event socket path is empty")
			return 1
		}
		c, err := Connect(socketPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hermessim: connect event socket: %v\n", err)
			return 1
		}
		conn = c
		if spec.Fixture != "" {
			if err := ReplayLines(context.Background(), conn, spec.Fixture, time.Duration(spec.LineDelayMS)*time.Millisecond, nil); err != nil {
				_ = conn.Close()
				fmt.Fprintf(os.Stderr, "hermessim: replay fixture: %v\n", err)
				return 1
			}
		}
		if spec.CloseShimAfterReplay {
			_ = conn.Close()
			conn = nil
		}
	}
	if spec.HoldMS > 0 {
		time.Sleep(time.Duration(spec.HoldMS) * time.Millisecond)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if spec.ExitDelayMS > 0 {
		time.Sleep(time.Duration(spec.ExitDelayMS) * time.Millisecond)
	}
	if spec.Signal > 0 {
		_ = signalSelf(spec.Signal)
		time.Sleep(time.Second)
	}
	return spec.ExitCode
}
