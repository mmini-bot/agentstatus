//go:build !windows

package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	faultHelperEnv = "AGENTSTATUS_ATTACH_FAULT_HELPER"
	faultSpecEnv   = "AGENTSTATUS_ATTACH_FAULT_SPEC"
)

type faultObserverSpec struct {
	AgentID            string `json:"agent_id"`
	AdapterSocket      string `json:"adapter_socket"`
	RuntimeDir         string `json:"runtime_dir"`
	StateDir           string `json:"state_dir"`
	ShimTokenFile      string `json:"shim_token_file"`
	HeartbeatMS        int    `json:"heartbeat_ms"`
	PollMS             int    `json:"poll_ms"`
	ReconnectBaseMS    int    `json:"reconnect_base_ms"`
	ReconnectMaxMS     int    `json:"reconnect_max_ms"`
	DialTimeoutMS      int    `json:"dial_timeout_ms"`
	EventsStaleAfterMS int    `json:"events_stale_after_ms"`
	PIDReuseMarker     string `json:"pid_reuse_marker"`
	ClockOffsetMS      int    `json:"clock_offset_ms"`
}

type faultHarnessSpec struct {
	AgentID   string `json:"agent_id"`
	StateDir  string `json:"state_dir"`
	ShimToken string `json:"shim_token"`
}

// TestAttachFaultHelper is the re-exec entry point used by the Unix attach
// fault-injection tests. Without the helper environment variable it is a
// regular no-op test.
func TestAttachFaultHelper(t *testing.T) {
	mode := os.Getenv(faultHelperEnv)
	if mode == "" {
		return
	}
	os.Exit(runFaultHelper(mode, os.Getenv(faultSpecEnv)))
}

func runFaultHelper(mode, rawSpec string) int {
	switch mode {
	case "observer":
		var spec faultObserverSpec
		if err := json.Unmarshal([]byte(rawSpec), &spec); err != nil {
			fmt.Fprintf(os.Stderr, "attach fault observer spec: %v\n", err)
			return 1
		}
		return runFaultObserverHelper(spec)
	case "harness":
		var spec faultHarnessSpec
		if err := json.Unmarshal([]byte(rawSpec), &spec); err != nil {
			fmt.Fprintf(os.Stderr, "attach fault harness spec: %v\n", err)
			return 1
		}
		return runFaultHarnessHelper(spec)
	default:
		fmt.Fprintf(os.Stderr, "attach fault helper: unknown mode %q\n", mode)
		return 1
	}
}

type faultMarkerIdentityReader struct {
	marker string
	base   OSIdentityReader
}

func (r faultMarkerIdentityReader) StartToken(pid int) (string, error) {
	if _, err := os.Stat(r.marker); err == nil {
		return "reused-start-token", nil
	}
	return r.base.StartToken(pid)
}

func (r faultMarkerIdentityReader) Alive(pid int) bool {
	return r.base.Alive(pid)
}

func runFaultObserverHelper(spec faultObserverSpec) int {
	ms := func(v int, def time.Duration) time.Duration {
		if v <= 0 {
			return def
		}
		return time.Duration(v) * time.Millisecond
	}
	var reader IdentityReader = OSIdentityReader{}
	if strings.TrimSpace(spec.PIDReuseMarker) != "" {
		reader = faultMarkerIdentityReader{marker: spec.PIDReuseMarker}
	}
	cfg := AttachConfig{
		AgentID:             spec.AgentID,
		AdapterSocket:       spec.AdapterSocket,
		RuntimeDir:          spec.RuntimeDir,
		StateDir:            spec.StateDir,
		ShimTokenFile:       spec.ShimTokenFile,
		Corroborate:         CorroborateOff,
		IdentityReader:      reader,
		HeartbeatInterval:   ms(spec.HeartbeatMS, 40*time.Millisecond),
		PollInterval:        ms(spec.PollMS, 50*time.Millisecond),
		ShimHelloTimeout:    time.Second,
		ReconnectBase:       ms(spec.ReconnectBaseMS, 20*time.Millisecond),
		ReconnectMax:        ms(spec.ReconnectMaxMS, 100*time.Millisecond),
		DialTimeout:         ms(spec.DialTimeoutMS, 300*time.Millisecond),
		ProgressMinInterval: 20 * time.Millisecond,
		EventsStaleAfter:    ms(spec.EventsStaleAfterMS, 5*time.Second),
		Logger:              slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	}
	if spec.ClockOffsetMS != 0 {
		offset := time.Duration(spec.ClockOffsetMS) * time.Millisecond
		cfg.Now = func() time.Time { return time.Now().Add(offset) }
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := RunAttach(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "attach fault observer: %v\n", err)
		return 1
	}
	return 0
}

type faultShimConn struct {
	c net.Conn
	r *bufio.Reader
}

func writeFaultJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func connectFaultShim(recordPath string, spec faultHarnessSpec) (*faultShimConn, error) {
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		return nil, err
	}
	if rec.Transport != "unix" {
		return nil, fmt.Errorf("unexpected transport %q", rec.Transport)
	}
	conn, err := net.DialTimeout("unix", rec.Address, 500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	hello := map[string]any{
		"type":            "shim_hello",
		"v":               1,
		"agent_id":        spec.AgentID,
		"pid":             os.Getpid(),
		"harness_version": "fault-test",
		"plugin_version":  "0.1.0",
		"shim_token":      spec.ShimToken,
	}
	if _, err := conn.Write(append(mustFaultJSON(hello), '\n')); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	line, err := reader.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Time{})
	var reply map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &reply); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if reply["type"] != "shim_welcome" {
		_ = conn.Close()
		return nil, fmt.Errorf("shim rejected: %v", reply)
	}
	return &faultShimConn{c: conn, r: reader}, nil
}

func mustFaultJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
}

func sendFaultOpeningEvents(conn net.Conn) {
	ts := time.Now().UTC().Format(time.RFC3339)
	lines := []map[string]any{
		{"v": 1, "ts": ts, "ev": "shim_hello", "harness_version": "fault-test", "shim_version": "0.1.0", "mode": "cli"},
		{"v": 1, "ts": ts, "ev": "session_start", "session": "0123456789abcdef"},
		{"v": 1, "ts": ts, "ev": "turn_start", "session": "0123456789abcdef"},
		{"v": 1, "ts": ts, "ev": "tool_start", "session": "0123456789abcdef", "tool": "work"},
	}
	for _, line := range lines {
		_ = writeFaultJSONLine(conn, line)
	}
}

func runFaultHarnessHelper(spec faultHarnessSpec) int {
	var outMu sync.Mutex
	emit := func(line string) {
		outMu.Lock()
		_, _ = fmt.Fprintln(os.Stdout, line)
		outMu.Unlock()
	}
	emit("harness_started")

	recordPath := attachRecordPath(spec.StateDir, spec.AgentID)
	var mu sync.Mutex
	var current *faultShimConn
	desired := true
	quit := make(chan struct{})
	managerDone := make(chan struct{})
	go func() {
		defer close(managerDone)
		for {
			select {
			case <-quit:
				mu.Lock()
				c := current
				current = nil
				mu.Unlock()
				if c != nil {
					_ = c.c.Close()
				}
				return
			default:
			}
			mu.Lock()
			want := desired
			c := current
			mu.Unlock()
			if !want {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if c == nil {
				nc, err := connectFaultShim(recordPath, spec)
				if err != nil {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				mu.Lock()
				if !desired {
					mu.Unlock()
					_ = nc.c.Close()
					continue
				}
				current = nc
				emit("shim_connected")
				mu.Unlock()
				sendFaultOpeningEvents(nc.c)
				continue
			}
			_ = c.c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, err := c.r.ReadString('\n')
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				mu.Lock()
				owned := current == c
				if owned {
					current = nil
				}
				mu.Unlock()
				_ = c.c.Close()
				if owned {
					emit("shim_disconnected")
				}
				continue
			}
		}
	}()

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		cmd := strings.TrimSpace(scanner.Text())
		switch cmd {
		case "drop":
			mu.Lock()
			desired = false
			c := current
			current = nil
			mu.Unlock()
			if c != nil {
				_ = c.c.Close()
				emit("shim_disconnected")
			}
		case "reconnect":
			mu.Lock()
			desired = true
			mu.Unlock()
		case "probe":
			mu.Lock()
			c := current
			mu.Unlock()
			if c == nil {
				emit("probe_no_shim")
				continue
			}
			ts := time.Now().UTC().Format(time.RFC3339)
			_ = writeFaultJSONLine(c.c, map[string]any{
				"v": 1, "ts": ts, "ev": "tool_end", "ok": true,
				"session": "0123456789abcdef", "tool": "work",
			})
			_ = writeFaultJSONLine(c.c, map[string]any{
				"v": 1, "ts": ts, "ev": "tool_start",
				"session": "0123456789abcdef", "tool": "resume",
			})
			emit("probe_sent")
		case "quit":
			close(quit)
			mu.Lock()
			desired = false
			c := current
			current = nil
			mu.Unlock()
			if c != nil {
				_ = c.c.Close()
			}
			<-managerDone
			return 0
		}
	}
	close(quit)
	mu.Lock()
	desired = false
	c := current
	current = nil
	mu.Unlock()
	if c != nil {
		_ = c.c.Close()
	}
	<-managerDone
	return 0
}
