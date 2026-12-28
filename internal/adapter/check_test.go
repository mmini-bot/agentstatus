package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const checkHelperEnv = "ADAPTER_CHECK_HELPER_MODE"

type helperConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func helperDial(sock string) (*helperConn, error) {
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, err
	}
	return &helperConn{conn: conn, r: bufio.NewReader(conn)}, nil
}

func (c *helperConn) send(line string) (map[string]any, error) {
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		return nil, err
	}
	resp, err := c.r.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(resp, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func helperMustSend(c *helperConn, line string) map[string]any {
	m, err := c.send(line)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper send %s: %v\n", line, err)
		os.Exit(1)
	}
	return m
}

func helperWaitClosed(c *helperConn) {
	_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	for {
		_, err := c.conn.Read(buf)
		if err != nil {
			return
		}
	}
}

func runCheckHelper(mode, sock string) {
	switch mode {
	case "well":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		hello := fmt.Sprintf(`{"type":"hello","adapter":"fake-well","version":"0.1.0","signals":["heartbeat","progress","runtime"],"agent_pid":%d}`, os.Getpid())
		helperMustSend(c, hello)
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		helperMustSend(c, `{"type":"progress","phase":"testing","step":1,"steps_total":5}`)
		helperMustSend(c, `{"type":"runtime","model":"example-model"}`)
		time.Sleep(20 * time.Second)
	case "hello_first":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		helperMustSend(c, `{"type":"hello","adapter":"fake-first","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","seq":2,"state":"busy"}`)
		time.Sleep(200 * time.Millisecond)
	case "schema":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-schema","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy","extra":1}`)
		time.Sleep(200 * time.Millisecond)
	case "declared_signals":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-signals","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		helperMustSend(c, `{"type":"progress","phase":"testing"}`)
		time.Sleep(200 * time.Millisecond)
	case "heartbeat_silent":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-slow-hb","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		time.Sleep(20 * time.Second)
	case "heartbeat_early_exit":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-early-exit","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		time.Sleep(6 * time.Second)
	case "oversized_summary":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-big-summary","signals":["heartbeat","summary"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		helperMustSend(c, fmt.Sprintf(`{"type":"summary","text":"%s"}`, strings.Repeat("a", MaxSummaryBytes+1)))
		time.Sleep(100 * time.Millisecond)
	case "hello_missing_member":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"hello","adapter":"fake-missing-member","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		time.Sleep(100 * time.Millisecond)
	case "ingestion_redaction":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-ingest-redact","signals":["heartbeat","progress"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		helperMustSend(c, `{"type":"progress","phase":"Bearer sk-SYNTHETIC0000000000000000"}`)
		time.Sleep(100 * time.Millisecond)
	case "coalesce":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-coalesce","signals":["heartbeat","progress"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		helperMustSend(c, `{"type":"progress","phase":"a","step":1}`)
		time.Sleep(150 * time.Millisecond)
		helperMustSend(c, `{"type":"progress","phase":"b","step":2}`)
		time.Sleep(100 * time.Millisecond)
	case "reject_unused":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-reject-unused","signals":["heartbeat","progress"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		time.Sleep(100 * time.Millisecond)
	case "reject_good":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-reject","signals":["heartbeat","progress"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		rep := helperMustSend(c, `{"type":"progress","phase":"testing"}`)
		if rep["ok"] != false {
			fmt.Fprintf(os.Stderr, "expected injected rejection, got %v\n", rep)
			os.Exit(1)
		}
		rep = helperMustSend(c, `{"type":"progress","phase":"tool"}`)
		if rep["ok"] != false {
			fmt.Fprintf(os.Stderr, "expected second injected rejection, got %v\n", rep)
			os.Exit(1)
		}
		time.Sleep(100 * time.Millisecond)
	case "reject_loop":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-loop","signals":["heartbeat","progress"]}`)
		helperMustSend(c, `{"type":"heartbeat","state":"busy"}`)
		for i := 0; i < 100; i++ {
			if _, err := c.send(`{"type":"progress","phase":"testing"}`); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "drop_good":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-drop","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		helperWaitClosed(c)
		_ = c.conn.Close()
		var c2 *helperConn
		for i := 0; i < 100; i++ {
			c2, err = helperDial(sock)
			if err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if c2 == nil {
			os.Exit(1)
		}
		helperMustSend(c2, `{"type":"hello","adapter":"fake-drop","signals":["heartbeat"]}`)
		helperMustSend(c2, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		time.Sleep(200 * time.Millisecond)
	case "drop_bad_no_hello":
		c, err := helperDial(sock)
		if err != nil {
			os.Exit(1)
		}
		helperMustSend(c, `{"type":"hello","adapter":"fake-drop-bad","signals":["heartbeat"]}`)
		helperMustSend(c, `{"type":"heartbeat","seq":1,"state":"busy"}`)
		helperWaitClosed(c)
		_ = c.conn.Close()
		var c2 *helperConn
		for i := 0; i < 100; i++ {
			c2, err = helperDial(sock)
			if err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if c2 == nil {
			os.Exit(1)
		}
		helperMustSend(c2, `{"type":"heartbeat","seq":2,"state":"busy"}`)
		time.Sleep(100 * time.Millisecond)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(1)
	}
}

func TestAdapterCheckHelperProcess(t *testing.T) {
	mode := os.Getenv(checkHelperEnv)
	if mode == "" {
		return
	}
	runCheckHelper(mode, os.Getenv(AdapterSocketEnv))
	os.Exit(0)
}

func runHelperCheck(t *testing.T, mode string, strict bool, duration time.Duration, reject []string, dropAfter int) *CheckReport {
	t.Helper()
	t.Setenv(checkHelperEnv, mode)
	report, err := RunCheck(context.Background(), CheckConfig{
		Command:   []string{os.Args[0], "-test.run=^TestAdapterCheckHelperProcess$"},
		Duration:  duration,
		Strict:    strict,
		Reject:    reject,
		DropAfter: dropAfter,
		Stdout:    io.Discard,
		Stderr:    io.Discard,
	})
	if err != nil {
		t.Fatalf("RunCheck(%s): %v", mode, err)
	}
	return report
}

func checkByName(t *testing.T, report *CheckReport, name string) CheckResult {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("report missing check %q: %+v", name, report.Checks)
	return CheckResult{}
}

func wantFailedChecks(t *testing.T, report *CheckReport, want ...string) {
	t.Helper()
	if report.Pass {
		t.Fatalf("report passed, want failed checks %v", want)
	}
	wantSet := make(map[string]bool, len(want))
	for _, name := range want {
		wantSet[name] = true
		if res := checkByName(t, report, name); res.Pass {
			t.Errorf("check %s passed, want failure", name)
		}
	}
	for _, check := range report.Checks {
		if !check.Pass && !wantSet[check.Name] {
			t.Errorf("unexpected failed check %s: %s", check.Name, check.Detail)
		}
	}
}

func wantAllPass(t *testing.T, report *CheckReport) {
	t.Helper()
	if !report.Pass {
		for _, check := range report.Checks {
			if !check.Pass {
				t.Errorf("check %s failed: %s", check.Name, check.Detail)
			}
		}
		t.Fatalf("report did not pass")
	}
}

func TestAdapterCheckWellBehavedFakeAdapterPasses(t *testing.T) {
	report := runHelperCheck(t, "well", false, 350*time.Millisecond, nil, 0)
	wantAllPass(t, report)
	if report.Strict {
		t.Errorf("report.Strict = true, want false")
	}
	if report.DurationMS <= 0 {
		t.Errorf("report.DurationMS = %d, want positive", report.DurationMS)
	}
	for _, name := range []string{"hello_first", "schema", "ingestion", "declared_signals", "heartbeat_interval"} {
		res := checkByName(t, report, name)
		if !res.Pass {
			t.Errorf("check %s failed: %s", name, res.Detail)
		}
	}
	for _, check := range report.Checks {
		if check.Name == "coalescing" {
			t.Errorf("non-strict report unexpectedly includes a coalescing check")
		}
	}
}

func TestAdapterCheckStrictWellBehavedFakeAdapterPasses(t *testing.T) {
	report := runHelperCheck(t, "well", true, 350*time.Millisecond, nil, 0)
	wantAllPass(t, report)
	if !report.Strict {
		t.Errorf("report.Strict = false, want true")
	}
	if res := checkByName(t, report, "coalescing"); !res.Pass {
		t.Errorf("coalescing check failed: %s", res.Detail)
	}
}

func TestAdapterCheckRejectsViolationsWithRightCheck(t *testing.T) {
	cases := []struct {
		mode string
		want string
	}{
		{"hello_first", "hello_first"},
		{"schema", "schema"},
		{"declared_signals", "declared_signals"},
		{"oversized_summary", "schema"},
		{"hello_missing_member", "schema"},
		{"ingestion_redaction", "ingestion"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			report := runHelperCheck(t, tc.mode, false, 500*time.Millisecond, nil, 0)
			wantFailedChecks(t, report, tc.want)
		})
	}
}

func TestAdapterCheckHeartbeatIntervalViolation(t *testing.T) {
	report := runHelperCheck(t, "heartbeat_silent", false, 5200*time.Millisecond, nil, 0)
	wantFailedChecks(t, report, "heartbeat_interval")
}

func TestAdapterCheckHeartbeatTrailingGapOnEarlyExit(t *testing.T) {
	report := runHelperCheck(t, "heartbeat_early_exit", false, 10*time.Second, nil, 0)
	wantFailedChecks(t, report, "heartbeat_interval")
	if detail := checkByName(t, report, "heartbeat_interval").Detail; !strings.Contains(detail, "no heartbeat") {
		t.Errorf("heartbeat_interval detail = %q, want trailing gap failure", detail)
	}
	if report.DurationMS < 5500 || report.DurationMS >= 9500 {
		t.Errorf("duration_ms = %d, want early exit after the heartbeat gap but before the 10s duration", report.DurationMS)
	}
}

func TestAdapterCheckIngestionRedactionDetail(t *testing.T) {
	report := runHelperCheck(t, "ingestion_redaction", false, 500*time.Millisecond, nil, 0)
	wantFailedChecks(t, report, "ingestion")
	detail := checkByName(t, report, "ingestion").Detail
	if !strings.Contains(detail, "progress.phase") || !strings.Contains(detail, "redaction") {
		t.Errorf("ingestion detail = %q, want progress.phase redaction", detail)
	}
}

func TestAdapterCheckStrictCoalescingViolation(t *testing.T) {
	report := runHelperCheck(t, "coalesce", true, 900*time.Millisecond, nil, 0)
	wantFailedChecks(t, report, "coalescing")
	if detail := checkByName(t, report, "coalescing").Detail; !strings.Contains(detail, "progress.phase") {
		t.Errorf("coalescing detail = %q, want progress.phase", detail)
	}
	// The same traffic is allowed without --strict.
	report = runHelperCheck(t, "coalesce", false, 900*time.Millisecond, nil, 0)
	wantAllPass(t, report)
}

func TestAdapterCheckRejectFaultInjection(t *testing.T) {
	good := runHelperCheck(t, "reject_good", false, 500*time.Millisecond, []string{"progress.phase"}, 0)
	wantAllPass(t, good)
	if res := checkByName(t, good, "rejection"); !res.Pass {
		t.Errorf("rejection check failed: %s", res.Detail)
	}
	loop := runHelperCheck(t, "reject_loop", false, 500*time.Millisecond, []string{"progress.phase"}, 0)
	wantFailedChecks(t, loop, "rejection")
	unused := runHelperCheck(t, "reject_unused", false, 500*time.Millisecond, []string{"progress.step"}, 0)
	wantFailedChecks(t, unused, "rejection")
	if detail := checkByName(t, unused, "rejection").Detail; !strings.Contains(detail, "progress.step") ||
		!strings.Contains(detail, "never exercised") {
		t.Errorf("rejection detail = %q, want unexercised progress.step", detail)
	}
}

func TestAdapterCheckDropAfterFaultInjection(t *testing.T) {
	good := runHelperCheck(t, "drop_good", false, 900*time.Millisecond, nil, 2)
	wantAllPass(t, good)
	if res := checkByName(t, good, "reconnect"); !res.Pass {
		t.Errorf("reconnect check failed: %s", res.Detail)
	}
	bad := runHelperCheck(t, "drop_bad_no_hello", false, 900*time.Millisecond, nil, 2)
	wantFailedChecks(t, bad, "hello_first", "reconnect")
	if detail := checkByName(t, bad, "reconnect").Detail; !strings.Contains(detail, "fresh hello") {
		t.Errorf("reconnect detail = %q, want fresh hello", detail)
	}
}
