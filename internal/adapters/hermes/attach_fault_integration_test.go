//go:build !windows

package hermes

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

type faultEnv struct {
	t            *testing.T
	agentID      string
	stateDir     string
	runtimeDir   string
	epRuntimeDir string
	tokenPath    string
	token        string
}

func newFaultEnv(t *testing.T) *faultEnv {
	t.Helper()
	runtimeDir, err := os.MkdirTemp("/tmp", "as-fault-rt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	epRuntimeDir, err := os.MkdirTemp("/tmp", "as-fault-ep-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(epRuntimeDir) })
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &faultEnv{
		t:            t,
		agentID:      "agent-fault",
		stateDir:     t.TempDir(),
		runtimeDir:   runtimeDir,
		epRuntimeDir: epRuntimeDir,
		tokenPath:    tokenPath,
		token:        testShimTokenA,
	}
}

func (e *faultEnv) recordPath() string { return attachRecordPath(e.stateDir, e.agentID) }
func (e *faultEnv) statePath() string  { return attachStatePath(e.stateDir, e.agentID) }
func (e *faultEnv) confPath() string   { return attachConfPath(e.stateDir, e.agentID) }

func startFaultEndpoint(e *faultEnv, grace time.Duration) (*serve.Endpoint, serve.Layout) {
	e.t.Helper()
	if grace <= 0 {
		grace = 5 * time.Second
	}
	cfg := serve.Config{
		AgentID:              e.agentID,
		Listen:               "127.0.0.1:0",
		RuntimeDir:           e.epRuntimeDir,
		Retention:            serve.Duration(time.Hour),
		ObserverGrace:        serve.Duration(grace),
		ProcessCheckInterval: serve.Duration(25 * time.Millisecond),
		PersistInterval:      serve.Duration(time.Hour),
		StaleAfter:           serve.Duration(5 * time.Second),
		LostAfter:            serve.Duration(10 * time.Second),
		HangAfter:            serve.Duration(time.Minute),
		ToolHangAfter:        serve.Duration(time.Hour),
	}
	ep, err := serve.Start(context.Background(), cfg, nil)
	if err != nil {
		e.t.Fatalf("start endpoint: %v", err)
	}
	e.t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	return ep, serve.LayoutFor(e.epRuntimeDir, e.agentID)
}

func waitFaultCond(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitFaultSnapshot(t *testing.T, ep *serve.Endpoint, timeout time.Duration, desc string, pred func(endpoint.Snapshot) bool) endpoint.Snapshot {
	t.Helper()
	var last endpoint.Snapshot
	deadline := time.Now().Add(timeout)
	for {
		last = ep.Store().Snapshot()
		if pred(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; last snapshot = %+v", desc, last)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitFaultFullBusy(t *testing.T, ep *serve.Endpoint, h *faultHarness) endpoint.Snapshot {
	t.Helper()
	snap := waitFaultSnapshot(t, ep, 5*time.Second, "full busy attach session", func(s endpoint.Snapshot) bool {
		return s.Supervision == "external" && s.Observation == "full" &&
			s.ObserverConnected != nil && *s.ObserverConnected &&
			s.ShimConnected != nil && *s.ShimConnected &&
			s.ShimMissing != nil && !*s.ShimMissing &&
			s.Availability.Effective == endpoint.StateBusy &&
			s.Progress.Phase == "tool:work"
	})
	pid, start := ep.Store().ProcessIdentity()
	if pid != h.pid() {
		t.Fatalf("endpoint bound pid = %d, want harness pid %d", pid, h.pid())
	}
	actual, err := adapter.ProcessStartTime(h.pid())
	if err != nil {
		t.Fatalf("harness start token: %v", err)
	}
	if start != actual {
		t.Fatalf("endpoint bound start token = %q, want %q", start, actual)
	}
	return snap
}

type faultGoneMonitor struct {
	ep       *serve.Endpoint
	baseline uint64
}

func startFaultGoneMonitor(ep *serve.Endpoint) *faultGoneMonitor {
	return &faultGoneMonitor{ep: ep, baseline: ep.Store().GoneTransitions()}
}

func (m *faultGoneMonitor) assertNoGone(t *testing.T) {
	t.Helper()
	if got := m.ep.Store().GoneTransitions(); got != m.baseline {
		t.Errorf("observed %d unexpected gone transition(s), baseline %d", got-m.baseline, m.baseline)
	}
	if gone, _ := m.ep.Store().IsGone(); gone {
		t.Errorf("agent is gone at the end of a no-gone scenario")
	}
}

type faultObserver struct {
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	stopped bool
}

func startFaultObserver(t *testing.T, e *faultEnv, adapterSocket string, tune func(*faultObserverSpec)) (*faultObserver, ObserverRecord) {
	t.Helper()
	spec := faultObserverSpec{
		AgentID:            e.agentID,
		AdapterSocket:      adapterSocket,
		RuntimeDir:         e.runtimeDir,
		StateDir:           e.stateDir,
		ShimTokenFile:      e.tokenPath,
		HeartbeatMS:        40,
		PollMS:             50,
		ReconnectBaseMS:    20,
		ReconnectMaxMS:     100,
		DialTimeoutMS:      300,
		EventsStaleAfterMS: 5000,
	}
	if tune != nil {
		tune(&spec)
	}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAttachFaultHelper$")
	cmd.Env = append(os.Environ(), faultHelperEnv+"=observer", faultSpecEnv+"="+string(data))
	cmd.Stdout = io.Discard
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start observer helper: %v", err)
	}
	o := &faultObserver{cmd: cmd, done: make(chan struct{})}
	go func() {
		o.waitErr = cmd.Wait()
		close(o.done)
	}()
	t.Cleanup(o.stop)
	rec := waitFaultRecord(t, e, cmd.Process.Pid)
	return o, rec
}

func waitFaultRecord(t *testing.T, e *faultEnv, wantPID int) ObserverRecord {
	t.Helper()
	var rec ObserverRecord
	waitFaultCond(t, 5*time.Second, fmt.Sprintf("observer discovery record for pid %d", wantPID), func() bool {
		r, err := ReadObserverRecord(e.recordPath())
		if err != nil {
			return false
		}
		if r.ObserverPID != wantPID || r.AgentID != e.agentID || r.ObserverInstance == "" {
			return false
		}
		rec = r
		return true
	})
	return rec
}

func (o *faultObserver) stop() {
	if o.stopped {
		return
	}
	_ = o.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-o.done:
	case <-time.After(2 * time.Second):
		_ = o.cmd.Process.Kill()
		<-o.done
	}
	o.stopped = true
}

func (o *faultObserver) kill9(t *testing.T) {
	t.Helper()
	if o.stopped {
		return
	}
	_ = o.cmd.Process.Kill()
	select {
	case <-o.done:
	case <-time.After(2 * time.Second):
		t.Fatal("observer helper did not exit after SIGKILL")
	}
	o.stopped = true
}

type faultHarness struct {
	cmd             *exec.Cmd
	stdin           io.WriteCloser
	events          chan string
	done            chan struct{}
	stopForward     chan struct{}
	stopForwardOnce sync.Once
	waitErr         error
	stopped         bool
}

func startFaultHarness(t *testing.T, e *faultEnv) *faultHarness {
	t.Helper()
	spec := faultHarnessSpec{AgentID: e.agentID, StateDir: e.stateDir, ShimToken: e.token}
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAttachFaultHelper$")
	cmd.Env = append(os.Environ(), faultHelperEnv+"=harness", faultSpecEnv+"="+string(data))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start harness helper: %v", err)
	}
	h := &faultHarness{
		cmd:         cmd,
		stdin:       stdin,
		events:      make(chan string, 256),
		done:        make(chan struct{}),
		stopForward: make(chan struct{}),
	}
	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			select {
			case <-h.stopForward:
				// Teardown: stop forwarding events but keep draining stdout
				// through EOF so the helper can exit and be reaped even when
				// no test consumer is reading h.events.
				for scanner.Scan() {
				}
				return
			default:
			}
			select {
			case h.events <- line:
			case <-h.stopForward:
				for scanner.Scan() {
				}
				return
			}
		}
	}()
	go func() {
		// Reap only after stdout reaches EOF so Wait cannot close the pipe
		// while the scanner goroutine is still draining harness events.
		<-stdoutDone
		h.waitErr = cmd.Wait()
		close(h.done)
	}()
	t.Cleanup(h.stop)
	return h
}

func (h *faultHarness) stopForwarding() {
	h.stopForwardOnce.Do(func() { close(h.stopForward) })
}

func (h *faultHarness) pid() int { return h.cmd.Process.Pid }

func (h *faultHarness) alive() bool {
	return syscall.Kill(h.pid(), 0) == nil
}

func (h *faultHarness) sendCmd(t *testing.T, cmd string) {
	t.Helper()
	if h.stopped {
		t.Fatalf("harness is already stopped")
	}
	if _, err := io.WriteString(h.stdin, cmd+"\n"); err != nil {
		t.Fatalf("write harness command %q: %v", cmd, err)
	}
}

func (h *faultHarness) waitEvent(t *testing.T, want string, timeout time.Duration) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-h.events:
			if ev == want {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for harness event %q (alive=%v)", want, h.alive())
		}
	}
}

func (h *faultHarness) signal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := h.cmd.Process.Signal(sig); err != nil {
		t.Fatalf("signal harness %v: %v", sig, err)
	}
}

func (h *faultHarness) waitExit(timeout time.Duration) bool {
	select {
	case <-h.done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (h *faultHarness) stop() {
	if h.stopped {
		return
	}
	h.stopForwarding()
	_, _ = io.WriteString(h.stdin, "quit\n")
	_ = h.stdin.Close()
	if !h.waitExit(2 * time.Second) {
		_ = h.cmd.Process.Kill()
		<-h.done
	}
	h.stopped = true
}

func (h *faultHarness) kill9(t *testing.T) {
	t.Helper()
	if h.stopped {
		return
	}
	h.stopForwarding()
	_ = h.cmd.Process.Kill()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		t.Fatal("harness helper did not exit after SIGKILL")
	}
	h.stopped = true
}

func faultShimReject(t *testing.T, address string, hello map[string]any) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", address, time.Second)
	if err != nil {
		t.Fatalf("dial observer event socket: %v", err)
	}
	defer conn.Close()
	if err := writeFaultJSONLine(conn, hello); err != nil {
		t.Fatalf("write forged shim hello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read shim rejection: %v", err)
	}
	var reply map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &reply); err != nil {
		t.Fatalf("decode shim reply %q: %v", line, err)
	}
	if reply["type"] != "shim_reject" {
		t.Fatalf("forged hello reply = %s, want shim_reject", line)
	}
	reason, _ := reply["reason"].(string)
	return reason
}

func TestAttachFaultUnixHarnessKillObserved(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitFaultFullBusy(t, ep, h)

	oldStart, err := adapter.ProcessStartTime(h.pid())
	if err != nil {
		t.Fatal(err)
	}
	oldState, err := readObserverState(e.statePath())
	if err != nil {
		t.Fatal(err)
	}
	oldGen := oldState.Generation

	start := time.Now()
	h.kill9(t)
	waitFaultSnapshot(t, ep, 2*time.Second, "gone after harness SIGKILL", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateGone &&
			s.Availability.Process == endpoint.ProcessGone
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("harness exit observed after %v, want under 2s", elapsed)
	}
	pid, tok := ep.Store().ProcessIdentity()
	if pid != h.pid() || tok != oldStart {
		t.Fatalf("gone identity = (%d, %q), want (%d, %q)", pid, tok, h.pid(), oldStart)
	}
	waitFaultCond(t, 2*time.Second, "observer state exit generation", func() bool {
		st, err := readObserverState(e.statePath())
		if err != nil {
			return false
		}
		return st.Generation > oldGen && st.LastIdentity != nil &&
			st.LastIdentity.PID == h.pid() && st.LastIdentity.StartToken == oldStart
	})
}

func TestAttachFaultUnixHarnessKillViaPollWire(t *testing.T) {
	ep := startAttEndpoint(t)
	t.Cleanup(ep.close)
	e := newFaultEnv(t)
	_, _ = startFaultObserver(t, e, ep.path, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitForAtt(t, 3*time.Second, "initial full runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["observation"] == "full" && m["shim_missing"] == false {
				return true
			}
		}
		return false
	})
	start := time.Now()
	h.kill9(t)
	var exitVia string
	waitForAtt(t, 2*time.Second, "exit_observed runtime via poll", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] != "runtime" {
				continue
			}
			if eo, ok := m["exit_observed"].(map[string]any); ok {
				exitVia, _ = eo["via"].(string)
				return true
			}
		}
		return false
	})
	if exitVia != "poll" {
		t.Fatalf("exit_observed.via = %q, want poll", exitVia)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("exit_observed arrived after %v, want under 2s", elapsed)
	}
}

func TestAttachFaultUnixShimReconnectNoRehello(t *testing.T) {
	ep := startAttEndpoint(t)
	t.Cleanup(ep.close)
	e := newFaultEnv(t)
	_, _ = startFaultObserver(t, e, ep.path, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	countRuntime := func(obs string, missing bool) int {
		n := 0
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["observation"] == obs && m["shim_missing"] == missing {
				n++
			}
		}
		return n
	}
	waitForAtt(t, 3*time.Second, "initial full runtime", func() bool {
		return countRuntime("full", false) >= 1
	})
	h.sendCmd(t, "drop")
	h.waitEvent(t, "shim_disconnected", 3*time.Second)
	waitForAtt(t, 3*time.Second, "liveness_only runtime", func() bool {
		return countRuntime("liveness_only", true) >= 1
	})
	h.sendCmd(t, "reconnect")
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitForAtt(t, 3*time.Second, "reconnected full runtime", func() bool {
		return countRuntime("full", false) >= 2
	})
	time.Sleep(150 * time.Millisecond)
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
		}
		if m["type"] == "runtime" {
			if _, ok := m["exit_observed"]; ok {
				t.Fatalf("same-H shim reconnect sent exit_observed: %v", m)
			}
		}
	}
	if hellos != 1 {
		t.Fatalf("same-H shim reconnect sent %d adapter hellos, want 1", hellos)
	}
}

func TestAttachFaultUnixInstallerRewrite(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, rec := startFaultObserver(t, e, layout.AdapterSocket, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	before := waitFaultFullBusy(t, ep, h)
	beforeGen := int64(0)
	if before.Generation != nil {
		beforeGen = *before.Generation
	}

	watched := []string{e.recordPath(), e.statePath(), e.confPath()}
	contents := make(map[string][]byte, len(watched))
	for _, path := range watched {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		contents[path] = data
	}
	sockBefore, err := os.Lstat(rec.Address)
	if err != nil {
		t.Fatalf("stat event socket: %v", err)
	}

	servicePath := filepath.Join(t.TempDir(), "hermes.service")
	if err := os.WriteFile(servicePath, []byte("[Unit]\nDescription=old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(servicePath, []byte("[Unit]\nDescription=canonical harness service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	for _, path := range watched {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("re-read %s: %v", path, err)
		}
		if !bytes.Equal(got, contents[path]) {
			t.Fatalf("%s changed after harness service rewrite\n got: %s\nwant: %s", path, got, contents[path])
		}
	}
	sockAfter, err := os.Lstat(rec.Address)
	if err != nil {
		t.Fatalf("re-stat event socket: %v", err)
	}
	if !os.SameFile(sockBefore, sockAfter) || sockBefore.Mode() != sockAfter.Mode() {
		t.Fatalf("event socket changed after harness service rewrite: before=%v after=%v", sockBefore, sockAfter)
	}
	after := waitFaultFullBusy(t, ep, h)
	if after.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("availability after rewrite = %q, want busy", after.Availability.Effective)
	}
	if after.Generation == nil || *after.Generation != beforeGen {
		t.Fatalf("generation after rewrite = %v, want %d", after.Generation, beforeGen)
	}
	curRec, err := ReadObserverRecord(e.recordPath())
	if err != nil || curRec.ObserverInstance != rec.ObserverInstance {
		t.Fatalf("discovery record after rewrite = %+v err=%v", curRec, err)
	}
}

func TestAttachFaultUnixForgedHello(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, rec := startFaultObserver(t, e, layout.AdapterSocket, nil)

	base := func() map[string]any {
		return map[string]any{
			"type":            "shim_hello",
			"v":               1,
			"agent_id":        e.agentID,
			"pid":             os.Getpid(),
			"harness_version": "fault-test",
			"plugin_version":  "0.1.0",
			"shim_token":      e.token,
		}
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
		reason string
	}{
		{"wrong shim_token", func(m map[string]any) { m["shim_token"] = strings.Repeat("c", 64) }, shimRejectToken},
		{"wrong agent id", func(m map[string]any) { m["agent_id"] = "other-agent" }, shimRejectIdentity},
		{"pid mismatch", func(m map[string]any) { m["pid"] = os.Getpid() + 100000 }, shimRejectIdentity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hello := base()
			tc.mutate(hello)
			if got := faultShimReject(t, rec.Address, hello); got != tc.reason {
				t.Fatalf("rejection reason = %q, want %q", got, tc.reason)
			}
			st, err := readObserverState(e.statePath())
			if err != nil {
				t.Fatal(err)
			}
			if st.Generation != 0 || st.LastIdentity != nil {
				t.Fatalf("forged hello changed observer state: %+v", st)
			}
			snap := ep.Store().Snapshot()
			if snap.Supervision != "" || snap.Generation != nil {
				t.Fatalf("forged hello reached endpoint snapshot: %+v", snap)
			}
		})
	}

	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitFaultFullBusy(t, ep, h)
	snap := ep.Store().Snapshot()
	if snap.Generation == nil || *snap.Generation != 1 {
		t.Fatalf("generation after legitimate harness = %v, want 1", snap.Generation)
	}
}

func TestAttachFaultUnixPIDReuse(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	marker := filepath.Join(e.stateDir, "reuse-marker")
	_, _ = startFaultObserver(t, e, layout.AdapterSocket, func(spec *faultObserverSpec) {
		spec.PIDReuseMarker = marker
	})
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitFaultFullBusy(t, ep, h)
	oldStart, err := adapter.ProcessStartTime(h.pid())
	if err != nil {
		t.Fatal(err)
	}
	oldState, err := readObserverState(e.statePath())
	if err != nil {
		t.Fatal(err)
	}
	// Keep the shim disconnected so the observer cannot re-bind a new identity
	// during the PID-reuse check.
	h.sendCmd(t, "drop")
	h.waitEvent(t, "shim_disconnected", 3*time.Second)
	waitFaultSnapshot(t, ep, 3*time.Second, "liveness_only before reuse", func(s endpoint.Snapshot) bool {
		return s.Observation == "liveness_only" && s.ShimMissing != nil && *s.ShimMissing
	})

	if err := os.WriteFile(marker, []byte("reuse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	waitFaultSnapshot(t, ep, 2*time.Second, "gone after start token change", func(s endpoint.Snapshot) bool {
		return s.Availability.Effective == endpoint.StateGone
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("token change treated as exit after %v", elapsed)
	}
	if !h.alive() {
		t.Fatal("harness process is unexpectedly dead; PID reuse fixture invalid")
	}
	pid, tok := ep.Store().ProcessIdentity()
	if pid != h.pid() || tok != oldStart {
		t.Fatalf("endpoint identity after reuse = (%d, %q), want (%d, %q)", pid, tok, h.pid(), oldStart)
	}
	st, err := readObserverState(e.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation <= oldState.Generation {
		t.Fatalf("generation after token change = %d, want > %d", st.Generation, oldState.Generation)
	}
	if st.LastIdentity == nil || st.LastIdentity.PID != h.pid() || st.LastIdentity.StartToken != oldStart {
		t.Fatalf("observer last identity after reuse = %+v, want old identity %d/%q", st.LastIdentity, h.pid(), oldStart)
	}
}

func TestAttachFaultUnixSIGSTOPContinues(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	waitFaultFullBusy(t, ep, h)
	monitor := startFaultGoneMonitor(ep)
	defer monitor.assertNoGone(t)
	oldPID, oldStart := ep.Store().ProcessIdentity()

	h.signal(t, syscall.SIGSTOP)
	time.Sleep(400 * time.Millisecond)
	snap := ep.Store().Snapshot()
	if snap.Availability.Effective == endpoint.StateGone {
		t.Fatalf("harness SIGSTOP marked agent gone: %+v", snap)
	}
	if snap.ObserverConnected == nil || !*snap.ObserverConnected ||
		snap.ShimConnected == nil || !*snap.ShimConnected {
		t.Fatalf("connection dropped while harness stopped: %+v", snap)
	}
	pid, start := ep.Store().ProcessIdentity()
	if pid != oldPID || start != oldStart {
		t.Fatalf("identity changed during SIGSTOP: (%d, %q) want (%d, %q)", pid, start, oldPID, oldStart)
	}

	h.signal(t, syscall.SIGCONT)
	h.sendCmd(t, "probe")
	waitFaultSnapshot(t, ep, 3*time.Second, "progress after SIGCONT", func(s endpoint.Snapshot) bool {
		return s.Progress.Phase == "tool:resume" &&
			s.Availability.Effective == endpoint.StateBusy
	})
}

// TestAttachFaultUnixPluginRemoved simulates losing the shim/plugin connection
// on an already bound harness and verifies liveness-only reporting and same-H
// reconnection. A fresh harness started without the plugin is not exercised
// end-to-end here.
func TestAttachFaultUnixPluginRemoved(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
	h := startFaultHarness(t, e)
	h.waitEvent(t, "shim_connected", 3*time.Second)
	before := waitFaultFullBusy(t, ep, h)
	beforeGen := int64(0)
	if before.Generation != nil {
		beforeGen = *before.Generation
	}
	monitor := startFaultGoneMonitor(ep)
	defer monitor.assertNoGone(t)

	h.sendCmd(t, "drop")
	h.waitEvent(t, "shim_disconnected", 3*time.Second)
	degraded := waitFaultSnapshot(t, ep, 3*time.Second, "liveness_only with shim_missing", func(s endpoint.Snapshot) bool {
		return s.Observation == "liveness_only" &&
			s.ShimMissing != nil && *s.ShimMissing &&
			s.ObserverConnected != nil && *s.ObserverConnected &&
			s.ShimConnected != nil && !*s.ShimConnected
	})
	if degraded.Availability.Effective != endpoint.StateBusy {
		t.Fatalf("liveness_only availability = %q, want last state busy", degraded.Availability.Effective)
	}
	pid, start := ep.Store().ProcessIdentity()
	if pid != h.pid() {
		t.Fatalf("identity changed after shim removal: %d", pid)
	}

	h.sendCmd(t, "reconnect")
	h.waitEvent(t, "shim_connected", 3*time.Second)
	reconnected := waitFaultSnapshot(t, ep, 3*time.Second, "full after shim reconnect", func(s endpoint.Snapshot) bool {
		return s.Observation == "full" &&
			s.ShimMissing != nil && !*s.ShimMissing &&
			s.ObserverConnected != nil && *s.ObserverConnected &&
			s.ShimConnected != nil && *s.ShimConnected &&
			s.Availability.Effective == endpoint.StateBusy
	})
	if reconnected.Generation == nil || *reconnected.Generation != beforeGen {
		t.Fatalf("generation after same-H reconnect = %v, want %d", reconnected.Generation, beforeGen)
	}
	pidAgain, startAgain := ep.Store().ProcessIdentity()
	if pidAgain != pid || startAgain != start {
		t.Fatalf("identity changed across shim reconnect: (%d,%q) -> (%d,%q)", pid, start, pidAgain, startAgain)
	}
}

func TestAttachFaultUnixObserverKillAndRestart(t *testing.T) {
	t.Run("grace expiry goes gone", func(t *testing.T) {
		e := newFaultEnv(t)
		const grace = 400 * time.Millisecond
		ep, layout := startFaultEndpoint(e, grace)
		observer, _ := startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)

		observer.kill9(t)
		waitFaultCond(t, 2*time.Second, "observer-down grace entry", func() bool {
			return ep.Store().LastObserverDownTransition().Count >= 1
		})
		down := ep.Store().LastObserverDownTransition()
		if down.Effective != endpoint.StateBusy || down.ObserverState != "waiting" {
			t.Fatalf("grace entry state = (%q, %q), want (%q, %q)", down.Effective, down.ObserverState, endpoint.StateBusy, "waiting")
		}
		waitFaultSnapshot(t, ep, 3*time.Second, "gone after grace expiry", func(s endpoint.Snapshot) bool {
			return s.Availability.Effective == endpoint.StateGone
		})
		gone, goneAt := ep.Store().IsGone()
		if !gone {
			t.Fatal("grace expiry did not mark the agent gone")
		}
		if elapsed := goneAt.Sub(down.At); elapsed < grace {
			t.Fatalf("grace expired after %v, want at least %v", elapsed, grace)
		}
		if got := ep.Store().GoneTransitions(); got != 1 {
			t.Fatalf("gone transitions after grace expiry = %d, want 1", got)
		}
	})

	t.Run("harness death during grace goes gone", func(t *testing.T) {
		e := newFaultEnv(t)
		const grace = 30 * time.Second
		ep, layout := startFaultEndpoint(e, grace)
		observer, _ := startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)

		observer.kill9(t)
		waitFaultCond(t, 2*time.Second, "observer-down grace entry", func() bool {
			return ep.Store().LastObserverDownTransition().Count >= 1
		})
		down := ep.Store().LastObserverDownTransition()
		if down.Effective != endpoint.StateBusy || down.ObserverState != "waiting" {
			t.Fatalf("grace entry state = (%q, %q), want (%q, %q)", down.Effective, down.ObserverState, endpoint.StateBusy, "waiting")
		}
		h.kill9(t)
		waitFaultSnapshot(t, ep, 2*time.Second, "gone after harness death during grace", func(s endpoint.Snapshot) bool {
			return s.Availability.Effective == endpoint.StateGone
		})
		gone, goneAt := ep.Store().IsGone()
		if !gone {
			t.Fatal("harness death during grace did not mark the agent gone")
		}
		if elapsed := goneAt.Sub(down.At); elapsed >= grace {
			t.Fatalf("harness death waited %v, not within grace %v", elapsed, grace)
		}
		if got := ep.Store().GoneTransitions(); got != 1 {
			t.Fatalf("gone transitions after harness death = %d, want 1", got)
		}
	})

	t.Run("restart within grace continues same H", func(t *testing.T) {
		e := newFaultEnv(t)
		// Exceeds the discovery (5 s) plus reattachment (3 s) startup budget.
		const restartGrace = 15 * time.Second
		ep, layout := startFaultEndpoint(e, restartGrace)
		oldObserver, oldRec := startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		before := waitFaultFullBusy(t, ep, h)
		oldGen := int64(0)
		if before.Generation != nil {
			oldGen = *before.Generation
		}
		oldPID, oldStart := ep.Store().ProcessIdentity()
		if oldPID != h.pid() || oldStart == "" {
			t.Fatalf("initial identity = (%d, %q), want (%d, non-empty)", oldPID, oldStart, h.pid())
		}
		beforeStarted := before.Runtime.StartedAt
		if beforeStarted == "" {
			t.Fatal("initial snapshot has an empty runtime.started_at")
		}
		persisted, err := readObserverState(e.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if persisted.LastIdentity == nil || persisted.LastIdentity.StartedAt != beforeStarted {
			t.Fatalf("persisted identity start = %+v, want started_at %q", persisted.LastIdentity, beforeStarted)
		}
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)

		oldObserver.kill9(t)
		waitFaultCond(t, 2*time.Second, "observer-down grace entry", func() bool {
			return ep.Store().LastObserverDownTransition().Count >= 1
		})
		down := ep.Store().LastObserverDownTransition()
		if down.Effective != endpoint.StateBusy || down.ObserverState != "waiting" {
			t.Fatalf("grace entry state = (%q, %q), want (%q, %q)", down.Effective, down.ObserverState, endpoint.StateBusy, "waiting")
		}
		if gone, _ := ep.Store().IsGone(); gone {
			t.Fatal("agent went gone immediately after observer kill")
		}
		// Move the restarted observer's clock by -5s: its bind time differs
		// from the first bind by well over one second without sleeping.
		newObserver, newRec := startFaultObserver(t, e, layout.AdapterSocket, func(spec *faultObserverSpec) {
			spec.ClockOffsetMS = -5000
		})
		_ = newObserver
		if newRec.ObserverInstance == oldRec.ObserverInstance {
			t.Fatal("restarted observer reused observer_instance")
		}
		after := waitFaultSnapshot(t, ep, 3*time.Second, "same-H reattach after observer restart", func(s endpoint.Snapshot) bool {
			return s.ObserverConnected != nil && *s.ObserverConnected &&
				s.ObserverState == "attached" &&
				s.Observation == "full" &&
				s.ShimMissing != nil && !*s.ShimMissing
		})
		if gone, _ := ep.Store().IsGone(); gone {
			t.Fatal("same-H observer restart marked the agent gone")
		}
		pid, start := ep.Store().ProcessIdentity()
		if pid != oldPID || start != oldStart {
			t.Fatalf("identity after observer restart = (%d, %q), want (%d, %q)", pid, start, oldPID, oldStart)
		}
		if snap := ep.Store().Snapshot(); snap.Generation == nil || *snap.Generation != oldGen {
			t.Fatalf("generation after same-H observer restart = %v, want %d", snap.Generation, oldGen)
		}
		if after.Runtime.StartedAt != beforeStarted {
			t.Fatalf("runtime.started_at after same-H observer restart = %q, want %q", after.Runtime.StartedAt, beforeStarted)
		}
	})

	t.Run("restart within grace with legacy state lacking started_at", func(t *testing.T) {
		e := newFaultEnv(t)
		const restartGrace = 15 * time.Second
		ep, layout := startFaultEndpoint(e, restartGrace)
		oldObserver, _ := startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		before := waitFaultFullBusy(t, ep, h)
		oldPID, oldStart := ep.Store().ProcessIdentity()
		oldGen := int64(0)
		if before.Generation != nil {
			oldGen = *before.Generation
		}
		beforeStarted := before.Runtime.StartedAt
		if beforeStarted == "" {
			t.Fatal("initial snapshot has an empty runtime.started_at")
		}
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)

		oldObserver.kill9(t)
		waitFaultCond(t, 2*time.Second, "observer-down grace entry", func() bool {
			return ep.Store().LastObserverDownTransition().Count >= 1
		})
		state, err := readObserverState(e.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if state.LastIdentity == nil || state.LastIdentity.StartedAt != beforeStarted {
			t.Fatalf("persisted identity before legacy rewrite = %+v, want started_at %q", state.LastIdentity, beforeStarted)
		}
		state.LastIdentity.StartedAt = ""
		if err := writeObserverState(e.statePath(), state); err != nil {
			t.Fatal(err)
		}

		// The restarted observer's new bind time differs from the endpoint's
		// already-fixed value; omitting agent_started_at must keep that value.
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, func(spec *faultObserverSpec) {
			spec.ClockOffsetMS = -5000
		})
		after := waitFaultSnapshot(t, ep, 3*time.Second, "legacy-state same-H reattach after observer restart", func(s endpoint.Snapshot) bool {
			return s.ObserverConnected != nil && *s.ObserverConnected &&
				s.ObserverState == "attached" &&
				s.Observation == "full" &&
				s.ShimMissing != nil && !*s.ShimMissing
		})
		pid, start := ep.Store().ProcessIdentity()
		if pid != oldPID || start != oldStart {
			t.Fatalf("identity after legacy-state observer restart = (%d, %q), want (%d, %q)", pid, start, oldPID, oldStart)
		}
		if snap := ep.Store().Snapshot(); snap.Generation == nil || *snap.Generation != oldGen {
			t.Fatalf("generation after legacy-state observer restart = %v, want %d", snap.Generation, oldGen)
		}
		if after.Runtime.StartedAt != beforeStarted {
			t.Fatalf("runtime.started_at after legacy-state same-H observer restart = %q, want endpoint-fixed %q", after.Runtime.StartedAt, beforeStarted)
		}
		persisted, err := readObserverState(e.statePath())
		if err != nil {
			t.Fatal(err)
		}
		if persisted.LastIdentity == nil || persisted.LastIdentity.PID != oldPID || persisted.LastIdentity.StartedAt != "" {
			t.Fatalf("legacy persisted state after reattach = %+v, want started_at left unknown", persisted.LastIdentity)
		}
	})
}

func TestAttachFaultUnixStartOrderMatrix(t *testing.T) {
	t.Run("observer before harness", func(t *testing.T) {
		e := newFaultEnv(t)
		ep, layout := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)
	})

	t.Run("harness before observer", func(t *testing.T) {
		e := newFaultEnv(t)
		ep, layout := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "harness_started", 2*time.Second)
		if _, err := os.Lstat(e.recordPath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("discovery record exists before observer start: %v", err)
		}
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)
	})

	t.Run("endpoint down then up", func(t *testing.T) {
		e := newFaultEnv(t)
		layout := serve.LayoutFor(e.epRuntimeDir, e.agentID)
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultCond(t, 3*time.Second, "observer bound while endpoint down", func() bool {
			st, err := readObserverState(e.statePath())
			return err == nil && st.Generation >= 1 && st.LastIdentity != nil && st.LastIdentity.PID == h.pid()
		})
		ep, _ := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		snap := waitFaultFullBusy(t, ep, h)
		if snap.Generation == nil || *snap.Generation != 1 {
			t.Fatalf("generation after endpoint start = %v, want 1", snap.Generation)
		}
	})

	t.Run("observer then endpoint then harness", func(t *testing.T) {
		e := newFaultEnv(t)
		layout := serve.LayoutFor(e.epRuntimeDir, e.agentID)
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		ep, _ := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)
	})

	t.Run("harness then observer then endpoint", func(t *testing.T) {
		e := newFaultEnv(t)
		layout := serve.LayoutFor(e.epRuntimeDir, e.agentID)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "harness_started", 2*time.Second)
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		ep, _ := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)
	})

	t.Run("harness then endpoint then observer", func(t *testing.T) {
		e := newFaultEnv(t)
		layout := serve.LayoutFor(e.epRuntimeDir, e.agentID)
		h := startFaultHarness(t, e)
		h.waitEvent(t, "harness_started", 2*time.Second)
		ep, _ := startFaultEndpoint(e, 5*time.Second)
		monitor := startFaultGoneMonitor(ep)
		defer monitor.assertNoGone(t)
		_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
		h.waitEvent(t, "shim_connected", 3*time.Second)
		waitFaultFullBusy(t, ep, h)
	})
}

func TestAttachFaultUnixHarnessTeardownWithFullEventChannel(t *testing.T) {
	e := newFaultEnv(t)
	ep, layout := startFaultEndpoint(e, 5*time.Second)
	_, _ = startFaultObserver(t, e, layout.AdapterSocket, nil)
	h := startFaultHarness(t, e)
	waitFaultFullBusy(t, ep, h)
	waitFaultCond(t, 3*time.Second, "initial harness events buffered", func() bool {
		return len(h.events) >= 2
	})

	// Do not read h.events: fill it via successful connect/disconnect cycles.
	for len(h.events) < cap(h.events) {
		before := len(h.events)
		h.sendCmd(t, "drop")
		waitFaultCond(t, 3*time.Second, "shim_disconnected event buffered", func() bool {
			return len(h.events) > before
		})
		if len(h.events) >= cap(h.events) {
			h.sendCmd(t, "reconnect")
			waitFaultSnapshot(t, ep, 3*time.Second, "shim reconnected with full event channel", func(s endpoint.Snapshot) bool {
				return s.ShimConnected != nil && *s.ShimConnected
			})
			break
		}
		before = len(h.events)
		h.sendCmd(t, "reconnect")
		waitFaultCond(t, 3*time.Second, "shim_connected event buffered", func() bool {
			return len(h.events) > before
		})
	}
	if got := len(h.events); got != cap(h.events) {
		t.Fatalf("buffered harness events = %d, want %d", got, cap(h.events))
	}

	// Emit one more event so the scanner blocks forwarding into the full channel.
	h.sendCmd(t, "drop")
	waitFaultSnapshot(t, ep, 3*time.Second, "shim disconnected with full event channel", func(s endpoint.Snapshot) bool {
		return s.ShimConnected != nil && !*s.ShimConnected
	})

	teardownDone := make(chan struct{})
	go func() {
		h.stop()
		close(teardownDone)
	}()
	select {
	case <-teardownDone:
	case <-time.After(5 * time.Second):
		// Teardown may be blocked forwarding events into the full channel.
		// Drain events so it can finish and join the teardown goroutine before
		// failing, without touching h.stopped concurrently. Cleanup still runs
		// h.stop, which observes the joined state.
		select {
		case <-teardownDone:
		default:
			drained := make(chan struct{})
			go func() {
				defer close(drained)
				for {
					select {
					case <-h.events:
					case <-teardownDone:
						return
					}
				}
			}()
			<-teardownDone
			<-drained
			t.Fatal("harness teardown blocked with full event channel")
		}
	}
	if !h.waitExit(time.Second) {
		t.Fatal("harness did not exit after teardown")
	}
}
