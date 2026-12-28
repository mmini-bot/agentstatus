package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/roster"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type watchProc struct {
	t      *testing.T
	cmd    *exec.Cmd
	lines  chan string
	stderr *syncBuffer
	waited bool
}

func startWatchProc(t *testing.T, bin string, args ...string) *watchProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &watchProc{t: t, cmd: cmd, lines: make(chan string, 256), stderr: stderr}
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for scanner.Scan() {
			p.lines <- scanner.Text()
		}
		close(p.lines)
	}()
	t.Cleanup(func() {
		if p.waited {
			return
		}
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
		p.waited = true
	})
	return p
}

func startWatch(t *testing.T, bin string, args ...string) *watchProc {
	t.Helper()
	full := append([]string(nil), args...)
	full = append(full, "--watch")
	return startWatchProc(t, bin, full...)
}

func (p *watchProc) nextResultRaw(timeout time.Duration) (agentResult, bool) {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return agentResult{}, false
		}
		timer := time.NewTimer(remaining)
		select {
		case line, ok := <-p.lines:
			timer.Stop()
			if !ok {
				return agentResult{}, false
			}
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var res agentResult
			if err := json.Unmarshal([]byte(line), &res); err != nil {
				p.t.Fatalf("invalid watch NDJSON line %q: %v (stderr=%s)", line, err, p.stderr.String())
			}
			return res, true
		case <-timer.C:
			return agentResult{}, false
		}
	}
}

func (p *watchProc) nextResult(timeout time.Duration) agentResult {
	p.t.Helper()
	res, ok := p.nextResultRaw(timeout)
	if !ok {
		p.t.Fatalf("timed out waiting for watch NDJSON line (stderr=%s)", p.stderr.String())
	}
	return res
}

func (p *watchProc) waitResult(timeout time.Duration, match func(agentResult) bool) agentResult {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			p.t.Fatalf("timed out waiting for matching watch result (stderr=%s)", p.stderr.String())
		}
		res, ok := p.nextResultRaw(remaining)
		if !ok {
			p.t.Fatalf("watch output closed while waiting for result (stderr=%s)", p.stderr.String())
		}
		if match(res) {
			return res
		}
	}
}

func (p *watchProc) waitExit(timeout time.Duration) (int, bool) {
	p.t.Helper()
	if p.waited {
		p.t.Fatal("watch process already waited")
	}
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		p.waited = true
		if err == nil {
			return 0, true
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), true
		}
		p.t.Fatalf("waiting for watch process: %v", err)
	case <-time.After(timeout):
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-done
		p.waited = true
		return -1, false
	}
	return -1, false
}

func (p *watchProc) interruptAndExpect0() {
	p.t.Helper()
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		p.t.Fatalf("sending interrupt: %v", err)
	}
	code, ok := p.waitExit(5 * time.Second)
	if !ok {
		p.t.Fatalf("watch process did not exit after interrupt (stderr=%s)", p.stderr.String())
	}
	if code != 0 {
		p.t.Fatalf("watch exit after interrupt = %d, want 0 (stderr=%s)", code, p.stderr.String())
	}
}

func resultStatusMap(t *testing.T, res agentResult) map[string]json.RawMessage {
	t.Helper()
	if len(res.Status) == 0 || isJSONNull(res.Status) {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(res.Status, &m); err != nil {
		t.Fatalf("decoding status: %v (%s)", err, res.Status)
	}
	return m
}

func resultPhase(t *testing.T, res agentResult) string {
	t.Helper()
	m := resultStatusMap(t, res)
	raw := m["progress"]
	if len(raw) == 0 {
		return ""
	}
	var p struct {
		Phase string `json:"phase"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p.Phase
}

func resultEffectiveState(t *testing.T, res agentResult) string {
	t.Helper()
	m := resultStatusMap(t, res)
	raw := m["availability"]
	if len(raw) == 0 {
		return ""
	}
	var a struct {
		Effective string `json:"effective"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	return a.Effective
}

func collectInitialWatch(t *testing.T, p *watchProc, want int) map[string]agentResult {
	t.Helper()
	out := make(map[string]agentResult, want)
	for i := 0; i < want; i++ {
		res := p.nextResult(5 * time.Second)
		out[res.AgentID] = res
	}
	return out
}

func TestTwoEndpointFleetWatch(t *testing.T) {
	bin := buildFleetview(t)

	t.Run("W1 watch emits NDJSON change within bound", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		p := startWatch(t, bin, append(rig.baseArgs(), "--json")...)
		initial := collectInitialWatch(t, p, 2)
		a1 := initial["a1"]
		b1 := initial["b1"]
		if !a1.Reachable || a1.Level == nil || *a1.Level != 2 || resultEffectiveState(t, a1) != "busy" || resultPhase(t, a1) != "testing" {
			t.Fatalf("initial a1 = %+v", a1)
		}
		if !b1.Reachable || b1.Level == nil || *b1.Level != 3 {
			t.Fatalf("initial b1 = %+v", b1)
		}
		status := resultStatusMap(t, a1)
		if _, ok := status["sensitive"]; ok {
			t.Fatalf("watch emitted sensitive block by default: %s", a1.Status)
		}
		if _, ok := status["withheld"]; !ok {
			t.Fatalf("watch dropped withheld: %s", a1.Status)
		}

		step, total := int64(15), int64(20)
		start := time.Now()
		rig.endpoints["a1"].store.SetProgress(endpoint.Progress{
			Phase: "watch-updated", Step: &step, StepsTotal: &total,
		})
		updated := p.waitResult(3*time.Second, func(res agentResult) bool {
			return res.AgentID == "a1" && res.Reachable && resultPhase(t, res) == "watch-updated"
		})
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("watch update took %v, want < 3s", elapsed)
		}
		updatedStatus := resultStatusMap(t, updated)
		if _, ok := updatedStatus["sensitive"]; ok {
			t.Fatalf("watch update leaked sensitive block: %s", updated.Status)
		}
		if _, ok := updatedStatus["withheld"]; !ok {
			t.Fatalf("watch update dropped withheld: %s", updated.Status)
		}
		p.interruptAndExpect0()
	})

	t.Run("W2 closing marker re-session fails and shows unknown", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		p := startWatch(t, bin, append(rig.baseArgs(), "--json")...)
		initial := collectInitialWatch(t, p, 2)
		if b := initial["b1"]; !b.Reachable || b.Level == nil || *b.Level != 3 {
			t.Fatalf("initial b1 = %+v", b)
		}

		revoked := rig.baseSpec
		revoked.seq = 2
		revoked.issuedAt = time.Now().UTC().Truncate(time.Second)
		kept := make([]roster.Credential, 0, len(revoked.credentials))
		for _, c := range revoked.credentials {
			if c.ID != "cred-operate-b1" {
				kept = append(kept, c)
			}
		}
		revoked.credentials = kept
		revoked.revokedCreds = append(append([]roster.RevokedCredential(nil), revoked.revokedCreds...),
			roster.RevokedCredential{ID: "cred-operate-b1", Seq: 2})
		rr := revoked.roster(t)
		data, err := roster.CanonicalRosterBytes(rr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rig.rosterPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, beforeB := rig.counts()
		if err := rig.endpoints["b1"].reloadRoster(); err != nil {
			t.Fatalf("reload E2 roster: %v", err)
		}
		unknown := p.waitResult(5*time.Second, func(res agentResult) bool {
			return res.AgentID == "b1" && !res.Reachable && res.Error != nil
		})
		if *unknown.Error != "auth:insufficient_level" {
			t.Fatalf("b1 unknown error = %q, want auth:insufficient_level", *unknown.Error)
		}
		if unknown.Level == nil || *unknown.Level != 0 {
			t.Fatalf("b1 unknown level = %v, want 0", unknown.Level)
		}
		if unknown.Credential != nil {
			t.Fatalf("b1 unknown credential = %q, want none", *unknown.Credential)
		}
		time.Sleep(400 * time.Millisecond)
		_, afterB := rig.counts()
		if afterB-beforeB != 1 {
			t.Fatalf("requests to E2 after marker = %d, want exactly one re-session attempt", afterB-beforeB)
		}
		p.interruptAndExpect0()
	})

	t.Run("W3 endpoint restart 404 triggers re-session and updates resume", func(t *testing.T) {
		exerciseWatchRestart(t, bin)
	})

	t.Run("W4 watch cap exits 2 above 64 agents", func(t *testing.T) {
		rig := startFleetRig(t, func(s *rosterSpec) {
			agents := []roster.Agent{
				{ID: "a1", Node: "node-a", Holders: []string{}},
				{ID: "b1", Node: "node-b", Holders: []string{}},
			}
			for i := 0; i < 63; i++ {
				agents = append(agents, roster.Agent{
					ID: fmt.Sprintf("agent-%02d", i), Node: "node-a", Holders: []string{},
				})
			}
			s.agents = agents
		}, nil)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--watch")...)
		if code != 2 {
			t.Fatalf("watch over cap exit = %d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "64") {
			t.Fatalf("stderr = %q, want cap diagnostic", stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("stdout = %q, want empty", stdout)
		}
		countA, countB := rig.counts()
		if countA != 0 || countB != 0 {
			t.Fatalf("requests sent over cap: a=%d b=%d", countA, countB)
		}
	})
}

func exerciseWatchRestart(t *testing.T, bin string) {
	t.Helper()
	rig := startFleetRig(t, nil, nil)
	p := startWatch(t, bin, append(rig.baseArgs(), "--json", "--agent", "a1")...)
	initial := p.nextResult(5 * time.Second)
	if !initial.Reachable || resultPhase(t, initial) != "testing" {
		t.Fatalf("initial a1 = %+v", initial)
	}
	old := rig.endpoints["a1"]
	restarted := old.restart()
	rig.endpoints["a1"] = restarted

	resumed := p.waitResult(8*time.Second, func(res agentResult) bool {
		return res.AgentID == "a1" && res.Reachable && res.Level != nil && *res.Level == 2 && resultPhase(t, res) == "testing"
	})
	if restarted.notFound.Load() == 0 {
		t.Fatalf("restarted endpoint saw no 404 for the old session (resumed=%+v)", resumed)
	}
	step, total := int64(3), int64(5)
	start := time.Now()
	restarted.store.SetProgress(endpoint.Progress{
		Phase: "watch-restarted", Step: &step, StepsTotal: &total,
	})
	updated := p.waitResult(3*time.Second, func(res agentResult) bool {
		return res.AgentID == "a1" && res.Reachable && resultPhase(t, res) == "watch-restarted"
	})
	if time.Since(start) >= 3*time.Second {
		t.Fatalf("update after restart took too long: %v", time.Since(start))
	}
	if updated.Level == nil || *updated.Level != 2 {
		t.Fatalf("level after restart = %v, want 2", updated.Level)
	}
	p.interruptAndExpect0()
}

func TestWatchLiveDowngradeRefreshesLevel(t *testing.T) {
	bin := buildFleetview(t)
	rig := startFleetRig(t, nil, nil)
	p := startWatch(t, bin, append(rig.baseArgs(), "--json", "--agent", "b1")...)
	initial := p.nextResult(5 * time.Second)
	if !initial.Reachable || initial.Level == nil || *initial.Level != 3 {
		t.Fatalf("initial b1 = %+v, want level 3", initial)
	}
	updated := rig.baseSpec
	updated.seq = 2
	updated.issuedAt = rig.baseSpec.issuedAt.Add(time.Minute)
	updated.credentials = append([]roster.Credential(nil), rig.baseSpec.credentials...)
	for i := range updated.credentials {
		if updated.credentials[i].ID == "cred-operate-b1" {
			updated.credentials[i].Scope = "read"
		}
	}
	rr := updated.roster(t)
	data, err := roster.CanonicalRosterBytes(rr)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rig.rosterPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rig.endpoints["b1"].reloadRoster(); err != nil {
		t.Fatalf("reload E2 roster: %v", err)
	}
	step, total := int64(5), int64(10)
	rig.endpoints["b1"].store.SetProgress(endpoint.Progress{
		Phase: "downgraded", Step: &step, StepsTotal: &total,
	})
	downgraded := p.waitResult(5*time.Second, func(res agentResult) bool {
		return res.AgentID == "b1" && res.Reachable && resultPhase(t, res) == "downgraded"
	})
	if downgraded.Level == nil || *downgraded.Level != 2 {
		t.Fatalf("downgraded level = %v, want 2", downgraded.Level)
	}
	p.interruptAndExpect0()
}

func TestWatchSignalDeletesSessionsAndExitsZero(t *testing.T) {
	bin := buildFleetview(t)
	rig := startFleetRig(t, nil, nil)
	p := startWatch(t, bin, append(rig.baseArgs(), "--json")...)
	initial := collectInitialWatch(t, p, 2)
	for _, id := range []string{"a1", "b1"} {
		if !initial[id].Reachable {
			t.Fatalf("initial %s = %+v", id, initial[id])
		}
	}
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("sending interrupt: %v", err)
	}
	code, ok := p.waitExit(5 * time.Second)
	if !ok {
		t.Fatalf("watch process did not exit after interrupt (stderr=%s)", p.stderr.String())
	}
	if code != 0 {
		t.Fatalf("watch exit after interrupt = %d, want 0 (stderr=%s)", code, p.stderr.String())
	}
	for name, ep := range rig.endpoints {
		seen := ep.seenSessions()
		deleted := ep.deletedSessions()
		if len(seen) == 0 {
			t.Fatalf("endpoint %s saw no session ids", name)
		}
		for sid := range seen {
			if deleted[sid] == 0 {
				t.Fatalf("endpoint %s session %q was not deleted (deleted=%v seen=%v)", name, sid, deleted, seen)
			}
		}
	}
}
