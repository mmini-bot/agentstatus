package supervisor

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/roster"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func TestM7Round9FailedRegistrationPreservesHistory(t *testing.T) {
	const agentID = "agent-m7-round9-failed-history"
	fx := m7NewRosterFixture(t, []string{"agent-other"})
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child := startSleepChild(t)
	start, _ := adapter.ProcessStartTime(child.Process.Pid)
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
		Retention: serve.Duration(time.Hour),
	})
	if resp.OK || resp.Reason != "roster_agent_not_owned" {
		t.Fatalf("ownership-failed registration = %+v, want roster_agent_not_owned", resp)
	}
	if _, ok := s.Index()[agentID]; ok {
		t.Fatal("failed registration left an index entry")
	}
	layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
	historyBase := serve.RosterStateFile(s.opts.RuntimeDir, agentID)
	if got := m7AcceptedSeq(t, historyBase+".state"); got != 1 {
		t.Fatalf("persisted accepted roster seq after failed registration = %d, want 1", got)
	}
	if !m7RosterHistoryOnly(layout) {
		entries, _ := os.ReadDir(layout.AgentDir)
		t.Fatalf("failed registration left non-history entries: %v", entries)
	}
	for _, path := range []string{layout.ConfigFile, layout.RegistrationFile} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("failed registration left runtime file %s: %v", path, err)
		}
	}
}

func TestM7Round9DuplicateRegistrationPreservesLiveHistory(t *testing.T) {
	const agentID = "agent-m7-round9-duplicate-history"
	fx := m7NewRosterFixture(t, []string{agentID})
	now := time.Now().UTC().Truncate(time.Second)
	fx.writeRoster(t, 2, now.Add(-23*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		m7Agents([]string{agentID}, "node-a"), nil)
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child := startSleepChild(t)
	start, _ := adapter.ProcessStartTime(child.Process.Pid)
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
		Retention: serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("initial registration: %+v", resp)
	}
	idx := s.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
	forkPath := serve.RosterStateFile(s.opts.RuntimeDir, agentID)
	acceptedPath := forkPath + ".state"
	waitUntil(t, 4*time.Second, "initial accepted roster state", func() bool {
		_, err := os.Stat(acceptedPath)
		return err == nil
	})
	if got := m7AcceptedSeq(t, acceptedPath); got != 2 {
		t.Fatalf("initial accepted roster seq = %d, want 2", got)
	}

	// Trigger a same-seq fork on the live endpoint so both history files exist.
	fx.writeRoster(t, 2, now.Add(-23*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		[]roster.Agent{{ID: agentID, Node: "node-a", Holders: []string{"node-b"}}}, nil)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(fx.rosterPath, future, future)
	tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	httpResp, err := client.Get(resp.URL)
	if err != nil {
		t.Fatalf("request to trigger roster fork: %v", err)
	}
	_, _ = io.Copy(io.Discard, httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("fork candidate request status = %d, want 401", httpResp.StatusCode)
	}
	waitUntil(t, 4*time.Second, "live endpoint fork state", func() bool {
		_, err := os.Stat(forkPath)
		return err == nil
	})
	acceptedBefore, err := os.ReadFile(acceptedPath)
	if err != nil {
		t.Fatal(err)
	}
	forkBefore, err := os.ReadFile(forkPath)
	if err != nil {
		t.Fatal(err)
	}
	checkHistory := func(stage string) {
		t.Helper()
		accepted, err := os.ReadFile(acceptedPath)
		if err != nil {
			t.Fatalf("%s: accepted history missing: %v", stage, err)
		}
		if string(accepted) != string(acceptedBefore) {
			t.Fatalf("%s: accepted history changed from %q to %q", stage, acceptedBefore, accepted)
		}
		fork, err := os.ReadFile(forkPath)
		if err != nil {
			t.Fatalf("%s: fork history missing: %v", stage, err)
		}
		if string(fork) != string(forkBefore) {
			t.Fatalf("%s: fork history changed from %q to %q", stage, forkBefore, fork)
		}
	}

	// A higher sequence roster would clear the fork and overwrite accepted
	// state if a duplicate registration ran ownership verification.
	fx.writeRoster(t, 3, now.Add(-22*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		m7Agents([]string{agentID}, "node-a"), nil)
	future = time.Now().Add(4 * time.Second)
	_ = os.Chtimes(fx.rosterPath, future, future)
	child2 := startSleepChild(t)
	start2, _ := adapter.ProcessStartTime(child2.Process.Pid)
	dupReq := RegisterRequest{
		AgentID: agentID, AgentPID: child2.Process.Pid, AgentStart: start2,
		Retention: serve.Duration(time.Hour),
	}
	dup := registerRequest(t, controlPath, dupReq)
	if dup.OK || dup.Reason != "agent already registered" {
		t.Fatalf("duplicate registration = %+v, want agent already registered", dup)
	}
	checkHistory("duplicate registration")

	// Concurrent duplicates while yet another roster is available must all be
	// rejected without touching the live endpoint history.
	fx.writeRoster(t, 4, now.Add(-21*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		m7Agents([]string{agentID}, "node-a"), nil)
	future = time.Now().Add(6 * time.Second)
	_ = os.Chtimes(fx.rosterPath, future, future)
	const workers = 8
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan RegisterResponse, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, err := Client(ctx, controlPath, dupReq)
			if err != nil {
				results <- RegisterResponse{Reason: err.Error()}
				return
			}
			results <- r
		}()
	}
	close(startCh)
	wg.Wait()
	close(results)
	for r := range results {
		if r.OK || r.Reason != "agent already registered" {
			t.Fatalf("concurrent duplicate registration = %+v, want agent already registered", r)
		}
	}
	checkHistory("concurrent duplicate registration")
	if e, ok := s.Index()[agentID]; !ok || e.PID != idx.PID {
		t.Fatalf("live endpoint index entry changed: got %+v want PID %d", e, idx.PID)
	}
	if entries, err := os.ReadDir(layout.AgentDir); err != nil || len(entries) == 0 {
		t.Fatalf("live endpoint runtime directory damaged: entries=%v err=%v", entries, err)
	}
}

func TestM7Round9ConcurrentRegistrationPreservesWinnerHistory(t *testing.T) {
	const agentID = "agent-m7-round9-concurrent-winner"
	fx := m7NewRosterFixture(t, []string{agentID})
	now := time.Now().UTC().Truncate(time.Second)
	fx.writeRoster(t, 1, now.Add(-24*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		m7Agents([]string{agentID}, "node-a"), nil)
	seq1, err := os.ReadFile(fx.rosterPath)
	if err != nil {
		t.Fatal(err)
	}
	fx.writeRoster(t, 2, now.Add(-23*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
		m7Agents([]string{agentID}, "node-a"), nil)
	seq2, err := os.ReadFile(fx.rosterPath)
	if err != nil {
		t.Fatal(err)
	}
	rosterDir := t.TempDir()
	path1 := filepath.Join(rosterDir, "roster-seq1.json")
	path2 := filepath.Join(rosterDir, "roster-seq2.json")
	if err := os.WriteFile(path1, seq1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path2, seq2, 0o600); err != nil {
		t.Fatal(err)
	}
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child1 := startSleepChild(t)
	start1, _ := adapter.ProcessStartTime(child1.Process.Pid)
	child2 := startSleepChild(t)
	start2, _ := adapter.ProcessStartTime(child2.Process.Pid)
	reqs := []RegisterRequest{
		{
			AgentID: agentID, AgentPID: child1.Process.Pid, AgentStart: start1,
			RosterFile: path1, Retention: serve.Duration(time.Hour),
		},
		{
			AgentID: agentID, AgentPID: child2.Process.Pid, AgentStart: start2,
			RosterFile: path2, Retention: serve.Duration(time.Hour),
		},
	}
	startCh := make(chan struct{})
	results := make([]RegisterResponse, len(reqs))
	errs := make([]error, len(reqs))
	var wg sync.WaitGroup
	for i := range reqs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-startCh
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			results[i], errs[i] = Client(ctx, controlPath, reqs[i])
		}(i)
	}
	close(startCh)
	wg.Wait()
	winner := -1
	for i, r := range results {
		if errs[i] != nil {
			t.Fatalf("concurrent registration %d: %v", i, errs[i])
		}
		if r.OK {
			if winner != -1 {
				t.Fatalf("multiple concurrent registrations succeeded: %+v", results)
			}
			winner = i
			continue
		}
		if r.Reason != "agent already registered" {
			t.Fatalf("losing concurrent registration %d = %+v, want agent already registered", i, r)
		}
	}
	if winner == -1 {
		t.Fatalf("no concurrent registration succeeded: %+v", results)
	}
	idx := s.Index()[agentID]
	if idx.PID == 0 {
		t.Fatalf("winning registration not running: %+v", idx)
	}
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	historyBase := serve.RosterStateFile(s.opts.RuntimeDir, agentID)
	acceptedPath := historyBase + ".state"
	waitUntil(t, 4*time.Second, "winner accepted roster state", func() bool {
		_, err := os.Stat(acceptedPath)
		return err == nil
	})
	wantSeq := int64(winner + 1)
	if got := m7AcceptedSeq(t, acceptedPath); got != wantSeq {
		t.Fatalf("accepted roster seq = %d after winner %d, want %d", got, winner, wantSeq)
	}
	if _, err := os.Stat(historyBase); !os.IsNotExist(err) {
		t.Fatalf("concurrent registration left the winner with fork state: %v", err)
	}
}
