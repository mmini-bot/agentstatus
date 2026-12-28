package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
	"github.com/mmini-bot/agentstatus/rosterauth"
)

func testSnapshot(t *testing.T, spec rosterSpec) *roster.Snapshot {
	t.Helper()
	r := spec.roster(t)
	data, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := roster.SnapshotFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func unitSpec(t *testing.T) rosterSpec {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return rosterSpec{
		seq: 1, coord: testKey(t, "coord"), nodeA: testKey(t, "node-a"),
		nodeB: testKey(t, "node-b"), nodeC: testKey(t, "node-c"),
		listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
		pinA: strings.Repeat("a", 64), pinB: strings.Repeat("b", 64),
		notBefore: now.Add(-time.Hour), issuedAt: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
	}
}

func TestCredentialSelectionRankingHolderAndTies(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-time.Hour)
	spec := unitSpec(t)
	spec.credentials = []roster.Credential{
		{ID: "cred-read", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(20 * time.Hour)},
		{ID: "cred-operate", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(5 * time.Hour)},
		{ID: "cred-z-late", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(30 * time.Hour)},
		{ID: "cred-a-early", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(10 * time.Hour)},
		{ID: "cred-b-same", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(30 * time.Hour)},
		{ID: "cred-expired", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(-2 * time.Minute)},
		{ID: "cred-future", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: now.Add(2 * time.Minute), NotAfter: now.Add(time.Hour)},
		{ID: "cred-unknown-scope", Node: "node-c", Scope: "mystery", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(3 * time.Hour)},
		{ID: "cred-other-node", Node: "node-b", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(4 * time.Hour)},
	}
	snap := testSnapshot(t, spec)
	table := map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}

	got := selectCredential(snap, "node-c", "a1", table, false, now, 60*time.Second, "auto")
	// cred-z-late and cred-b-same tie at rank 3 and the latest not_after;
	// the lexically smaller id wins.
	if got != "cred-b-same" {
		t.Fatalf("auto credential = %q, want cred-b-same", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, false, now, 60*time.Second, "none"); got != "" {
		t.Fatalf("none credential = %q, want empty", got)
	}
	if got := selectCredential(snap, "node-c", "a1", table, false, now, 60*time.Second, "cred-missing"); got != "" {
		t.Fatalf("missing explicit credential = %q, want empty", got)
	}

	explicitSpec := unitSpec(t)
	explicitSpec.credentials = []roster.Credential{
		{ID: "cred-explicit-a1", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(2 * time.Hour)},
		{ID: "cred-explicit-b1", Node: "node-c", Scope: "read", Agents: []string{"b1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(2 * time.Hour)},
		{ID: "cred-explicit-other-node", Node: "node-b", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: nb, NotAfter: now.Add(2 * time.Hour)},
	}
	explicitSnap := testSnapshot(t, explicitSpec)
	if got := selectCredential(explicitSnap, "node-c", "a1", table, false, now, 60*time.Second, "cred-explicit-a1"); got != "cred-explicit-a1" {
		t.Fatalf("covered explicit credential = %q, want cred-explicit-a1", got)
	}
	if got := selectCredential(explicitSnap, "node-c", "a1", table, false, now, 60*time.Second, "cred-explicit-b1"); got != "" {
		t.Fatalf("uncovered explicit credential = %q, want empty", got)
	}
	if got := selectCredential(explicitSnap, "node-c", "a1", table, false, now, 60*time.Second, "cred-explicit-other-node"); got != "" {
		t.Fatalf("foreign explicit credential = %q, want empty", got)
	}

	// Holder rule: a level-4 credential is eligible only when holder_for
	// names the agent and the node is in the agent's holders list.
	holderSpec := unitSpec(t)
	specNow := time.Now().UTC().Truncate(time.Second)
	holderSpec.agentHolders = []string{"node-c"}
	holderSpec.credentials = []roster.Credential{
		{ID: "cred-a-hold", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{"a1"}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(2 * time.Hour)},
		{ID: "cred-b-operate", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(24 * time.Hour)},
	}
	holderSnap := testSnapshot(t, holderSpec)
	if got := selectCredential(holderSnap, "node-c", "a1", table, true, specNow, 60*time.Second, "auto"); got != "cred-a-hold" {
		t.Fatalf("holder credential with include-sensitive = %q, want cred-a-hold", got)
	}
	if got := selectCredential(holderSnap, "node-c", "a1", table, false, specNow, 60*time.Second, "auto"); got != "cred-b-operate" {
		t.Fatalf("holder credential without include-sensitive = %q, want cred-b-operate", got)
	}

	// A level-4 credential with empty holder_for is skipped even when the
	// node is a named holder.
	noHolderForSpec := holderSpec
	noHolderForSpec.credentials = []roster.Credential{
		{ID: "cred-a-hold", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(2 * time.Hour)},
	}
	noHolderForSnap := testSnapshot(t, noHolderForSpec)
	if got := selectCredential(noHolderForSnap, "node-c", "a1", table, true, specNow, 60*time.Second, "auto"); got != "" {
		t.Fatalf("holder_for-less credential = %q, want empty", got)
	}

	// A level-4 credential with empty holder_for is skipped when the node is
	// not a holder, leaving the lower-level credential.
	nonHolderSpec := unitSpec(t)
	nonHolderSpec.credentials = []roster.Credential{
		{ID: "cred-a-hold", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(2 * time.Hour)},
		{ID: "cred-b-operate", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(24 * time.Hour)},
	}
	nonHolderSnap := testSnapshot(t, nonHolderSpec)
	if got := selectCredential(nonHolderSnap, "node-c", "a1", table, true, specNow, 60*time.Second, "auto"); got != "cred-b-operate" {
		t.Fatalf("non-holder credential = %q, want cred-b-operate", got)
	}

	// Skew boundary: a credential ending exactly at now-skew is expired.
	skewSpec := unitSpec(t)
	skewSpec.credentials = []roster.Credential{
		{ID: "cred-edge", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: specNow.Add(-time.Hour), NotAfter: specNow.Add(-60 * time.Second)},
	}
	skewSnap := testSnapshot(t, skewSpec)
	if got := selectCredential(skewSnap, "node-c", "a1", table, false, specNow, 60*time.Second, "auto"); got != "" {
		t.Fatalf("credential at skew boundary = %q, want empty", got)
	}
}

func TestAudienceDerivationWithAddressOverride(t *testing.T) {
	snap := testSnapshot(t, unitSpec(t))
	opts := &options{nodeID: "node-c"}
	overrides := map[string]string{"a1": "127.0.0.1:9443"}
	selected, err := selectAgents(snap, opts, overrides)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 2 {
		t.Fatalf("selected = %d, want 2", len(selected))
	}
	var a1, b1 selectedAgent
	for _, sa := range selected {
		switch sa.agentID {
		case "a1":
			a1 = sa
		case "b1":
			b1 = sa
		}
	}
	if a1.address != "127.0.0.1:9443" {
		t.Fatalf("a1 address = %q, want override", a1.address)
	}
	if a1.audience != "a1@node-a.example.net" || a1.listenHost != "node-a.example.net" {
		t.Fatalf("a1 audience = %q, listenHost=%q; audience must always use roster listen host", a1.audience, a1.listenHost)
	}
	if a1.pins[0] != strings.Repeat("a", 64) {
		t.Fatalf("a1 pins = %v", a1.pins)
	}
	if b1.address != "node-b.example.net:8443" || b1.audience != "b1@node-b.example.net" {
		t.Fatalf("b1 selection = %+v", b1)
	}

	// Agent and owner filters intersect; unknown agent gives an empty selection.
	opts.agentIDs = []string{"a1"}
	selected, err = selectAgents(snap, opts, nil)
	if err != nil || len(selected) != 1 || selected[0].agentID != "a1" {
		t.Fatalf("agent filter = %+v, %v", selected, err)
	}
	opts.owners = nil
	opts.agentIDs = []string{"missing"}
	selected, err = selectAgents(snap, opts, nil)
	if err != nil || len(selected) != 0 {
		t.Fatalf("missing agent selection = %+v, %v", selected, err)
	}
}

func TestPrepareStatusSensitiveStripping(t *testing.T) {
	raw := []byte(`{"agent_id":"a1","availability":{"effective":"busy","since":"2026-12-27T10:02:03Z"},"level":"holder","schema":1,"sensitive":{"conversation_summary":"secret marker"},"withheld":["sensitive.work_items"]}`)
	stripped, view, err := prepareStatus(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stripped), `"sensitive"`) || strings.Contains(string(stripped), "secret marker") {
		t.Fatalf("sensitive block kept by default: %s", stripped)
	}
	if !strings.Contains(string(stripped), `"withheld":["sensitive.work_items"]`) {
		t.Fatalf("withheld missing from stripped status: %s", stripped)
	}
	if view.state() != "busy" {
		t.Fatalf("view state = %q", view.state())
	}
	kept, _, err := prepareStatus(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(kept), "secret marker") {
		t.Fatalf("sensitive missing with include flag: %s", kept)
	}
}

func TestTableAndJSONGoldens(t *testing.T) {
	rawBuild := []byte(`{"agent_id":"agent-build","availability":{"effective":"busy","hang_suspected":false,"heartbeat_age_ms":1800,"process":"running","since":"2026-12-27T10:02:03Z"},"level":"progress","progress":{"last_progress_age_ms":1200,"phase":"testing","step":14,"steps_total":20},"schema":1,"sensitive":{"conversation_summary":"secret"},"withheld":["sensitive.conversation_summary"]}`)
	statusBuild, viewBuild, err := prepareStatus(rawBuild, false)
	if err != nil {
		t.Fatal(err)
	}
	rawDocs := []byte(`{"agent_id":"agent-docs","availability":{"effective":"available","process":"running","since":"2026-12-27T08:15:40Z"},"level":"presence","schema":1,"withheld":["sensitive.conversation_summary"]}`)
	statusDocs, viewDocs, err := prepareStatus(rawDocs, false)
	if err != nil {
		t.Fatal(err)
	}
	lvl2, lvl1, lvl0 := 2, 1, 0
	credRead := "cred-read-1"
	credObserve := "cred-observe-1"
	credExpired := "cred-expired"
	expRead := "2027-01-24T09:00:00Z"
	expObserve := "2027-01-24T09:00:00Z"
	errExpired := "auth:credential_expired"
	errUnreachable := "unreachable"
	results := []agentResult{
		{
			AgentID: "agent-build", Node: "node-a", Address: "node-a.example.net:8443",
			Audience: "agent-build@node-a.example.net", Reachable: true,
			Level: &lvl2, Credential: &credRead, CredentialNotAfter: &expRead,
			Status: statusBuild, state: viewBuild.state(), view: viewBuild,
		},
		{
			AgentID: "agent-docs", Node: "node-a", Address: "node-a.example.net:8443",
			Audience: "agent-docs@node-a.example.net", Reachable: true,
			Level: &lvl1, Credential: &credObserve, CredentialNotAfter: &expObserve,
			Status: statusDocs, state: viewDocs.state(), view: viewDocs,
		},
		{
			AgentID: "agent-ci", Node: "node-c", Address: "node-c.example.net:8443",
			Audience: "agent-ci@node-c.example.net", Reachable: false,
			Error: &errExpired, Level: &lvl0, Credential: &credExpired, state: "unknown",
		},
		{
			AgentID: "agent-old", Node: "node-d", Address: "node-d.example.net:8443",
			Audience: "agent-old@node-d.example.net", Reachable: false,
			Error: &errUnreachable, state: "unknown",
		},
	}

	checkGolden(t, "golden_table.txt", func(w *strings.Builder) error {
		writeText(w, results)
		return nil
	})

	checkGolden(t, "golden_results.json", func(w *strings.Builder) error {
		return writeJSON(w, results)
	})
}

func checkGolden(t *testing.T, name string, render func(*strings.Builder) error) {
	t.Helper()
	var b strings.Builder
	if err := render(&b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading golden %s: %v (run with UPDATE_GOLDEN=1 to generate)", name, err)
	}
	if got != string(want) {
		t.Fatalf("golden %s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestClassifyErrorMappings(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"auth", &authRefusal{Code: "revoked_credential", Status: 401}, "auth:revoked_credential"},
		{"deadline", context.DeadlineExceeded, "timeout"},
		{"pin mismatch", errors.New("x: " + rosterauth.ErrPinMismatch.Error()), "tls_pin_mismatch"},
		{"tls error", errors.New(`Get "https://x": tls: failed to verify certificate`), "tls_error"},
		{"unreachable", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, "unreachable"},
		{"protocol", &protocolError{msg: "bad"}, "protocol_error"},
	}
	for _, tc := range cases {
		if tc.name == "pin mismatch" {
			tc.err = errors.Join(errors.New("request failed"), rosterauth.ErrPinMismatch)
		}
		if got := classifyError(tc.err); got != tc.want {
			t.Errorf("%s: classifyError = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := classifyError(rosterauth.ErrPinMismatch); got != "tls_pin_mismatch" {
		t.Errorf("direct pin mismatch = %q", got)
	}
	if got := classifyError(&x509.UnknownAuthorityError{}); got != "tls_error" {
		t.Errorf("x509 error = %q, want tls_error", got)
	}
}

func TestLocalKeyErrors(t *testing.T) {
	dir := t.TempDir()
	priv := testKey(t, "node-c").Private
	path := writeKeyFile(t, dir, "key.key", priv)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyFile(path); err == nil || err.code != "unsafe_key_permissions" {
		t.Fatalf("loadKeyFile mode error = %+v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyFile(path); err != nil {
		t.Fatalf("loadKeyFile 0600: %v", err)
	}
	snap := testSnapshot(t, unitSpec(t))
	if err := checkNodeKey(snap, "node-c", priv); err != nil {
		t.Fatalf("matching node key refused: %v", err)
	}
	if err := checkNodeKey(snap, "node-a", priv); err == nil || err.code != "node_key_mismatch" {
		t.Fatalf("mismatch error = %+v", err)
	}
	if err := checkNodeKey(snap, "node-missing", priv); err == nil || err.code != "node_key_mismatch" {
		t.Fatalf("missing node error = %+v", err)
	}
}

func TestRunUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"--roster", "r", "--key", "k", "--node", "n"},
		{"--roster", "r", "--anchor", "a", "--key", "k", "--node", "n", "--cred", "bad cred"},
		{"--roster", "r", "--anchor", "a", "--key", "k", "--node", "n", "--parallel", "0"},
		{"--roster", "r", "--anchor", "a", "--key", "k", "--node", "n", "--state", "bogus"},
		{"--roster", "r", "--anchor", "a", "--key", "k", "--node", "n", "--watch"},
	}
	for _, args := range cases {
		var out, errOut strings.Builder
		if code := run(args, &out, &errOut, time.Now); code != 2 {
			t.Errorf("run(%v) code = %d, want 2 (stderr=%q)", args, code, errOut.String())
		}
	}
	// Ensure a JSON config helper round trip is exercised for scope tables.
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.json")
	if err := os.WriteFile(path, []byte(`{"scope_table":{"custom":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	table, err := loadScopeTable(path)
	if err != nil || table["custom"] != 3 {
		t.Fatalf("loadScopeTable = %v, %v", table, err)
	}
	if _, err := loadScopeTable(filepath.Join(dir, "missing.json")); err == nil || err.code != "io_error" {
		t.Fatalf("missing scope table error = %+v", err)
	}
}

func TestPrevChainAndAddrFileHelpers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	nodeC := testKey(t, "node-c")
	base := rosterSpec{
		seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
		listenA: "node-a.example.net:8443", listenB: "node-b.example.net:8443",
		pinA: strings.Repeat("a", 64), pinB: strings.Repeat("b", 64),
		notBefore: now.Add(-time.Hour), issuedAt: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
		credentials: []roster.Credential{
			{ID: "cred-read-a1", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
		},
	}
	prevPath, anchorPath, _ := writeRosterFiles(t, dir, "seq1", base)
	next := base
	next.seq = 2
	next.issuedAt = now.Add(-30 * time.Minute)
	next.credentials = append([]roster.Credential(nil), base.credentials...)
	nextPath, _, _ := writeRosterFiles(t, dir, "seq2", next)
	keyPath := writeKeyFile(t, dir, "node-c.key", nodeC.Private)

	opts := &options{
		rosterPath: nextPath, anchorPath: anchorPath, keyPath: keyPath,
		nodeID: "node-c", skew: 60 * time.Second,
	}
	snap, err := loadVerifiedRoster(opts, now)
	if err != nil {
		t.Fatalf("anchored verification: %v", err)
	}
	if snap.Seq() != 2 {
		t.Fatalf("seq = %d, want 2", snap.Seq())
	}
	chainOpts := &options{
		rosterPath: nextPath, prevPaths: []string{prevPath}, keyPath: keyPath,
		nodeID: "node-c", skew: 60 * time.Second,
	}
	snap, err = loadVerifiedRoster(chainOpts, now)
	if err != nil {
		t.Fatalf("prev chain verification: %v", err)
	}
	if snap.Seq() != 2 {
		t.Fatalf("chain seq = %d, want 2", snap.Seq())
	}
	regressed := &options{
		rosterPath: prevPath, prevPaths: []string{nextPath}, keyPath: keyPath,
		nodeID: "node-c", skew: 60 * time.Second,
	}
	if _, err := loadVerifiedRoster(regressed, now); err == nil || err.code != roster.CodeSeqRegression {
		t.Fatalf("seq regression error = %+v", err)
	}

	addrPath := filepath.Join(dir, "addrs.txt")
	if err := os.WriteFile(addrPath, []byte("# overrides\na1=127.0.0.1:1111\n\nb1=127.0.0.1:2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	overrides, err := loadAddrOverrides(addrPath, map[string]string{"a1": "127.0.0.1:3333"})
	if err != nil {
		t.Fatalf("loadAddrOverrides: %v", err)
	}
	if overrides["a1"] != "127.0.0.1:3333" || overrides["b1"] != "127.0.0.1:2222" {
		t.Fatalf("overrides = %v", overrides)
	}
	if _, _, err := parseAddrOverride("a1=not-an-address"); err == nil {
		t.Fatal("invalid CLI address accepted")
	}
	var out, errOut strings.Builder
	if code := run([]string{"--roster", prevPath, "--anchor", anchorPath, "--key", keyPath, "--node", "node-c", "--addr", "a1=not-an-address"}, &out, &errOut, time.Now); code != 2 {
		t.Fatalf("invalid --addr exit=%d, want 2 (stderr=%q)", code, errOut.String())
	}
	badPath := filepath.Join(dir, "bad-addrs.txt")
	if err := os.WriteFile(badPath, []byte("missing equals\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAddrOverrides(badPath, nil); err == nil || err.code != "invalid_addr_file" {
		t.Fatalf("bad addr file error = %+v", err)
	}
}
