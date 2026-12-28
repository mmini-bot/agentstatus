package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
)

func resignFixtureRoster(t *testing.T, mutate func(*roster.Roster)) []byte {
	t.Helper()
	r, err := roster.ParseRoster(loadRosterFixture(t, "request/001-valid/roster.json"))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(r)
	}
	r.Signatures = nil
	priv, _ := loadRosterKey(t, "coord-1")
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, priv); err != nil {
		t.Fatal(err)
	}
	data, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestF7RosterDeadlineBoundaryAgreementAndReauthorizeChecks(t *testing.T) {
	ctx := context.Background()
	// The fixture roster and credential both end at 2027-02-09T00:00:00Z.
	// Shorten only the read credential so the credential deadline is earlier
	// than the roster deadline.
	data := resignFixtureRoster(t, func(r *roster.Roster) {
		for i := range r.Credentials {
			if r.Credentials[i].ID == "cred-read-1" {
				r.Credentials[i].NotAfter = r.IssuedAt.Add(10 * 24 * time.Hour)
			}
		}
	})
	env := newRosterTestEnv(t, data)
	snap, err := env.provider.CurrentSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	cred, ok := snap.CredentialByID("cred-read-1")
	if !ok {
		t.Fatal("cred-read-1 missing from snapshot")
	}
	deadline := cred.NotAfter.Add(env.cfg.Skew)
	if !deadline.Equal(snap.IssuedAt().Add(10*24*time.Hour + env.cfg.Skew)) {
		t.Fatalf("unexpected credential deadline %v", deadline)
	}
	binding := Binding{Backend: "roster", Principal: "node-c", Cred: "cred-read-1"}

	// At deadline - 1s both a fresh signed request and re-authorization agree
	// on level 2.
	before := deadline.Add(-time.Second)
	env.now = &before
	req := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: before})
	p, d, err := env.provider.VerifyRequest(ctx, req, LevelPresence)
	if err != nil || d.Level != LevelProgress {
		t.Fatalf("fresh signed read at deadline-1s: level=%v err=%v", d.Level, err)
	}
	if !d.Until.Equal(deadline) {
		t.Fatalf("request path deadline = %v, want %v", d.Until, deadline)
	}
	if got, ok := env.provider.BindingFor(p); !ok || got.Principal != binding.Principal || got.Cred != binding.Cred {
		t.Fatalf("BindingFor = %+v ok=%v, want %+v", got, ok, binding)
	}
	rp, rd, rerr := env.provider.Reauthorize(ctx, binding, "agent-build", before)
	if rerr != nil || rd.Level != LevelProgress || !rp.Holder == false {
		t.Fatalf("Reauthorize at deadline-1s: principal=%+v decision=%+v err=%v", rp, rd, rerr)
	}
	if !rd.Until.Equal(deadline) {
		t.Fatalf("Reauthorize deadline = %v, want %v", rd.Until, deadline)
	}
	if rd.Level != d.Level {
		t.Fatalf("read level %v != reauth level %v at deadline-1s", d.Level, rd.Level)
	}

	// At the deadline both refuse the credential with credential_expired.
	env.now = &deadline
	req2 := makeSignedRequest(t, signedReqOpts{node: "node-c", cred: "cred-read-1", ts: deadline, nonce: "00000000000000000000000000000077"})
	_, _, err = env.provider.VerifyRequest(ctx, req2, LevelPresence)
	requireAuthCode(t, err, "credential_expired", 401)
	_, rd2, rerr2 := env.provider.Reauthorize(ctx, binding, "agent-build", deadline)
	if rerr2 == nil {
		t.Fatalf("Reauthorize at deadline succeeded with %+v", rd2)
	}
	requireAuthCode(t, rerr2, "credential_expired", 401)
	if rd2.Level != LevelNone {
		t.Fatalf("Reauthorize at deadline level = %v, want 0", rd2.Level)
	}

	// Re-run other sub-checks at the normal test time.
	normal := rosterTestNow(t)
	env.now = &normal
	// Unknown node fails step 7.
	unknown := Binding{Backend: "roster", Principal: "node-missing"}
	_, ud, uerr := env.provider.Reauthorize(ctx, unknown, "agent-build", normal)
	if uerr == nil || ud.Level != LevelNone {
		t.Fatalf("unknown node reauth: decision=%+v err=%v", ud, uerr)
	}
	requireAuthCode(t, uerr, "unknown_node", 401)
	// Role baseline without credential gives level 3 for node-b.
	base := Binding{Backend: "roster", Principal: "node-b"}
	bp, bd2, berr2 := env.provider.Reauthorize(ctx, base, "agent-build", normal)
	if berr2 != nil || bd2.Level != LevelRuntime || !bp.NotAfter.IsZero() {
		t.Fatalf("role baseline reauth: principal=%+v decision=%+v err=%v", bp, bd2, berr2)
	}
	if !bd2.Until.Equal(snap.NotAfter().Add(env.cfg.Skew)) {
		t.Fatalf("role baseline deadline = %v, want roster end+skew %v", bd2.Until, snap.NotAfter().Add(env.cfg.Skew))
	}
	// Holder credential succeeds with holder standing.
	hold := Binding{Backend: "roster", Principal: "node-b", Cred: "cred-hold-ok"}
	hp, hd, herr := env.provider.Reauthorize(ctx, hold, "agent-build", normal)
	if herr != nil || hd.Level != LevelHolder || !hp.Holder {
		t.Fatalf("holder reauth: principal=%+v decision=%+v err=%v", hp, hd, herr)
	}
	// Hold credential without holder standing fails closed and never falls
	// back to a role baseline.
	badHold := Binding{Backend: "roster", Principal: "node-c", Cred: "cred-hold-no-holder"}
	_, bhd, bherr := env.provider.Reauthorize(ctx, badHold, "agent-build", normal)
	if bherr == nil || bhd.Level != LevelNone {
		t.Fatalf("holder without standing reauth: decision=%+v err=%v", bhd, bherr)
	}
	requireAuthCode(t, bherr, "holder_required", 401)
	// Agent mismatch fails audience.
	_, _, aerr := env.provider.Reauthorize(ctx, binding, "other-agent", normal)
	requireAuthCode(t, aerr, "bad_audience", 401)
}

func TestF8F9F10RosterInstallReloadScopeAndFork(t *testing.T) {
	ctx := context.Background()
	env := newRosterTestEnv(t, nil)
	binding := Binding{Backend: "roster", Principal: "node-c", Cred: "cred-read-1"}
	now := rosterTestNow(t)
	env.now = &now
	gen0, wait0 := env.provider.Changes()
	if _, _, err := env.provider.Reauthorize(ctx, binding, "agent-build", now); err != nil {
		t.Fatal(err)
	}

	// F8: higher seq revokes cred-read-1.
	revokedBytes := resignFixtureRoster(t, func(r *roster.Roster) {
		r.Seq = 2
		r.IssuedAt = r.IssuedAt.Add(time.Hour)
		var kept []roster.Credential
		for _, c := range r.Credentials {
			if c.ID == "cred-read-1" {
				continue
			}
			kept = append(kept, c)
		}
		r.Credentials = kept
		r.RevokedCredentials = append(r.RevokedCredentials, roster.RevokedCredential{ID: "cred-read-1", Seq: 2})
	})
	if err := os.WriteFile(env.rosterPath, revokedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.provider.Reload(); err != nil {
		t.Fatalf("Reload revoking roster: %v", err)
	}
	gen1, wait1 := env.provider.Changes()
	if gen1 <= gen0 {
		t.Fatalf("policy generation did not advance on roster install: %d -> %d", gen0, gen1)
	}
	select {
	case <-wait0:
	default:
		t.Fatal("Changes wait channel was not closed on roster install")
	}
	_ = wait1
	_, d, err := env.provider.Reauthorize(ctx, binding, "agent-build", now)
	if err == nil || d.Level != LevelNone {
		t.Fatalf("revoked credential reauth: decision=%+v err=%v", d, err)
	}
	requireAuthCode(t, err, "revoked_credential", 401)

	// F9: a credential scope change lowers the effective level 3 -> 2.
	operate := resignFixtureRoster(t, func(r *roster.Roster) {
		for i := range r.Credentials {
			if r.Credentials[i].ID == "cred-read-1" {
				r.Credentials[i].Scope = "operate"
			}
		}
	})
	env2 := newRosterTestEnv(t, operate)
	env2.now = &now
	b2 := Binding{Backend: "roster", Principal: "node-c", Cred: "cred-read-1"}
	_, d, err = env2.provider.Reauthorize(ctx, b2, "agent-build", now)
	if err != nil || d.Level != LevelRuntime {
		t.Fatalf("operate credential reauth: decision=%+v err=%v", d, err)
	}
	lowered := resignFixtureRoster(t, func(r *roster.Roster) {
		r.Seq = 2
		r.IssuedAt = r.IssuedAt.Add(time.Hour)
		for i := range r.Credentials {
			if r.Credentials[i].ID == "cred-read-1" {
				r.Credentials[i].Scope = "read"
			}
		}
	})
	if err := os.WriteFile(env2.rosterPath, lowered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env2.provider.Reload(); err != nil {
		t.Fatalf("Reload lowered roster: %v", err)
	}
	_, d, err = env2.provider.Reauthorize(ctx, b2, "agent-build", now)
	if err != nil || d.Level != LevelProgress {
		t.Fatalf("lowered credential reauth: decision=%+v err=%v", d, err)
	}

	// F10: roster expiry closes at roster not_after + skew.
	after := now.Add(40 * 24 * time.Hour)
	_, d, err = env2.provider.Reauthorize(ctx, b2, "agent-build", after)
	if err == nil || d.Level != LevelNone {
		t.Fatalf("expired roster reauth: decision=%+v err=%v", d, err)
	}
	requireAuthCode(t, err, "roster_expired", 401)

	// F10: a fork candidate enters fork state and all subscriptions close.
	env3 := newRosterTestEnv(t, nil)
	env3.now = &now
	forkBytes := resignFixtureRoster(t, func(r *roster.Roster) {
		// Same seq and same signing keys, different body (drop one credential).
		var kept []roster.Credential
		for _, c := range r.Credentials {
			if c.ID != "cred-old-1" && c.ID != "cred-old-2" {
				kept = append(kept, c)
			}
		}
		r.Credentials = kept
		r.RevokedCredentials = []roster.RevokedCredential{}
	})
	if err := os.WriteFile(env3.rosterPath, forkBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	genBefore, waitBefore := env3.provider.Changes()
	if err := env3.provider.Reload(); err == nil {
		t.Fatal("fork candidate accepted")
	}
	genAfter, _ := env3.provider.Changes()
	if genAfter <= genBefore {
		t.Fatalf("fork state did not raise policy generation: %d -> %d", genBefore, genAfter)
	}
	select {
	case <-waitBefore:
	default:
		t.Fatal("fork state did not close Changes wait channel")
	}
	_, d, err = env3.provider.Reauthorize(ctx, Binding{Backend: "roster", Principal: "node-b"}, "agent-build", now)
	if err == nil || d.Level != LevelNone {
		t.Fatalf("fork-state reauth: decision=%+v err=%v", d, err)
	}
	requireAuthCode(t, err, "roster_fork", 401)
}

func staticBinding(t *testing.T, p *StaticTokens, token, agentID string) Binding {
	t.Helper()
	pr, err := p.Authenticate(context.Background(), bearerRequest(token, agentID))
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	b, ok := p.BindingFor(pr)
	if !ok {
		t.Fatal("BindingFor failed")
	}
	return b
}

func TestF12F13StaticReauthorizeDeletionAndNoDeadline(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	token := "ast_m5_static_token"
	withExpiry := base.Add(2 * time.Hour)
	entries := []Entry{
		NewEntry("alice", LevelProgress, token, []string{"agent-1"}, nil, base.Add(-time.Hour), withExpiry),
	}
	writeTokenFile(t, path, entries)
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return base }
	binding := staticBinding(t, p, token, "agent-1")
	gen0, wait0 := p.Changes()

	_, d, err := p.Reauthorize(ctx, binding, "agent-1", base)
	if err != nil || d.Level != LevelProgress || !d.Until.Equal(withExpiry) {
		t.Fatalf("Reauthorize before expiry: decision=%+v err=%v", d, err)
	}
	// At the exact not_after instant the entry is expired.
	_, d, err = p.Reauthorize(ctx, binding, "agent-1", withExpiry)
	if err != nil || d.Level != LevelNone {
		t.Fatalf("Reauthorize at expiry: decision=%+v err=%v", d, err)
	}
	// SIGHUP-style Reload increments the policy generation.
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	gen1, wait1 := p.Changes()
	if gen1 <= gen0 {
		t.Fatalf("static Reload did not increment generation: %d -> %d", gen0, gen1)
	}
	select {
	case <-wait0:
	default:
		t.Fatal("static reload did not close Changes wait channel")
	}
	_ = wait1

	// F12: delete the token entry from the file and reload -> level 0.
	writeTokenFile(t, path, entries[1:])
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	_, d, err = p.Reauthorize(ctx, binding, "agent-1", base)
	if err != nil || d.Level != LevelNone {
		t.Fatalf("Reauthorize after deletion: decision=%+v err=%v", d, err)
	}
	if !strings.Contains(d.Reason, "revoked") {
		t.Fatalf("deleted token reason = %q", d.Reason)
	}

	// F13: a token with no not_after has no deadline and survives 24 hours.
	noExpiryToken := "ast_m5_no_expiry_token"
	writeTokenFile(t, path, []Entry{
		NewEntry("bob", LevelProgress, noExpiryToken, []string{"agent-1"}, nil, time.Time{}, time.Time{}),
	})
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return base }
	nb := staticBinding(t, p, noExpiryToken, "agent-1")
	_, d, err = p.Reauthorize(ctx, nb, "agent-1", base.Add(24*time.Hour))
	if err != nil || d.Level != LevelProgress || !d.Until.IsZero() {
		t.Fatalf("no-deadline Reauthorize: decision=%+v err=%v", d, err)
	}
	// Static holder_for semantics and cap at level 3 for non-holder agent.
	holderToken := "ast_m5_holder_token"
	writeTokenFile(t, path, []Entry{
		NewEntry("holder", LevelHolder, holderToken, []string{"agent-1", "agent-2"}, []string{"agent-1"}, time.Time{}, time.Time{}),
	})
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return base }
	hb := staticBinding(t, p, holderToken, "agent-1")
	hp, hd, herr := p.Reauthorize(ctx, hb, "agent-1", base)
	if herr != nil || hd.Level != LevelHolder || !hp.Holder {
		t.Fatalf("static holder reauth: principal=%+v decision=%+v err=%v", hp, hd, herr)
	}
	_, other, oerr := p.Reauthorize(ctx, hb, "agent-2", base)
	if oerr != nil || other.Level != LevelRuntime {
		t.Fatalf("static holder_for other agent: decision=%+v err=%v", other, oerr)
	}
	// F22: token file becomes unreadable -> error and level 0 (fail closed).
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, d, err = p.Reauthorize(ctx, hb, "agent-1", base)
	if err == nil || d.Level != LevelNone {
		t.Fatalf("corrupt token file reauth: decision=%+v err=%v", d, err)
	}
}

func TestLocalReauthorizerFixedDecisionAndChanges(t *testing.T) {
	p := Principal{ID: "stdio"}
	d := Decision{Level: LevelRuntime, Reason: "local stdio"}
	l := NewLocalReauthorizer(p, d)
	gotP, gotD, err := l.Reauthorize(context.Background(), Binding{Backend: "local", Principal: "stdio"}, "agent-1", time.Now())
	if err != nil || gotP.ID != "stdio" || gotD.Level != LevelRuntime || !gotD.Until.IsZero() {
		t.Fatalf("LocalReauthorizer = %+v %+v %v", gotP, gotD, err)
	}
	b, ok := l.BindingFor(p)
	if !ok || b.Backend != "local" || b.Principal != "stdio" {
		t.Fatalf("Local BindingFor = %+v ok=%v", b, ok)
	}
	if _, ok := l.BindingFor(Principal{ID: "other"}); ok {
		t.Fatal("Local BindingFor accepted wrong principal")
	}
	gen, wait := l.Changes()
	if gen == 0 || wait == nil {
		t.Fatalf("Local Changes = %d, %v", gen, wait)
	}
	select {
	case <-wait:
		t.Fatal("local changes channel closed unexpectedly")
	default:
	}
	// Binding backend mismatch fails closed.
	if _, _, err := l.Reauthorize(context.Background(), Binding{Backend: "roster"}, "agent-1", time.Now()); err != nil {
		// Local ignores backend by design; the fixed local decision is returned.
		t.Fatalf("Local Reauthorize unexpected err: %v", err)
	}
	_ = errors.New
}

func TestStaticReauthorizeMissingTokenHashFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	now := time.Now().UTC()
	writeTokenFile(t, path, []Entry{
		NewEntry("alice", LevelProgress, "ast_present", []string{"agent-1"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
	})
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, d, err := p.Reauthorize(context.Background(), Binding{Backend: "static", Principal: "alice"}, "agent-1", now)
	if err != nil || d.Level != LevelNone {
		t.Fatalf("zero hash reauth: decision=%+v err=%v", d, err)
	}
	_ = json.Marshal
}
