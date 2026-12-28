package policy

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

// Binding holds the non-secret facts captured when the subscribing request
// was authenticated. It is the input to Reauthorize.
type Binding struct {
	Backend   string   // "roster" | "static" | "local"
	Principal string   // node id or token name
	Cred      string   // roster credential id, "" if none
	Key       string   // roster node public key that authenticated the request
	TokenHash [32]byte // static backend only; already stored in the token file
}

// Reauthorizer re-runs every authorization check that does not depend on the
// bytes of one particular request. Per-request freshness checks (signature,
// timestamp, nonce, body digest) are intentionally not re-run.
type Reauthorizer interface {
	Reauthorize(ctx context.Context, b Binding, agentID string, now time.Time) (Principal, Decision, error)
}

// PolicyChanges exposes a generation counter and a channel that closes when a
// policy change can affect a decision.
type PolicyChanges interface {
	Changes() (gen uint64, wait <-chan struct{})
}

// BindingProvider lets the transport capture the binding of an authenticated
// principal for a subscription.
type BindingProvider interface {
	BindingFor(p Principal) (Binding, bool)
}

// BindingFor returns the roster binding attached to an authenticated
// principal.
func (p *RosterProvider) BindingFor(principal Principal) (Binding, bool) {
	if p == nil || principal.rosterBinding == nil {
		return Binding{}, false
	}
	b := principal.rosterBinding
	return Binding{
		Backend:   "roster",
		Principal: b.node,
		Cred:      b.cred,
		Key:       b.key,
	}, true
}

// BindingFor returns the static-token binding attached to an authenticated
// principal.
func (p *StaticTokens) BindingFor(principal Principal) (Binding, bool) {
	if p == nil || !principal.bound {
		return Binding{}, false
	}
	return Binding{
		Backend:   "static",
		Principal: principal.ID,
		TokenHash: principal.boundHash,
	}, true
}

// LocalReauthorizer implements Reauthorizer and PolicyChanges for the fixed
// local stdio principal. It has no deadline and never changes.
type LocalReauthorizer struct {
	Principal Principal
	Decision  Decision
	frozen    chan struct{}
}

// NewLocalReauthorizer returns a fixed local re-authorizer. The decision is
// passed through the endpoint invariants at construction time.
func NewLocalReauthorizer(principal Principal, decision Decision) *LocalReauthorizer {
	return &LocalReauthorizer{
		Principal: principal,
		Decision:  EnforceInvariants(principal, decision, nil),
		frozen:    make(chan struct{}),
	}
}

// Reauthorize returns the fixed local decision.
func (l *LocalReauthorizer) Reauthorize(ctx context.Context, b Binding, agentID string, now time.Time) (Principal, Decision, error) {
	_ = ctx
	_ = b
	_ = agentID
	_ = now
	return l.Principal, l.Decision, nil
}

// BindingFor returns the local binding for the fixed principal.
func (l *LocalReauthorizer) BindingFor(p Principal) (Binding, bool) {
	if l == nil || p.ID != l.Principal.ID {
		return Binding{}, false
	}
	return Binding{Backend: "local", Principal: p.ID}, true
}

// Changes implements PolicyChanges. The local backend has no policy changes;
// wait is a channel that never closes.
func (l *LocalReauthorizer) Changes() (uint64, <-chan struct{}) {
	if l.frozen == nil {
		l.frozen = make(chan struct{})
	}
	return 1, l.frozen
}

// Reauthorize re-runs the roster steps that do not depend on request bytes:
// roster state, audience consistency, node/key revocation, credential checks
// and effective level. It uses the current roster snapshot and now, and reuses
// evaluateCredential and EnforceInvariants from the request path.
func (p *RosterProvider) Reauthorize(ctx context.Context, b Binding, agentID string, now time.Time) (Principal, Decision, error) {
	_ = ctx
	fail := func(aerr *authError) (Principal, Decision, error) {
		return Principal{}, Decision{Level: LevelNone, Reason: aerr.code}, aerr
	}
	if b.Backend != "" && b.Backend != "roster" {
		return Principal{}, Decision{Level: LevelNone, Reason: "binding backend mismatch"}, ErrUnauthenticated
	}
	if now.IsZero() {
		now = p.now()
	} else {
		now = now.UTC()
	}
	snap, aerr := p.validSnapshotAt(now)
	if aerr != nil {
		return fail(aerr)
	}
	if agentID != p.cfg.AgentID {
		return fail(p.makeAuthError("bad_audience", 401, 0, "agent id does not match configured endpoint"))
	}
	if _, aerr := p.expectedAudienceFromSnapshot(snap); aerr != nil {
		return fail(aerr)
	}
	if b.Principal == "" {
		return fail(p.makeAuthError("unknown_node", 401, 0, "node id is missing"))
	}
	node, ok := snap.NodeByID(b.Principal)
	if !ok {
		return fail(p.makeAuthError("unknown_node", 401, 0, "node is not in the roster"))
	}
	if b.Key == "" {
		return fail(p.makeAuthError("malformed_auth", 401, 0, "recorded node key is missing"))
	}
	if _, revoked := snap.RevokedKey(b.Key); revoked {
		return fail(p.makeAuthError("revoked_key", 401, 0, "recorded node key is revoked"))
	}
	if b.Key != node.Key {
		return fail(p.makeAuthError("bad_signature", 401, 0, "recorded node key is not the current node key"))
	}
	if _, revoked := snap.RevokedKey(node.Key); revoked {
		return fail(p.makeAuthError("revoked_key", 401, 0, "node key is revoked"))
	}
	hasCred := b.Cred != ""
	credEval, aerr := p.evaluateCredential(snap, b.Principal, b.Cred, hasCred, agentID, now)
	if aerr != nil {
		return fail(aerr)
	}
	baseline := LevelNone
	for _, role := range node.Roles {
		if lvl, ok := p.roleBase[role]; ok && lvl > baseline {
			baseline = lvl
		}
	}
	effective := baseline
	if credEval.level > effective {
		effective = credEval.level
	}
	reason := "roster role baseline"
	if credEval.level > baseline {
		reason = "roster credential"
	} else if credEval.level > LevelNone && credEval.level == baseline {
		reason = "roster credential and role baseline"
	}
	if effective == LevelNone {
		reason = "roster grants level 0"
	}
	var credEnd time.Time
	if hasCred {
		if c, ok := snap.CredentialByID(b.Cred); ok {
			credEnd = c.NotAfter.Add(p.skew)
		}
	}
	principal := Principal{
		ID:       node.ID,
		Holder:   credEval.holder,
		NotAfter: credEnd,
	}
	until := p.rosterDeadline(snap, credEnd)
	d := Decision{Level: effective, Until: until, Reason: reason}
	if d.Level == LevelHolder && !principal.Holder {
		d.Level = LevelRuntime
		d.Reason = "holder required for level 4"
	}
	d = EnforceInvariants(principal, d, p.logger)
	return principal, d, nil
}

// rosterDeadline is the earliest wall-clock instant at which the roster or
// credential validity window can change a decision, including the skew
// window from spec 3.8 step 5 and 4.8 step 11.4. It is shared by Authorize,
// Authenticate-derived deadlines and Reauthorize.
func (p *RosterProvider) rosterDeadline(snap *roster.Snapshot, credentialEnd time.Time) time.Time {
	deadline := snap.NotAfter().Add(p.skew)
	if !credentialEnd.IsZero() && credentialEnd.Before(deadline) {
		deadline = credentialEnd
	}
	return deadline
}

// Reauthorize looks up the static-token entry by TokenHash in the current
// table and applies not_before, not_after, agents and holder_for. An entry
// that has been deleted gives level 0.
func (p *StaticTokens) Reauthorize(ctx context.Context, b Binding, agentID string, now time.Time) (Principal, Decision, error) {
	_ = ctx
	if b.Backend != "" && b.Backend != "static" {
		return Principal{}, Decision{Level: LevelNone, Reason: "binding backend mismatch"}, ErrUnauthenticated
	}
	if err := p.ensureFresh(); err != nil {
		return Principal{}, Decision{Level: LevelNone, Reason: "token source unavailable"}, err
	}
	if now.IsZero() {
		now = p.now()
	} else {
		now = now.UTC()
	}
	var match parsedEntry
	found := false
	p.mu.Lock()
	for i := range p.entries {
		e := &p.entries[i]
		if subtle.ConstantTimeCompare(e.hash[:], b.TokenHash[:]) == 1 {
			if b.Principal != "" && e.entry.Name != b.Principal {
				continue
			}
			match = *e
			found = true
			break
		}
	}
	p.mu.Unlock()
	if !found {
		return Principal{ID: b.Principal}, Decision{Level: LevelNone, Reason: "token entry revoked or unknown"}, nil
	}
	holder := holderForAgent(match.entry.HolderFor, agentID)
	principal, d := p.evaluateStaticEntry(match, b.Principal, holder, agentID, now)
	return principal, d, nil
}
