package policy

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestStaticHolderForIsExactAndNeverDefault(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/tokens.json"
	now := time.Now().UTC().Truncate(time.Second)
	entries := []Entry{
		NewEntry("named", LevelHolder, "ast_named_holder", []string{"*"}, []string{"agent-1"}, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("wildcard-holder", LevelHolder, "ast_wildcard_holder", []string{"*"}, []string{"*"}, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("default-not-holder", LevelHolder, "ast_default_not_holder", []string{"*"}, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("case-mismatch", LevelHolder, "ast_case_mismatch", []string{"*"}, []string{"Agent-1"}, now.Add(-time.Hour), now.Add(time.Hour)),
		NewEntry("expired-holder", LevelHolder, "ast_expired_holder", []string{"*"}, []string{"agent-1"}, now.Add(-2*time.Hour), now.Add(-time.Minute)),
	}
	writeTokenFile(t, path, entries)
	p, err := NewStaticTokens(path, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Named holder exact agent ID gets Principal.Holder and level 4.
	principal, err := p.Authenticate(context.Background(), bearerRequest("ast_named_holder", "agent-1"))
	if err != nil {
		t.Fatalf("authenticate named holder: %v", err)
	}
	if !principal.Holder {
		t.Fatal("named holder should have Holder=true")
	}
	d, err := p.Authorize(context.Background(), principal, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelHolder {
		t.Errorf("named holder level = %v, want holder", d.Level)
	}

	// Audience with a different agent ID does not name this token as holder.
	otherAud, err := p.Authenticate(context.Background(), bearerRequest("ast_named_holder", "agent-10"))
	if err != nil {
		t.Fatalf("authenticate other audience: %v", err)
	}
	if otherAud.Holder {
		t.Error("holder_for agent-1 must not match agent-10")
	}
	d, err = p.Authorize(context.Background(), otherAud, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("non-holder level = %v, want runtime (capped at 3)", d.Level)
	}

	// Wildcard is not a holder for any concrete agent.
	wild, err := p.Authenticate(context.Background(), bearerRequest("ast_wildcard_holder", "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if wild.Holder {
		t.Error("wildcard holder_for must not make a token a holder")
	}
	d, err = p.Authorize(context.Background(), wild, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("wildcard holder level = %v, want runtime", d.Level)
	}

	// A level-4 entry with no holder_for is never a holder by default.
	def, err := p.Authenticate(context.Background(), bearerRequest("ast_default_not_holder", "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if def.Holder {
		t.Error("token without holder_for must not be a holder by default")
	}
	d, err = p.Authorize(context.Background(), def, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelRuntime {
		t.Errorf("default token level = %v, want runtime", d.Level)
	}

	// holder_for matching is case-sensitive and exact.
	cs, err := p.Authenticate(context.Background(), bearerRequest("ast_case_mismatch", "agent-1"))
	if err != nil {
		t.Fatal(err)
	}
	if cs.Holder {
		t.Error("holder_for match must be case-sensitive")
	}

	// Expired holder entries remain refused.
	if _, err := p.Authenticate(context.Background(), bearerRequest("ast_expired_holder", "agent-1")); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("expired holder err = %v, want ErrUnauthenticated", err)
	}

	// Revoking the holder entry by deletion refuses it on the next request.
	writeTokenFile(t, path, entries[1:])
	if _, err := p.Authenticate(context.Background(), bearerRequest("ast_named_holder", "agent-1")); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("revoked holder err = %v, want ErrUnauthenticated", err)
	}
	d, err = p.Authorize(context.Background(), principal, "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Level != LevelNone {
		t.Errorf("revoked holder principal level = %v, want none", d.Level)
	}
}
