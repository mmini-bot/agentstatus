package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
)

func captureRosterCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	doneOut := make(chan string, 1)
	doneErr := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(outR)
		doneOut <- string(b)
	}()
	go func() {
		b, _ := io.ReadAll(errR)
		doneErr <- string(b)
	}()
	code = rosterCLI(args)
	_ = outW.Close()
	_ = errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	stdout = <-doneOut
	stderr = <-doneErr
	_ = outR.Close()
	_ = errR.Close()
	return stdout, stderr, code
}

func mustRosterCLI(t *testing.T, args ...string) string {
	t.Helper()
	stdout, stderr, code := captureRosterCLI(t, args...)
	if code != 0 {
		t.Fatalf("roster %v exit=%d stdout=%q stderr=%q", args, code, stdout, stderr)
	}
	return stdout
}

func TestRosterHelperWorkflow(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) (stdout string) {
		out, errOut, code := captureRosterCLI(t, "keygen", "--out", filepath.Join(dir, name))
		if code != 0 {
			t.Fatalf("keygen %s exit=%d stderr=%q", name, code, errOut)
		}
		if !strings.Contains(out, "kid=") || !strings.Contains(out, "key=ed25519:") {
			t.Fatalf("keygen output = %q", out)
		}
		keyData, err := os.ReadFile(filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		seedHex := strings.TrimSpace(strings.TrimPrefix(string(keyData), "ed25519-seed:"))
		if strings.Contains(out, seedHex) || strings.Contains(errOut, seedHex) {
			t.Fatalf("private seed printed by keygen")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Join(dir, name+".key"))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("private key %s mode = %o, want 0600", name, info.Mode().Perm())
			}
		}
		return out
	}
	keygen("coord-1")
	keygen("coord-2")
	keygen("node-a")
	keygen("node-b")
	keygen("node-c")

	// Never overwrite existing output.
	if _, stderr, code := captureRosterCLI(t, "keygen", "--out", filepath.Join(dir, "coord-1")); code != 4 {
		t.Errorf("second keygen exit = %d, want 4 (stderr=%q)", code, stderr)
	}

	draft := filepath.Join(dir, "draft.json")
	mustRosterCLI(t, "init",
		"--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--signing-key", filepath.Join(dir, "coord-2.pub"),
		"--threshold", "1",
		"--out", draft)
	if _, _, code := captureRosterCLI(t, "init",
		"--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--threshold", "1", "--out", draft); code != 4 {
		t.Errorf("init overwrite existing draft exit = %d, want 4", code)
	}

	// Node add.
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-a.pub"),
		"--role", "agent-host", "--listen", "node-a.example.net:8443",
		"--pin", strings.Repeat("5a", 32))
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-b",
		"--key", filepath.Join(dir, "node-b.pub"), "--role", "operator")
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-c",
		"--key", filepath.Join(dir, "node-c.pub"))
	if _, stderr, code := captureRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-b.pub")); code != 1 {
		t.Errorf("duplicate node id exit = %d, stderr=%q", code, stderr)
	}

	// Agent add.
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-build", "--node", "node-a")
	if _, stderr, code := captureRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-bad", "--node", "node-b"); code != 1 {
		t.Errorf("agent on node without listen exit = %d, stderr=%q", code, stderr)
	}

	// Holder add and holder remove conflict with credential holder_for.
	mustRosterCLI(t, "holder", "add", "--draft", draft, "--agent", "agent-build", "--node", "node-b")
	if _, _, code := captureRosterCLI(t, "holder", "add", "--draft", draft, "--agent", "agent-build", "--node", "node-b"); code != 1 {
		t.Errorf("duplicate holder add exit = %d, want 1", code)
	}

	// Credential issue and revoke.
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-read-1",
		"--node", "node-c", "--scope", "read", "--agent", "agent-build",
		"--not-before", "2027-01-10T00:00:00Z", "--valid-for", "30d")
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-hold-1",
		"--node", "node-b", "--scope", "hold", "--agent", "agent-build",
		"--holder-for", "agent-build", "--not-before", "2027-01-10T00:00:00Z", "--valid-for", "30d")
	if _, stderr, code := captureRosterCLI(t, "holder", "remove", "--draft", draft,
		"--agent", "agent-build", "--node", "node-b"); code != 1 {
		t.Errorf("holder remove referenced by holder_for exit = %d, stderr=%q", code, stderr)
	}
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-old-1",
		"--node", "node-c", "--scope", "observe", "--agent", "agent-build",
		"--not-before", "2027-01-10T00:00:00Z", "--valid-for", "1d")
	mustRosterCLI(t, "cred", "revoke", "--draft", draft, "--id", "cred-old-1")
	if _, _, code := captureRosterCLI(t, "cred", "revoke", "--draft", draft, "--id", "cred-missing"); code != 1 {
		t.Errorf("revoke missing credential exit = %d, want 1", code)
	}
	draftData, err := os.ReadFile(draft)
	if err != nil {
		t.Fatal(err)
	}
	parsedDraft, err := roster.ParseDraft(draftData)
	if err != nil {
		t.Fatalf("draft after commands: %v", err)
	}
	if len(parsedDraft.RevokedCredentials) != 1 || parsedDraft.RevokedCredentials[0].ID != "cred-old-1" || parsedDraft.RevokedCredentials[0].Seq != nil {
		t.Errorf("revoked credential not pending: %+v", parsedDraft.RevokedCredentials)
	}

	// Sign (first signer).
	rosterFile := filepath.Join(dir, "roster.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "1", "--valid-for", "30d", "--out", rosterFile)
	rosterData, err := os.ReadFile(rosterFile)
	if err != nil {
		t.Fatal(err)
	}
	parsedRoster, err := roster.ParseRoster(rosterData)
	if err != nil {
		t.Fatalf("signed roster: %v", err)
	}
	if parsedRoster.Seq != 1 || len(parsedRoster.Credentials) != 2 || len(parsedRoster.RevokedCredentials) != 1 || parsedRoster.RevokedCredentials[0].Seq != 1 {
		t.Errorf("signed roster content unexpected: seq=%d creds=%d revoked=%+v", parsedRoster.Seq, len(parsedRoster.Credentials), parsedRoster.RevokedCredentials)
	}
	if _, stderr, code := captureRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "2", "--out", rosterFile); code != 4 {
		t.Errorf("sign overwrite exit = %d, stderr=%q", code, stderr)
	}

	// Co-signer adds a second signature without changing the body.
	cosigned := filepath.Join(dir, "roster-cosigned.json")
	mustRosterCLI(t, "sign", "--roster", rosterFile, "--key", filepath.Join(dir, "coord-2.key"), "--out", cosigned)
	coData, err := os.ReadFile(cosigned)
	if err != nil {
		t.Fatal(err)
	}
	coRoster, err := roster.ParseRoster(coData)
	if err != nil {
		t.Fatal(err)
	}
	if len(coRoster.Signatures) != 2 {
		t.Errorf("cosigned signatures = %d, want 2", len(coRoster.Signatures))
	}
	if _, _, code := captureRosterCLI(t, "sign", "--roster", cosigned, "--key", filepath.Join(dir, "coord-2.key"), "--out", filepath.Join(dir, "roster-dup.json")); code != 1 {
		t.Errorf("duplicate cosigner exit = %d, want 1", code)
	}

	// Build an anchor file and verify/list.
	anchorFile := filepath.Join(dir, "anchor.json")
	var keys []roster.SigningKey
	for _, name := range []string{"coord-1.pub", "coord-2.pub"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := roster.ParsePublicKeyFile(data)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, roster.SigningKey{KID: roster.KeyID(pub), Key: roster.PublicKeyText(pub)})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].KID < keys[j].KID })
	anchorBytes, err := roster.CanonicalAnchorBytes(&roster.Anchor{Version: 1, Threshold: 1, SigningKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorFile, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out := mustRosterCLI(t, "verify", rosterFile, "--anchor", anchorFile)
	if !strings.HasPrefix(out, "accepted seq=1 sha256=") {
		t.Errorf("verify output = %q", out)
	}
	if out, _, code := captureRosterCLI(t, "verify", rosterFile, "--anchor", anchorFile); code != 0 || !strings.Contains(out, "accepted") {
		t.Errorf("verify flags after positional failed: code=%d out=%q", code, out)
	}
	if out, _, code := captureRosterCLI(t, "verify", rosterFile, "--anchor", anchorFile, "--at", "2028-01-01T00:00:00Z"); code != 1 || strings.TrimSpace(out) != "refused: expired" {
		t.Errorf("verify expired: code=%d out=%q", code, out)
	}

	// List commands.
	out = mustRosterCLI(t, "list", rosterFile, "--anchor", anchorFile, "--kind", "agents")
	if !strings.Contains(out, "agent agent-build") {
		t.Errorf("list agents = %q", out)
	}
	out = mustRosterCLI(t, "agents", "list", rosterFile, "--unverified", "--json")
	var items []map[string]any
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		t.Fatalf("agents list JSON: %v (%q)", err, out)
	}
	if len(items) != 1 || items[0]["kind"] != "agent" || items[0]["id"] != "agent-build" {
		t.Errorf("agents list JSON items = %v", items)
	}
	out = mustRosterCLI(t, "list", rosterFile, "--unverified", "--kind", "nodes")
	if !strings.HasPrefix(out, "UNVERIFIED node node-a") {
		t.Errorf("unverified list output = %q", out)
	}
	if _, _, code := captureRosterCLI(t, "list", rosterFile); code != 2 {
		t.Errorf("list without verification flags exit = %d, want 2", code)
	}
}

func TestRosterHelperUnsafeKeyPermissionsAndOutputExists(t *testing.T) {
	dir := t.TempDir()
	out, stderr, code := captureRosterCLI(t, "keygen", "--out", filepath.Join(dir, "k"))
	if code != 0 {
		t.Fatalf("keygen: %d %q", code, stderr)
	}
	_ = out
	if runtime.GOOS != "windows" {
		keyPath := filepath.Join(dir, "k.key")
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := captureRosterCLI(t, "sign", "--draft", filepath.Join(dir, "d.json"),
			"--key", keyPath, "--seq", "1", "--out", filepath.Join(dir, "out.json"))
		if code != 3 {
			t.Errorf("unsafe key permissions exit = %d, want 3 stderr=%q", code, stderr)
		}
	}
}

func TestRosterPendingCredentialValidityResolvedAtSigning(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) {
		mustRosterCLI(t, "keygen", "--out", filepath.Join(dir, name))
	}
	keygen("coord-1")
	keygen("node-a")
	draft := filepath.Join(dir, "draft.json")
	mustRosterCLI(t, "init", "--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--threshold", "1", "--out", draft)
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-a.pub"), "--listen", "node-a.example.net:8443")
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-build", "--node", "node-a")
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-pending",
		"--node", "node-a", "--scope", "read", "--agent", "agent-build", "--valid-for", "14d")

	draftData, err := os.ReadFile(draft)
	if err != nil {
		t.Fatal(err)
	}
	parsedDraft, err := roster.ParseDraft(draftData)
	if err != nil {
		t.Fatal(err)
	}
	if !parsedDraft.PendingCredentialNotBefore["cred-pending"] {
		t.Fatal("credential issued without --not-before is not pending")
	}
	rosterFile := filepath.Join(dir, "roster.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "1", "--valid-for", "30d", "--out", rosterFile)
	rosterData, err := os.ReadFile(rosterFile)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.ParseRoster(rosterData)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Credentials) != 1 {
		t.Fatalf("signed credentials = %d", len(r.Credentials))
	}
	c := r.Credentials[0]
	if !c.NotBefore.Equal(r.IssuedAt) {
		t.Errorf("pending credential not_before = %s, want issued_at %s",
			roster.FormatTimestamp(c.NotBefore), roster.FormatTimestamp(r.IssuedAt))
	}
	if !c.NotAfter.Equal(r.IssuedAt.Add(14 * 24 * time.Hour)) {
		t.Errorf("pending credential not_after = %s, want issued_at + 14d",
			roster.FormatTimestamp(c.NotAfter))
	}
}

func TestRosterSignPreservesRevocationHistory(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) {
		mustRosterCLI(t, "keygen", "--out", filepath.Join(dir, name))
	}
	keygen("coord-1")
	keygen("node-a")
	keygen("extra-key")
	draft := filepath.Join(dir, "draft.json")
	mustRosterCLI(t, "init", "--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--threshold", "1", "--out", draft)
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-a.pub"), "--listen", "node-a.example.net:8443")
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-build", "--node", "node-a")
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-old",
		"--node", "node-a", "--scope", "observe", "--agent", "agent-build", "--valid-for", "1d")
	mustRosterCLI(t, "cred", "revoke", "--draft", draft, "--id", "cred-old")
	extraPubData, err := os.ReadFile(filepath.Join(dir, "extra-key.pub"))
	if err != nil {
		t.Fatal(err)
	}
	extraKeyText := strings.TrimSpace(string(extraPubData))
	mustRosterCLI(t, "key", "revoke", "--draft", draft, "--key", extraKeyText)

	roster1 := filepath.Join(dir, "roster1.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "1", "--valid-for", "30d", "--out", roster1)
	r1Data, err := os.ReadFile(roster1)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := roster.ParseRoster(r1Data)
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.RevokedCredentials) != 1 || r1.RevokedCredentials[0].Seq != 1 ||
		len(r1.RevokedKeys) != 1 || r1.RevokedKeys[0].Seq != 1 {
		t.Fatalf("first roster revocations = %+v / %+v", r1.RevokedCredentials, r1.RevokedKeys)
	}

	roster2 := filepath.Join(dir, "roster2.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--prev", roster1,
		"--key", filepath.Join(dir, "coord-1.key"), "--valid-for", "30d", "--out", roster2)
	r2Data, err := os.ReadFile(roster2)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := roster.ParseRoster(r2Data)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Seq != 2 || len(r2.RevokedCredentials) != 1 || r2.RevokedCredentials[0].Seq != 1 ||
		len(r2.RevokedKeys) != 1 || r2.RevokedKeys[0].Seq != 1 {
		t.Fatalf("second roster changed revocation history: revoked_credentials=%+v revoked_keys=%+v",
			r2.RevokedCredentials, r2.RevokedKeys)
	}
	out, _, code := captureRosterCLI(t, "verify", roster2, "--prev", roster1)
	if code != 0 || !strings.Contains(out, "accepted seq=2") {
		t.Fatalf("successor verification: code=%d out=%q", code, out)
	}

	// A draft that drops a previous revocation must be refused before output.
	draftData, err := os.ReadFile(draft)
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDraft(draftData)
	if err != nil {
		t.Fatal(err)
	}
	d.RevokedCredentials = nil
	dropDraft := filepath.Join(dir, "drop-draft.json")
	dropData, err := roster.EncodeDraft(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropDraft, dropData, 0o600); err != nil {
		t.Fatal(err)
	}
	roster3 := filepath.Join(dir, "roster3.json")
	_, stderr, code := captureRosterCLI(t, "sign", "--draft", dropDraft, "--prev", roster1,
		"--key", filepath.Join(dir, "coord-1.key"), "--valid-for", "30d", "--out", roster3)
	if code != 1 || !strings.Contains(stderr, "revocation_dropped") {
		t.Fatalf("dropped revocation sign: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(roster3); !os.IsNotExist(err) {
		t.Errorf("refused successor was written: %v", err)
	}
}

func TestRosterVerifyHistoricalExpiredPredecessor(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) {
		mustRosterCLI(t, "keygen", "--out", filepath.Join(dir, name))
	}
	keygen("coord-1")
	keygen("node-a")
	draft := filepath.Join(dir, "draft.json")
	mustRosterCLI(t, "init", "--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--threshold", "1", "--out", draft)
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-a.pub"), "--listen", "node-a.example.net:8443")
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-build", "--node", "node-a")
	prev := filepath.Join(dir, "prev.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "1", "--valid-for", "1d", "--out", prev)
	next := filepath.Join(dir, "next.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--prev", prev,
		"--key", filepath.Join(dir, "coord-1.key"), "--valid-for", "30d", "--out", next)
	at := time.Now().UTC().Add(48 * time.Hour).Format(roster.TimestampLayout)
	out, stderr, code := captureRosterCLI(t, "verify", next, "--prev", prev, "--at", at, "--skew", "60s")
	if code != 0 || !strings.Contains(out, "accepted seq=2") {
		t.Fatalf("historical chain verify: code=%d out=%q stderr=%q", code, out, stderr)
	}
	anchor := filepath.Join(dir, "anchor.json")
	mustRosterCLI(t, "export-anchor", "--roster", prev, "--prev", prev, "--out", anchor)
	out, stderr, code = captureRosterCLI(t, "verify", next, "--anchor", anchor, "--prev", prev, "--at", at, "--skew", "60s")
	if code != 0 || !strings.Contains(out, "accepted seq=2") {
		t.Fatalf("anchored historical chain verify: code=%d out=%q stderr=%q", code, out, stderr)
	}
}

func TestRosterReusedDraftDoesNotRenewPendingCredential(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) {
		mustRosterCLI(t, "keygen", "--out", filepath.Join(dir, name))
	}
	keygen("coord-1")
	keygen("node-a")
	draft := filepath.Join(dir, "draft.json")
	mustRosterCLI(t, "init", "--signing-key", filepath.Join(dir, "coord-1.pub"),
		"--threshold", "1", "--out", draft)
	mustRosterCLI(t, "node", "add", "--draft", draft, "--id", "node-a",
		"--key", filepath.Join(dir, "node-a.pub"), "--listen", "node-a.example.net:8443")
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-build", "--node", "node-a")
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-short",
		"--node", "node-a", "--scope", "read", "--agent", "agent-build", "--valid-for", "1s")

	roster1 := filepath.Join(dir, "roster1.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--key", filepath.Join(dir, "coord-1.key"),
		"--seq", "1", "--valid-for", "30d", "--out", roster1)
	r1Data, err := os.ReadFile(roster1)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := roster.ParseRoster(r1Data)
	if err != nil {
		t.Fatal(err)
	}
	var c1 roster.Credential
	for _, c := range r1.Credentials {
		if c.ID == "cred-short" {
			c1 = c
		}
	}
	if c1.ID == "" {
		t.Fatal("cred-short missing from first roster")
	}

	// Sign the reused draft after the original credential expired.
	wait := time.Until(c1.NotAfter.Add(1100 * time.Millisecond))
	if wait > 0 {
		time.Sleep(wait)
	}
	mustRosterCLI(t, "agent", "add", "--draft", draft, "--id", "agent-extra", "--node", "node-a")
	mustRosterCLI(t, "cred", "issue", "--draft", draft, "--id", "cred-new",
		"--node", "node-a", "--scope", "observe", "--agent", "agent-build", "--valid-for", "14d")
	roster2 := filepath.Join(dir, "roster2.json")
	mustRosterCLI(t, "sign", "--draft", draft, "--prev", roster1,
		"--key", filepath.Join(dir, "coord-1.key"), "--valid-for", "30d", "--out", roster2)
	r2Data, err := os.ReadFile(roster2)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := roster.ParseRoster(r2Data)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.IssuedAt.After(c1.NotAfter) {
		t.Fatalf("second signing issued_at %s is not after original expiry %s",
			roster.FormatTimestamp(r2.IssuedAt), roster.FormatTimestamp(c1.NotAfter))
	}
	var oldCred, newCred roster.Credential
	for _, c := range r2.Credentials {
		switch c.ID {
		case "cred-short":
			oldCred = c
		case "cred-new":
			newCred = c
		}
	}
	if !oldCred.NotBefore.Equal(c1.NotBefore) || !oldCred.NotAfter.Equal(c1.NotAfter) {
		t.Fatalf("reused draft renewed credential: got %s..%s, want %s..%s",
			roster.FormatTimestamp(oldCred.NotBefore), roster.FormatTimestamp(oldCred.NotAfter),
			roster.FormatTimestamp(c1.NotBefore), roster.FormatTimestamp(c1.NotAfter))
	}
	if !newCred.NotBefore.Equal(r2.IssuedAt) || !newCred.NotAfter.Equal(r2.IssuedAt.Add(14*24*time.Hour)) {
		t.Fatalf("new pending credential window = %s..%s, want %s..%s",
			roster.FormatTimestamp(newCred.NotBefore), roster.FormatTimestamp(newCred.NotAfter),
			roster.FormatTimestamp(r2.IssuedAt), roster.FormatTimestamp(r2.IssuedAt.Add(14*24*time.Hour)))
	}
}
