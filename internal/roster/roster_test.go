package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testTimestamp(t *testing.T, s string) time.Time {
	t.Helper()
	ts, ok := ParseTimestamp(s)
	if !ok {
		t.Fatalf("bad test timestamp %q", s)
	}
	return ts
}

func testKey(t *testing.T, seed string) *KeyPair {
	t.Helper()
	sum := sha256.Sum256([]byte(seed))
	kp, err := KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func minimalRoster(t *testing.T, kp *KeyPair, sig string) *Roster {
	t.Helper()
	return &Roster{
		Version:   1,
		Seq:       7,
		IssuedAt:  testTimestamp(t, "2027-01-10T09:00:00Z"),
		NotBefore: testTimestamp(t, "2027-01-10T09:00:00Z"),
		NotAfter:  testTimestamp(t, "2027-02-09T09:00:00Z"),
		Threshold: 1,
		SigningKeys: []SigningKey{{
			KID: kp.KID, Key: PublicKeyText(kp.Public),
		}},
		Nodes: []Node{{
			ID: "node-a", Key: PublicKeyText(kp.Public),
			Roles: []string{"operator"}, Listen: "node-a.example.net:8443", HasListen: true,
			TLSSPKISHA256: []string{},
		}},
		Agents:             []Agent{},
		Credentials:        []Credential{},
		RevokedKeys:        []RevokedKey{},
		RevokedCredentials: []RevokedCredential{},
		Signatures:         []Signature{{KID: kp.KID, Sig: sig}},
	}
}

func TestCanonicalEncodingAndSigningBytes(t *testing.T) {
	kp := testKey(t, "agentstatus-test-canonical-key")
	// Use a synthetic signature-shaped value; encoding does not verify it.
	sig := strings.Repeat("0f", 64)
	r := minimalRoster(t, kp, sig)
	pub := PublicKeyText(kp.Public)

	expectedBody := `{"agents":[],"credentials":[],"issued_at":"2027-01-10T09:00:00Z","nodes":[{"id":"node-a","key":"` + pub + `","listen":"node-a.example.net:8443","roles":["operator"],"tls_spki_sha256":[]}],"not_after":"2027-02-09T09:00:00Z","not_before":"2027-01-10T09:00:00Z","revoked_credentials":[],"revoked_keys":[],"seq":7,"signing_keys":[{"key":"` + pub + `","kid":"` + kp.KID + `"}],"threshold":1,"version":1}`
	expectedFull := `{"agents":[],"credentials":[],"issued_at":"2027-01-10T09:00:00Z","nodes":[{"id":"node-a","key":"` + pub + `","listen":"node-a.example.net:8443","roles":["operator"],"tls_spki_sha256":[]}],"not_after":"2027-02-09T09:00:00Z","not_before":"2027-01-10T09:00:00Z","revoked_credentials":[],"revoked_keys":[],"seq":7,"signatures":[{"kid":"` + kp.KID + `","sig":"` + sig + `"}],"signing_keys":[{"key":"` + pub + `","kid":"` + kp.KID + `"}],"threshold":1,"version":1}`

	full, err := CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(full) != expectedFull {
		t.Fatalf("canonical roster bytes mismatch\n got: %s\nwant: %s", full, expectedFull)
	}
	signing, err := RosterSigningBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	expectedSigning := "AGENTSTATUS-ROSTER-V1\n" + expectedBody
	if string(signing) != expectedSigning {
		t.Fatalf("roster signing bytes mismatch\n got: %s\nwant: %s", signing, expectedSigning)
	}
	if bytes.Contains(signing, []byte(`"signatures"`)) {
		t.Fatalf("signing bytes must exclude signatures")
	}
}

func TestSigningTestKeyOverExactTestVectorBytes(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	keyData, err := os.ReadFile(filepath.Join(root, "keys", "coord-1.key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKeyFile(keyData)
	if err != nil {
		t.Fatal(err)
	}
	cand, err := os.ReadFile(filepath.Join(root, "roster", "001-valid", "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRoster(cand)
	if err != nil {
		t.Fatalf("ParseRoster: %v", err)
	}
	signingBytes, err := RosterSigningBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(signingBytes, []byte("AGENTSTATUS-ROSTER-V1\n")) {
		t.Fatalf("missing roster domain prefix")
	}
	body, err := encodeRoster(r, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signingBytes, append([]byte("AGENTSTATUS-ROSTER-V1\n"), body...)) {
		t.Fatalf("signing bytes are not domain + canonical body")
	}
	if len(r.Signatures) != 1 || r.Signatures[0].KID != KeyID(priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("unexpected test signature entry: %+v", r.Signatures)
	}
	rawSig, err := hex.DecodeString(r.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySignature(priv.Public().(ed25519.PublicKey), signingBytes, rawSig) {
		t.Fatalf("vector signature does not verify over exact signing bytes")
	}
	// Ed25519 is deterministic: signing again produces the exact same bytes.
	again, err := Sign(priv, signingBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, rawSig) {
		t.Fatalf("re-signing vector did not reproduce the exact signature")
	}
}

func TestStrictParsingRefusals(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	base, err := os.ReadFile(filepath.Join(root, "roster", "001-valid", "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		data []byte
		code string
	}{
		{"leading whitespace", append([]byte(" "), base...), CodeNoncanonical},
		{"trailing newline", append(append([]byte(nil), base...), '\n'), CodeNoncanonical},
		{"pretty printed", []byte("{\n \"version\":1}"), CodeNoncanonical},
		{"bom", append([]byte{0xef, 0xbb, 0xbf}, base...), CodeParseError},
		{"invalid utf8", []byte{0xff, 0xfe}, CodeParseError},
		{"empty", nil, CodeParseError},
		{"unknown top member", []byte(strings.Replace(string(base), `"version":1`, `"version":1,"extra":0`, 1)), CodeUnknownMember},
		{"unknown node member", []byte(strings.Replace(string(base), `"id":"node-a"`, `"id":"node-a","extra":0`, 1)), CodeUnknownMember},
		{"duplicate member", []byte(strings.Replace(string(base), `"id":"node-a"`, `"id":"node-a","id":"node-a"`, 1)), CodeDuplicateMember},
		{"wrong type seq", []byte(strings.Replace(string(base), `"seq":1`, `"seq":"1"`, 1)), CodeSchema},
		{"wrong type version", []byte(strings.Replace(string(base), `"version":1`, `"version":"1"`, 1)), CodeSchema},
		{"noncanonical fraction", []byte(strings.Replace(string(base), `"seq":1`, `"seq":1.0`, 1)), CodeNoncanonical},
		{"noncanonical exponent", []byte(strings.Replace(string(base), `"seq":1`, `"seq":1e0`, 1)), CodeNoncanonical},
		{"noncanonical leading zero", []byte(strings.Replace(string(base), `"seq":1`, `"seq":01`, 1)), CodeNoncanonical},
		{"noncanonical negative zero", []byte(strings.Replace(string(base), `"seq":1`, `"seq":-0`, 1)), CodeNoncanonical},
		{"number too large", []byte(strings.Replace(string(base), `"seq":1`, `"seq":9007199254740992`, 1)), CodeNoncanonical},
		{"number wrong place", []byte(strings.Replace(string(base), `"roles":["agent-host"]`, `"roles":[3]`, 1)), CodeSchema},
		{"unsorted nodes", []byte(strings.Replace(string(base), `{"id":"node-a"`, `{"id":"node-z"`, 1)), CodeNoncanonical},
		{"escape in string", []byte(strings.Replace(string(base), `"agent-host"`, `"agent-hos\u0074"`, 1)), CodeNoncanonical},
	}
	for _, tc := range cases {
		_, err := ParseRoster(tc.data)
		if err == nil {
			t.Errorf("%s: ParseRoster accepted", tc.name)
			continue
		}
		if got := ErrorCode(err); got != tc.code {
			t.Errorf("%s: code = %q, want %q (%v)", tc.name, got, tc.code, err)
		}
	}
}

func TestStructuralAndKidErrors(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	load := func(path string) []byte {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := ParseRoster(load("roster/004-kid-mismatch/candidate.json")); ErrorCode(err) != CodeBadKID {
		t.Errorf("kid mismatch code = %q, want bad_kid", ErrorCode(err))
	}
	if _, err := ParseRoster(load("roster/016-holder-inconsistent/candidate.json")); ErrorCode(err) != CodeInconsistent {
		t.Errorf("holder inconsistent code = %q, want inconsistent", ErrorCode(err))
	}
	// ParseAnchor rejects malformed anchors.
	if _, err := ParseAnchor([]byte(`{"version":1,"threshold":1,"signing_keys":[]}`)); err == nil {
		t.Errorf("anchor with empty signing keys accepted")
	}
}

func TestVerifierSignatureValiditySequenceFork(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	read := func(path string) []byte {
		data, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	anchor, err := ParseAnchor(read("anchor.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := testTimestamp(t, "2027-01-15T12:00:00Z")
	newVerifier := func() *Verifier {
		v := NewVerifier(anchor, 60*time.Second, nil)
		v.Now = func() time.Time { return now }
		return v
	}
	// Good, tampered, unknown kid, threshold, expired, not yet valid, seq
	// regression, revocation dropped, holder inconsistent, fork.
	cases := []struct {
		dir  string
		code string
	}{
		{"roster/001-valid", ""},
		{"roster/002-tampered-body", CodeBadSignature},
		{"roster/003-unknown-kid", CodeUnknownKID},
		{"roster/004-kid-mismatch", CodeBadKID},
		{"roster/005-expired", CodeExpired},
		{"roster/006-not-yet-valid", CodeNotYetValid},
		{"roster/007-seq-regression", CodeSeqRegression},
		{"roster/009-same-seq-identical", ""},
		{"roster/010-duplicate-member", CodeDuplicateMember},
		{"roster/011-noncanonical-number", CodeNoncanonical},
		{"roster/012-noncanonical-order", CodeNoncanonical},
		{"roster/013-threshold-not-met", CodeThresholdNotMet},
		{"roster/014-rotation", ""},
		{"roster/015-revocation-dropped", CodeRevocationDropped},
		{"roster/016-holder-inconsistent", CodeInconsistent},
	}
	for _, tc := range cases {
		v := newVerifier()
		if prev, err := os.ReadFile(filepath.Join(root, tc.dir, "prev.json")); err == nil {
			if _, err := v.Accept(prev); err != nil {
				t.Errorf("%s: prev rejected: %v", tc.dir, err)
				continue
			}
		}
		_, err := v.Accept(read(tc.dir + "/candidate.json"))
		if tc.code == "" {
			if err != nil {
				t.Errorf("%s: expected accept, got %v", tc.dir, err)
			}
		} else if ErrorCode(err) != tc.code {
			t.Errorf("%s: code = %q, want %q (%v)", tc.dir, ErrorCode(err), tc.code, err)
		}
	}
	// Fork state and clearing only by a strictly higher sequence.
	v := newVerifier()
	if _, err := v.Accept(read("roster/008-fork/prev.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(read("roster/008-fork/candidate.json")); ErrorCode(err) != CodeFork {
		t.Fatalf("fork code = %q", ErrorCode(err))
	}
	if forked, seq := v.ForkState(); !forked || seq != 2 {
		t.Fatalf("fork state = %v,%d", forked, seq)
	}
	// Same seq identical is a no-op and does not clear fork.
	if _, err := v.Accept(read("roster/008-fork/prev.json")); err != nil {
		t.Fatalf("no-op during fork: %v", err)
	}
	if forked, _ := v.ForkState(); !forked {
		t.Fatalf("no-op cleared fork state")
	}
	// A higher seq accepted clears fork.
	higher := &Roster{
		Version: 1, Seq: 3,
		IssuedAt:    testTimestamp(t, "2027-01-14T00:00:00Z"),
		NotBefore:   testTimestamp(t, "2027-01-10T00:00:00Z"),
		NotAfter:    testTimestamp(t, "2027-02-09T00:00:00Z"),
		Threshold:   1,
		SigningKeys: []SigningKey{{KID: kpFromFile(t, "coord-1").KID, Key: PublicKeyText(kpFromFile(t, "coord-1").Public)}},
		Nodes:       []Node{{ID: "node-a", Key: PublicKeyText(kpFromFile(t, "node-a").Public), Roles: []string{"agent-host"}, Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: []string{}}},
		Agents:      []Agent{}, Credentials: []Credential{}, RevokedKeys: []RevokedKey{}, RevokedCredentials: []RevokedCredential{},
	}
	CanonicalizeRoster(higher)
	if err := SignRoster(higher, kpFromFile(t, "coord-1").Private); err != nil {
		t.Fatal(err)
	}
	higherBytes, err := CanonicalRosterBytes(higher)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(higherBytes); err != nil {
		t.Fatalf("higher seq should clear fork: %v", err)
	}
	if forked, _ := v.ForkState(); forked {
		t.Fatalf("fork state not cleared")
	}
}

func kpFromFile(t *testing.T, name string) *KeyPair {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "roster", "keys")
	privData, err := os.ReadFile(filepath.Join(root, name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKeyFile(privData)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{Private: priv, Public: pub, KID: KeyID(pub)}
}

func TestSnapshotIsImmutable(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	data, err := os.ReadFile(filepath.Join(root, "roster", "001-valid", "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := SnapshotFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	nodes := snap.Nodes()
	nodes[0].ID = "mutated"
	nodes[0].Roles[0] = "mutated"
	if got, _ := snap.NodeByID("node-a"); got.ID != "node-a" || got.Roles[0] != "agent-host" {
		t.Fatalf("snapshot mutated through accessor: %+v", got)
	}
	raw := snap.Raw()
	if len(raw) > 0 {
		raw[0] = 'X'
	}
	if !bytes.Equal(snap.Raw(), data) {
		t.Fatalf("snapshot raw bytes mutated")
	}
}

func TestExpiredCurrentRosterStillChains(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "roster")
	anchorData, err := os.ReadFile(filepath.Join(root, "anchor.json"))
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := ParseAnchor(anchorData)
	if err != nil {
		t.Fatal(err)
	}
	prevData, err := os.ReadFile(filepath.Join(root, "roster", "007-seq-regression", "prev.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Accept prev while valid.
	v := NewVerifier(anchor, 60*time.Second, nil)
	prevNow := testTimestamp(t, "2027-01-15T12:00:00Z")
	v.Now = func() time.Time { return prevNow }
	if _, err := v.Accept(prevData); err != nil {
		t.Fatal(err)
	}
	// Move clock past prev expiry but give the successor a fresh validity
	// window. Old expiry must not stop chaining.
	future := testTimestamp(t, "2027-03-01T12:00:00Z")
	v.Now = func() time.Time { return future }
	prev, err := ParseRoster(prevData)
	if err != nil {
		t.Fatal(err)
	}
	next := &Roster{
		Version: 1, Seq: prev.Seq + 1,
		IssuedAt:           testTimestamp(t, "2027-02-28T00:00:00Z"),
		NotBefore:          testTimestamp(t, "2027-02-28T00:00:00Z"),
		NotAfter:           testTimestamp(t, "2027-03-30T00:00:00Z"),
		Threshold:          1,
		SigningKeys:        append([]SigningKey(nil), prev.SigningKeys...),
		Nodes:              append([]Node(nil), prev.Nodes...),
		Agents:             append([]Agent(nil), prev.Agents...),
		Credentials:        []Credential{},
		RevokedKeys:        append([]RevokedKey(nil), prev.RevokedKeys...),
		RevokedCredentials: append([]RevokedCredential(nil), prev.RevokedCredentials...),
	}
	CanonicalizeRoster(next)
	if err := SignRoster(next, kpFromFile(t, "coord-1").Private); err != nil {
		t.Fatal(err)
	}
	nextBytes, err := CanonicalRosterBytes(next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(nextBytes); err != nil {
		t.Fatalf("expired current roster should still verify successor: %v", err)
	}
}

func TestKeyAndRequestHelpers(t *testing.T) {
	// S < L check: a signature with S >= L must be refused.
	kp := testKey(t, "agentstatus-test-scalar")
	msg := []byte("hello")
	sig := ed25519.Sign(kp.Private, msg)
	if !VerifySignature(kp.Public, msg, sig) {
		t.Fatal("valid signature refused")
	}
	bad := append([]byte(nil), sig...)
	for i := 32; i < 64; i++ {
		bad[i] = 0xff
	}
	if VerifySignature(kp.Public, msg, bad) {
		t.Fatal("signature with S >= L accepted")
	}
	// Exact ten-line request signing input example from section 4.3.
	empty := sha256.Sum256(nil)
	in := RequestInput{
		Method: "GET", Path: "/v1/status", Query: "",
		Audience: "agent-build@node-a.example.net", Node: "node-b",
		Credential: "cred-ops-1", Timestamp: "2027-01-12T14:03:27Z",
		Nonce: "7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5", BodyDigest: empty,
	}
	got, err := RequestSigningBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "AGENTSTATUS-REQUEST-V1\nGET\n/v1/status\n\nagent-build@node-a.example.net\nnode-b\ncred-ops-1\n2027-01-12T14:03:27Z\n7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
	if string(got) != want {
		t.Fatalf("request signing bytes mismatch\n got: %q\nwant: %q", got, want)
	}
	// Empty credential gives an empty line 7.
	in.Credential = ""
	got, err = RequestSigningBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Split(string(got), "\n")[6] != "" {
		t.Fatalf("line 7 should be empty without cred")
	}
	// Forbidden bytes and asterisk-form target are malformed_request.
	for _, badIn := range []RequestInput{
		{Method: "GET", Path: "*", Audience: "a@b", Node: "n", Timestamp: "t", Nonce: "x"},
		{Method: "GET", Path: "/mcp\r\nX", Audience: "a@b", Node: "n", Timestamp: "t", Nonce: "x"},
		{Method: "GET", Path: "/mcp", Query: "a\nb", Audience: "a@b", Node: "n", Timestamp: "t", Nonce: "x"},
	} {
		if _, err := RequestSigningBytes(badIn); ErrorCode(err) != CodeMalformedRequest {
			t.Errorf("bad request input code = %q, want malformed_request", ErrorCode(err))
		}
	}
}

func TestForkLogsBothRosters(t *testing.T) {
	// The verifier logs both roster hashes on fork; ensure error code stable
	// even with a nil logger.
	root := filepath.Join("..", "..", "testdata", "roster")
	anchorData, _ := os.ReadFile(filepath.Join(root, "anchor.json"))
	anchor, _ := ParseAnchor(anchorData)
	v := NewVerifier(anchor, 60*time.Second, nil)
	now := testTimestamp(t, "2027-01-15T12:00:00Z")
	v.Now = func() time.Time { return now }
	prev, _ := os.ReadFile(filepath.Join(root, "roster", "008-fork", "prev.json"))
	cand, _ := os.ReadFile(filepath.Join(root, "roster", "008-fork", "candidate.json"))
	if _, err := v.Accept(prev); err != nil {
		t.Fatal(err)
	}
	err := func() error { _, err := v.Accept(cand); return err }()
	var re *Error
	if !errors.As(err, &re) || re.Code != CodeFork {
		t.Fatalf("expected typed fork error, got %v", err)
	}
}

func TestDraftSuccessorPreservesCredentialValidityWindows(t *testing.T) {
	coord := testKey(t, "agentstatus-draft-coord")
	node := testKey(t, "agentstatus-draft-node")
	t0 := testTimestamp(t, "2027-01-10T00:00:00Z")
	oldWindow := 14 * 24 * time.Hour
	placeholder := time.Unix(0, 0).UTC()
	d := &Draft{
		Version:   1,
		Threshold: 1,
		SigningKeys: []SigningKey{{
			KID: coord.KID, Key: PublicKeyText(coord.Public),
		}},
		Nodes: []Node{{
			ID: "node-a", Key: PublicKeyText(node.Public), Roles: []string{},
			Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: []string{},
		}},
		Agents: []Agent{{ID: "agent-build", Node: "node-a", Holders: []string{}}},
		Credentials: []Credential{{
			ID: "cred-pending", Node: "node-a", Scope: "read",
			Agents: []string{"agent-build"}, HolderFor: []string{},
			NotBefore: placeholder, NotAfter: placeholder.Add(oldWindow),
		}},
		RevokedKeys:                []DraftRevokedKey{},
		RevokedCredentials:         []DraftRevokedCredential{},
		PendingCredentialNotBefore: map[string]bool{"cred-pending": true},
	}
	findCred := func(r *Roster, id string) Credential {
		t.Helper()
		for _, c := range r.Credentials {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("credential %s not found", id)
		return Credential{}
	}
	r1, err := d.BuildRoster(1, t0, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("first BuildRoster: %v", err)
	}
	c1 := findCred(r1, "cred-pending")
	if !c1.NotBefore.Equal(t0) || !c1.NotAfter.Equal(t0.Add(oldWindow)) {
		t.Fatalf("first credential window = %s..%s, want %s..%s",
			FormatTimestamp(c1.NotBefore), FormatTimestamp(c1.NotAfter),
			FormatTimestamp(t0), FormatTimestamp(t0.Add(oldWindow)))
	}

	// A later signing with an unrelated update must keep the original window.
	t1 := t0.Add(5 * 24 * time.Hour)
	d.Agents = append(d.Agents, Agent{ID: "agent-extra", Node: "node-a", Holders: []string{}})
	if err := d.ApplyPreviousRoster(r1); err != nil {
		t.Fatalf("ApplyPreviousRoster r1: %v", err)
	}
	if d.PendingCredentialNotBefore["cred-pending"] {
		t.Fatal("existing credential remained pending after applying previous roster")
	}
	r2, err := d.BuildRoster(2, t1, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("second BuildRoster: %v", err)
	}
	c2 := findCred(r2, "cred-pending")
	if !c2.NotBefore.Equal(c1.NotBefore) || !c2.NotAfter.Equal(c1.NotAfter) {
		t.Fatalf("second signing renewed credential: got %s..%s, want %s..%s",
			FormatTimestamp(c2.NotBefore), FormatTimestamp(c2.NotAfter),
			FormatTimestamp(c1.NotBefore), FormatTimestamp(c1.NotAfter))
	}

	// After the original expiry, an even later signing still keeps the expired
	// window while resolving a newly issued pending credential against its own
	// signing time.
	t2 := t0.Add(20 * 24 * time.Hour)
	newWindow := 7 * 24 * time.Hour
	d.Credentials = append(d.Credentials, Credential{
		ID: "cred-new", Node: "node-a", Scope: "observe",
		Agents: []string{"agent-build"}, HolderFor: []string{},
		NotBefore: placeholder, NotAfter: placeholder.Add(newWindow),
	})
	d.PendingCredentialNotBefore["cred-new"] = true
	if err := d.ApplyPreviousRoster(r2); err != nil {
		t.Fatalf("ApplyPreviousRoster r2: %v", err)
	}
	r3, err := d.BuildRoster(3, t2, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("third BuildRoster: %v", err)
	}
	c3 := findCred(r3, "cred-pending")
	if !c3.NotBefore.Equal(t0) || !c3.NotAfter.Equal(t0.Add(oldWindow)) {
		t.Fatalf("expired credential was renewed: got %s..%s, want %s..%s",
			FormatTimestamp(c3.NotBefore), FormatTimestamp(c3.NotAfter),
			FormatTimestamp(t0), FormatTimestamp(t0.Add(oldWindow)))
	}
	fresh := findCred(r3, "cred-new")
	if !fresh.NotBefore.Equal(t2) || !fresh.NotAfter.Equal(t2.Add(newWindow)) {
		t.Fatalf("new credential window = %s..%s, want %s..%s",
			FormatTimestamp(fresh.NotBefore), FormatTimestamp(fresh.NotAfter),
			FormatTimestamp(t2), FormatTimestamp(t2.Add(newWindow)))
	}
}
