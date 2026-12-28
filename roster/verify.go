package roster

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sort"
	"time"
)

// Snapshot is a verified roster that is immutable after construction. All
// accessors return copies so callers cannot mutate internal state.
type Snapshot struct {
	r       Roster
	raw     []byte
	signing []byte
	sha     [32]byte
}

func cloneStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return append([]string(nil), in...)
}

func cloneRoster(r *Roster) Roster {
	out := Roster{
		Version:            r.Version,
		Seq:                r.Seq,
		IssuedAt:           r.IssuedAt,
		NotBefore:          r.NotBefore,
		NotAfter:           r.NotAfter,
		Threshold:          r.Threshold,
		SigningKeys:        append([]SigningKey(nil), r.SigningKeys...),
		Nodes:              make([]Node, len(r.Nodes)),
		Agents:             make([]Agent, len(r.Agents)),
		Credentials:        make([]Credential, len(r.Credentials)),
		RevokedKeys:        append([]RevokedKey(nil), r.RevokedKeys...),
		RevokedCredentials: append([]RevokedCredential(nil), r.RevokedCredentials...),
		Signatures:         append([]Signature(nil), r.Signatures...),
	}
	for i, n := range r.Nodes {
		n.Roles = cloneStrings(n.Roles)
		n.TLSSPKISHA256 = cloneStrings(n.TLSSPKISHA256)
		out.Nodes[i] = n
	}
	for i, a := range r.Agents {
		a.Holders = cloneStrings(a.Holders)
		out.Agents[i] = a
	}
	for i, c := range r.Credentials {
		c.Agents = cloneStrings(c.Agents)
		c.HolderFor = cloneStrings(c.HolderFor)
		out.Credentials[i] = c
	}
	return out
}

func newSnapshot(r *Roster, raw []byte) (*Snapshot, error) {
	if r == nil {
		return nil, NewError(CodeSchema, "nil roster")
	}
	if raw == nil {
		enc, err := encodeRoster(r, true)
		if err != nil {
			return nil, err
		}
		raw = enc
	}
	signing, err := RosterSigningBytes(r)
	if err != nil {
		return nil, err
	}
	cl := cloneRoster(r)
	return &Snapshot{
		r:       cl,
		raw:     append([]byte(nil), raw...),
		signing: signing,
		sha:     sha256.Sum256(raw),
	}, nil
}

// Roster returns a deep copy of the snapshot's roster.
func (s *Snapshot) Roster() Roster {
	if s == nil {
		return Roster{}
	}
	return cloneRoster(&s.r)
}

// Raw returns a copy of the canonical roster bytes.
func (s *Snapshot) Raw() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.raw...)
}

// SHA256 returns the SHA-256 of the canonical roster bytes.
func (s *Snapshot) SHA256() [32]byte {
	if s == nil {
		return [32]byte{}
	}
	return s.sha
}

// SHA256Hex returns the lowercase hex SHA-256 of the canonical roster bytes.
func (s *Snapshot) SHA256Hex() string {
	sum := s.SHA256()
	return hex.EncodeToString(sum[:])
}

// SigningBytes returns the bytes covered by the roster signatures.
func (s *Snapshot) SigningBytes() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.signing...)
}

// Seq returns the roster sequence number.
func (s *Snapshot) Seq() int64 {
	if s == nil {
		return 0
	}
	return s.r.Seq
}

// Version returns the roster format version.
func (s *Snapshot) Version() int64 {
	if s == nil {
		return 0
	}
	return s.r.Version
}

// IssuedAt returns the roster issue time.
func (s *Snapshot) IssuedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.r.IssuedAt
}

// NotBefore returns the start of the roster validity window.
func (s *Snapshot) NotBefore() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.r.NotBefore
}

// NotAfter returns the end of the roster validity window (exclusive).
func (s *Snapshot) NotAfter() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.r.NotAfter
}

// Threshold returns the roster threshold.
func (s *Snapshot) Threshold() int64 {
	if s == nil {
		return 0
	}
	return s.r.Threshold
}

// SigningKeys returns a copy of the signing key entries.
func (s *Snapshot) SigningKeys() []SigningKey {
	if s == nil {
		return nil
	}
	return append([]SigningKey(nil), s.r.SigningKeys...)
}

// Nodes returns a deep copy of the node entries.
func (s *Snapshot) Nodes() []Node {
	if s == nil {
		return nil
	}
	return cloneRoster(&s.r).Nodes
}

// Agents returns a deep copy of the agent entries.
func (s *Snapshot) Agents() []Agent {
	if s == nil {
		return nil
	}
	return cloneRoster(&s.r).Agents
}

// Credentials returns a deep copy of the credential entries.
func (s *Snapshot) Credentials() []Credential {
	if s == nil {
		return nil
	}
	return cloneRoster(&s.r).Credentials
}

// RevokedKeys returns a copy of the revoked key entries.
func (s *Snapshot) RevokedKeys() []RevokedKey {
	if s == nil {
		return nil
	}
	return append([]RevokedKey(nil), s.r.RevokedKeys...)
}

// RevokedCredentials returns a copy of the revoked credential entries.
func (s *Snapshot) RevokedCredentials() []RevokedCredential {
	if s == nil {
		return nil
	}
	return append([]RevokedCredential(nil), s.r.RevokedCredentials...)
}

// Signatures returns a copy of the signature entries.
func (s *Snapshot) Signatures() []Signature {
	if s == nil {
		return nil
	}
	return append([]Signature(nil), s.r.Signatures...)
}

// NodeByID looks up a node and returns a deep copy.
func (s *Snapshot) NodeByID(id string) (Node, bool) {
	if s == nil {
		return Node{}, false
	}
	for _, n := range s.r.Nodes {
		if n.ID == id {
			n.Roles = cloneStrings(n.Roles)
			n.TLSSPKISHA256 = cloneStrings(n.TLSSPKISHA256)
			return n, true
		}
	}
	return Node{}, false
}

// AgentByID looks up an agent and returns a deep copy.
func (s *Snapshot) AgentByID(id string) (Agent, bool) {
	if s == nil {
		return Agent{}, false
	}
	for _, a := range s.r.Agents {
		if a.ID == id {
			a.Holders = cloneStrings(a.Holders)
			return a, true
		}
	}
	return Agent{}, false
}

// CredentialByID looks up an active credential and returns a deep copy.
func (s *Snapshot) CredentialByID(id string) (Credential, bool) {
	if s == nil {
		return Credential{}, false
	}
	for _, c := range s.r.Credentials {
		if c.ID == id {
			c.Agents = cloneStrings(c.Agents)
			c.HolderFor = cloneStrings(c.HolderFor)
			return c, true
		}
	}
	return Credential{}, false
}

// SigningKeyByKID looks up a signing key entry.
func (s *Snapshot) SigningKeyByKID(kid string) (SigningKey, bool) {
	if s == nil {
		return SigningKey{}, false
	}
	for _, k := range s.r.SigningKeys {
		if k.KID == kid {
			return k, true
		}
	}
	return SigningKey{}, false
}

// RevokedKey reports whether key appears in revoked_keys.
func (s *Snapshot) RevokedKey(key string) (RevokedKey, bool) {
	if s == nil {
		return RevokedKey{}, false
	}
	for _, rk := range s.r.RevokedKeys {
		if rk.Key == key {
			return rk, true
		}
	}
	return RevokedKey{}, false
}

// RevokedCredential reports whether id appears in revoked_credentials.
func (s *Snapshot) RevokedCredential(id string) (RevokedCredential, bool) {
	if s == nil {
		return RevokedCredential{}, false
	}
	for _, rc := range s.r.RevokedCredentials {
		if rc.ID == id {
			return rc, true
		}
	}
	return RevokedCredential{}, false
}

// NodePins returns a copy of the TLS SPKI pins for nodeID. ok is false when
// the node is not in the roster.
func (s *Snapshot) NodePins(nodeID string) ([]string, bool) {
	if s == nil {
		return nil, false
	}
	for _, n := range s.r.Nodes {
		if n.ID == nodeID {
			return cloneStrings(n.TLSSPKISHA256), true
		}
	}
	return nil, false
}

// AgentHolder reports whether nodeID is named in agentID's holders list.
func (s *Snapshot) AgentHolder(agentID, nodeID string) bool {
	a, ok := s.AgentByID(agentID)
	if !ok {
		return false
	}
	return containsString(a.Holders, nodeID)
}

// NewSnapshotFromRoster validates a roster and returns an immutable snapshot
// without checking signatures or validity. It is intended for tests and for
// loading an already-trusted fixture; production verification must use
// Verifier.Accept.
func NewSnapshotFromRoster(r *Roster) (*Snapshot, error) {
	if r == nil {
		return nil, NewError(CodeSchema, "nil roster")
	}
	if err := validateRosterSchema(r); err != nil {
		return nil, err
	}
	if err := validateRosterOrder(r); err != nil {
		return nil, err
	}
	if err := validateKids(r); err != nil {
		return nil, err
	}
	if err := validateRosterConsistency(r); err != nil {
		return nil, err
	}
	canonical, err := encodeRoster(r, true)
	if err != nil {
		return nil, err
	}
	return newSnapshot(r, canonical)
}

// SnapshotFromBytes parses a canonical roster and returns an immutable
// snapshot without checking signatures or validity.
func SnapshotFromBytes(data []byte) (*Snapshot, error) {
	r, err := ParseRoster(data)
	if err != nil {
		return nil, err
	}
	return newSnapshot(r, data)
}

// Verifier implements the section 3.8 acceptance rules and holds at most one
// accepted current roster plus persistent fork state. Callers must serialize
// access to a Verifier.
type Verifier struct {
	// Anchor is the local trusted coordinator configuration.
	Anchor *Anchor
	// Skew is the allowed clock skew; zero selects 60 seconds.
	Skew time.Duration
	// Logger receives fork and diagnostic messages.
	Logger *slog.Logger
	// Now returns the verifier clock; nil uses time.Now.
	Now func() time.Time
	// Current is the currently accepted immutable snapshot, if any.
	Current *Snapshot

	forked  bool
	forkSeq int64

	// credExpiry remembers the not_after of credentials last seen active in an
	// accepted roster, for the revocation_dropped exception in section 3.8.
	credExpiry map[string]time.Time
}

// VerifierState is a complete in-memory verification state snapshot. Current
// is immutable once installed, so callers may retain it for rollback.
type VerifierState struct {
	// Current is the installed snapshot.
	Current *Snapshot
	// Forked reports whether fail-closed fork state is active.
	Forked bool
	// ForkSeq is the highest forked sequence number.
	ForkSeq int64
	// CredExpiry remembers last seen credential expiry times.
	CredExpiry map[string]time.Time
}

// NewVerifier creates a verifier. A zero skew selects the 60 second default.
func NewVerifier(anchor *Anchor, skew time.Duration, logger *slog.Logger) *Verifier {
	if skew == 0 {
		skew = 60 * time.Second
	}
	return &Verifier{
		Anchor:     anchor,
		Skew:       skew,
		Logger:     logger,
		Now:        time.Now,
		credExpiry: make(map[string]time.Time),
	}
}

// CurrentSnapshot returns the current immutable snapshot, if any.
func (v *Verifier) CurrentSnapshot() *Snapshot {
	if v == nil {
		return nil
	}
	return v.Current
}

// ForkState reports whether the verifier is in fork state and the forked seq.
func (v *Verifier) ForkState() (bool, int64) {
	if v == nil {
		return false, 0
	}
	return v.forked, v.forkSeq
}

// RestoreForkState re-enters persistent fork state loaded from disk.
func (v *Verifier) RestoreForkState(seq int64) {
	if v == nil || seq <= 0 {
		return
	}
	v.forked = true
	if seq > v.forkSeq {
		v.forkSeq = seq
	}
}

// State returns a copy of the verifier's mutable state for rollback.
func (v *Verifier) State() VerifierState {
	if v == nil {
		return VerifierState{}
	}
	st := VerifierState{
		Current: v.Current,
		Forked:  v.forked,
		ForkSeq: v.forkSeq,
	}
	if v.credExpiry != nil {
		st.CredExpiry = make(map[string]time.Time, len(v.credExpiry))
		for id, expiry := range v.credExpiry {
			st.CredExpiry[id] = expiry
		}
	}
	return st
}

// RestoreState restores state previously returned by State.
func (v *Verifier) RestoreState(st VerifierState) {
	if v == nil {
		return
	}
	v.Current = st.Current
	v.forked = st.Forked
	v.forkSeq = st.ForkSeq
	v.credExpiry = make(map[string]time.Time, len(st.CredExpiry))
	for id, expiry := range st.CredExpiry {
		v.credExpiry[id] = expiry
	}
}

// RestoreCurrent installs a previously accepted canonical roster and its
// credential expiry history, for example after a process restart.
func (v *Verifier) RestoreCurrent(data []byte, credExpiry map[string]time.Time) error {
	if v == nil {
		return NewError(CodeBadConfig, "nil verifier")
	}
	snap, err := SnapshotFromBytes(data)
	if err != nil {
		return err
	}
	v.Current = snap
	v.credExpiry = make(map[string]time.Time, len(credExpiry))
	for id, expiry := range credExpiry {
		v.credExpiry[id] = expiry
	}
	return nil
}

// CredentialLastNotAfter returns the last observed not_after of a credential
// seen active in an accepted roster.
func (v *Verifier) CredentialLastNotAfter(id string) (time.Time, bool) {
	if v == nil || v.credExpiry == nil {
		return time.Time{}, false
	}
	t, ok := v.credExpiry[id]
	return t, ok
}

func (v *Verifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now().UTC()
	}
	return time.Now().UTC()
}

// Accept verifies a candidate roster file according to section 3.8. On
// success (including the same-seq identical no-op) it returns the current
// snapshot. On refusal it returns an error with a stable code and preserves
// the previous roster; a fork enters fail-closed fork state.
func (v *Verifier) Accept(data []byte) (*Snapshot, error) {
	return v.accept(data, true)
}

// AcceptHistorical verifies and installs a previous roster in a historical
// chain. Signatures, sequence and monotonic history are enforced, but the
// roster validity window is not compared with the current clock; the final
// candidate in the chain still uses Accept with the current-time check.
func (v *Verifier) AcceptHistorical(data []byte) (*Snapshot, error) {
	return v.accept(data, false)
}

func (v *Verifier) accept(data []byte, checkValidity bool) (*Snapshot, error) {
	if v == nil {
		return nil, NewError(CodeBadConfig, "nil verifier")
	}
	now := v.now()
	// Step 1: parse and canonical form.
	r, err := ParseRoster(data)
	if err != nil {
		return nil, err
	}
	// Step 2 structure was checked by ParseRoster.
	signingBytes, err := RosterSigningBytes(r)
	if err != nil {
		return nil, err
	}
	// Step 3: trusted key set.
	var trustedKeys []SigningKey
	var trustedThreshold int64
	if v.Current != nil {
		trustedKeys = v.Current.SigningKeys()
		trustedThreshold = v.Current.Threshold()
	} else if v.Anchor != nil {
		trustedKeys = append([]SigningKey(nil), v.Anchor.SigningKeys...)
		trustedThreshold = v.Anchor.Threshold
	} else {
		return nil, NewError(CodeNoAnchor, "no anchor configured")
	}
	// Step 4: signatures.
	candidateKeys := make(map[string]string, len(r.SigningKeys))
	for _, k := range r.SigningKeys {
		candidateKeys[k.KID] = k.Key
	}
	for _, sig := range r.Signatures {
		if _, ok := candidateKeys[sig.KID]; !ok {
			return nil, NewError(CodeUnknownKID, "signature kid is not in signing_keys")
		}
	}
	revokedKeySet := make(map[string]struct{}, len(r.RevokedKeys))
	for _, rk := range r.RevokedKeys {
		revokedKeySet[rk.Key] = struct{}{}
	}
	trustedByKID := make(map[string]string, len(trustedKeys))
	for _, k := range trustedKeys {
		trustedByKID[k.KID] = k.Key
	}
	validSigs := make([]Signature, 0, len(r.Signatures))
	for _, sig := range r.Signatures {
		keyText := candidateKeys[sig.KID]
		pub, err := ParsePublicKeyText(keyText)
		if err != nil {
			return nil, NewError(CodeSchema, "invalid signing key")
		}
		rawSig, ok := decodeLowerHex(sig.Sig, ed25519.SignatureSize)
		if !ok || !VerifySignature(pub, signingBytes, rawSig) {
			return nil, NewError(CodeBadSignature, "signature verification failed")
		}
		validSigs = append(validSigs, sig)
	}
	var haveTrusted, haveCandidate int
	for _, sig := range validSigs {
		keyText := candidateKeys[sig.KID]
		if _, revoked := revokedKeySet[keyText]; revoked {
			continue
		}
		if tk, ok := trustedByKID[sig.KID]; ok && tk == keyText {
			haveTrusted++
		}
		haveCandidate++
	}
	if int64(haveTrusted) < trustedThreshold {
		return nil, ThresholdError(haveTrusted, int(trustedThreshold),
			"trusted signing key threshold not met")
	}
	if int64(haveCandidate) < r.Threshold {
		return nil, ThresholdError(haveCandidate, int(r.Threshold),
			"candidate signing key threshold not met")
	}
	// Step 5: validity window.
	skew := v.Skew
	if skew <= 0 {
		skew = 60 * time.Second
	}
	if checkValidity {
		if now.Add(skew).Before(r.NotBefore) {
			return nil, NewError(CodeNotYetValid, "roster is not yet valid")
		}
		if !now.Add(-skew).Before(r.NotAfter) {
			return nil, NewError(CodeExpired, "roster has expired")
		}
		if r.IssuedAt.After(now.Add(skew)) {
			return nil, NewError(CodeNotYetValid, "roster issued_at is in the future")
		}
	}
	// Step 6: sequence and fork rule.
	if v.Current != nil {
		cur := v.Current
		if r.Seq < cur.Seq() {
			return nil, NewError(CodeSeqRegression, "candidate seq is lower than current seq")
		}
		if r.Seq == cur.Seq() {
			if equalBytes(signingBytes, cur.SigningBytes()) {
				// No-op: keep the current roster, including its signatures.
				return cur, nil
			}
			v.forked = true
			if r.Seq > v.forkSeq {
				v.forkSeq = r.Seq
			}
			v.logFork(cur, r)
			return nil, NewError(CodeFork, "same seq with different signing bytes")
		}
		// Step 7: monotonic history.
		if r.IssuedAt.Before(cur.IssuedAt()) {
			return nil, NewError(CodeSeqRegression, "candidate issued_at is earlier than current")
		}
		curRevokedKeys := cur.RevokedKeys()
		candRevokedKeys := make(map[string]int64, len(r.RevokedKeys))
		for _, rk := range r.RevokedKeys {
			candRevokedKeys[rk.Key] = rk.Seq
		}
		for _, rk := range curRevokedKeys {
			seq, ok := candRevokedKeys[rk.Key]
			if !ok || seq != rk.Seq {
				return nil, NewError(CodeRevocationDropped, "a revoked key was dropped from the candidate")
			}
		}
		curRevokedCreds := cur.RevokedCredentials()
		candRevokedCreds := make(map[string]int64, len(r.RevokedCredentials))
		for _, rc := range r.RevokedCredentials {
			candRevokedCreds[rc.ID] = rc.Seq
		}
		for _, rc := range curRevokedCreds {
			seq, ok := candRevokedCreds[rc.ID]
			if ok && seq == rc.Seq {
				continue
			}
			// Exception: the credential was last seen with a not_after more
			// than 2 x skew in the past.
			last, seen := v.credExpiry[rc.ID]
			if ok {
				// Present with a different seq is still a history failure.
				return nil, NewError(CodeRevocationDropped, "a revoked credential seq changed")
			}
			if seen && now.Sub(last) > 2*skew {
				continue
			}
			return nil, NewError(CodeRevocationDropped, "a revoked credential was dropped from the candidate")
		}
	}
	// Step 8: install atomically.
	snap, err := newSnapshot(r, data)
	if err != nil {
		return nil, err
	}
	v.Current = snap
	if v.credExpiry == nil {
		v.credExpiry = make(map[string]time.Time)
	}
	for _, c := range r.Credentials {
		v.credExpiry[c.ID] = c.NotAfter
	}
	if v.forked && r.Seq > v.forkSeq {
		v.forked = false
		v.forkSeq = 0
	}
	return snap, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (v *Verifier) logFork(cur *Snapshot, candidate *Roster) {
	logger := v.Logger
	if logger == nil {
		logger = slog.Default()
	}
	candBytes, _ := encodeRoster(candidate, true)
	candSum := sha256.Sum256(candBytes)
	logger.Error("roster fork detected; failing closed until a higher seq is accepted",
		"seq", candidate.Seq,
		"current_sha256", cur.SHA256Hex(),
		"candidate_sha256", hex.EncodeToString(candSum[:]))
}

// SortedSignatures returns signatures sorted by kid. Helper for builders.
func SortedSignatures(sigs []Signature) []Signature {
	out := append([]Signature(nil), sigs...)
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out
}
