package roster

import (
	"encoding/json"
	"sort"
	"time"
)

// DraftRevokedKey is a revoked key entry in a draft. Seq nil means pending
// (the seq of the next signed roster).
type DraftRevokedKey struct {
	// Key is the revoked public key in ed25519:<hex> form.
	Key string
	// Seq is the revocation sequence, or nil when pending.
	Seq *int64
}

// DraftRevokedCredential is a revoked credential entry in a draft. Seq nil
// means pending.
type DraftRevokedCredential struct {
	// ID is the revoked credential identifier.
	ID string
	// Seq is the revocation sequence, or nil when pending.
	Seq *int64
}

// Draft is an unsigned roster draft per section 7.1. Seq, issued_at,
// not_before and not_after are optional, and revocation seqs may be pending.
type Draft struct {
	// Version is the draft format version, always 1.
	Version int64
	// Seq is the optional sequence number to use when signing.
	Seq *int64
	// IssuedAt is the optional issue time to use when signing.
	IssuedAt *time.Time
	// NotBefore is the optional validity start to use when signing.
	NotBefore *time.Time
	// NotAfter is the optional validity end to use when signing.
	NotAfter *time.Time
	// Threshold is the number of coordinator signatures required.
	Threshold int64
	// SigningKeys is the coordinator signing key set.
	SigningKeys []SigningKey
	// Nodes is the list of nodes.
	Nodes []Node
	// Agents is the list of agents.
	Agents []Agent
	// Credentials is the list of active scoped credentials.
	Credentials []Credential
	// RevokedKeys is the list of revoked keys.
	RevokedKeys []DraftRevokedKey
	// RevokedCredentials is the list of revoked credential ids.
	RevokedCredentials []DraftRevokedCredential

	// PendingCredentialNotBefore marks credentials whose not_before was not
	// fixed when issued. Their validity duration is preserved in the draft and
	// resolved against the roster issued_at by the first signer.
	PendingCredentialNotBefore map[string]bool
}

// ParseDraft parses a draft file. Whitespace and any array order are allowed;
// duplicate members are refused and the header members are validated as in a
// roster.
func ParseDraft(data []byte) (*Draft, error) {
	if len(data) > MaxFileSize {
		return nil, NewError(CodeTooLarge, "draft file exceeds 8 MiB")
	}
	v, err := parseStrictJSON(data, draftJSONMode)
	if err != nil {
		return nil, err
	}
	obj, err := v.memberMap()
	if err != nil {
		return nil, err
	}
	allowed := []string{
		"version", "seq", "issued_at", "not_before", "not_after", "threshold",
		"signing_keys", "nodes", "agents", "credentials", "revoked_keys",
		"revoked_credentials",
	}
	required := []string{
		"version", "threshold", "signing_keys", "nodes", "agents",
		"credentials", "revoked_keys", "revoked_credentials",
	}
	if err := checkMembers(obj, allowed, required, "draft"); err != nil {
		return nil, err
	}
	var d Draft
	if d.Version, err = obj["version"].asNumber("version"); err != nil {
		return nil, err
	}
	if sv, ok := obj["seq"]; ok {
		n, err := sv.asNumber("seq")
		if err != nil {
			return nil, err
		}
		d.Seq = &n
	}
	if tv, ok := obj["issued_at"]; ok {
		t, err := decodeTimestamp(tv, "issued_at")
		if err != nil {
			return nil, err
		}
		d.IssuedAt = &t
	}
	if tv, ok := obj["not_before"]; ok {
		t, err := decodeTimestamp(tv, "not_before")
		if err != nil {
			return nil, err
		}
		d.NotBefore = &t
	}
	if tv, ok := obj["not_after"]; ok {
		t, err := decodeTimestamp(tv, "not_after")
		if err != nil {
			return nil, err
		}
		d.NotAfter = &t
	}
	if d.Threshold, err = obj["threshold"].asNumber("threshold"); err != nil {
		return nil, err
	}
	if d.SigningKeys, err = decodeSigningKeys(obj["signing_keys"]); err != nil {
		return nil, err
	}
	if d.Nodes, err = decodeNodes(obj["nodes"]); err != nil {
		return nil, err
	}
	if d.Agents, err = decodeAgents(obj["agents"]); err != nil {
		return nil, err
	}
	var pending map[string]bool
	if d.Credentials, pending, err = decodeDraftCredentials(obj["credentials"]); err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		d.PendingCredentialNotBefore = pending
	}
	revokedKeys, err := decodeRevokedKeys(obj["revoked_keys"], true)
	if err != nil {
		return nil, err
	}
	for _, rk := range revokedKeys {
		drk := DraftRevokedKey{Key: rk.Key}
		if rk.Seq != 0 {
			seq := rk.Seq
			drk.Seq = &seq
		}
		d.RevokedKeys = append(d.RevokedKeys, drk)
	}
	revokedCreds, err := decodeRevokedCredentials(obj["revoked_credentials"], true)
	if err != nil {
		return nil, err
	}
	for _, rc := range revokedCreds {
		drc := DraftRevokedCredential{ID: rc.ID}
		if rc.Seq != 0 {
			seq := rc.Seq
			drc.Seq = &seq
		}
		d.RevokedCredentials = append(d.RevokedCredentials, drc)
	}
	if err := ValidateDraft(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

// CanonicalizeDraft normalizes array order and empty slices for a draft.
func CanonicalizeDraft(d *Draft) {
	if d == nil {
		return
	}
	sortSigningKeys(d.SigningKeys)
	sortNodes(d.Nodes)
	sortAgents(d.Agents)
	sortCredentials(d.Credentials)
	sort.Slice(d.RevokedKeys, func(i, j int) bool { return d.RevokedKeys[i].Key < d.RevokedKeys[j].Key })
	sort.Slice(d.RevokedCredentials, func(i, j int) bool { return d.RevokedCredentials[i].ID < d.RevokedCredentials[j].ID })
	if d.SigningKeys == nil {
		d.SigningKeys = []SigningKey{}
	}
	if d.Nodes == nil {
		d.Nodes = []Node{}
	}
	if d.Agents == nil {
		d.Agents = []Agent{}
	}
	if d.Credentials == nil {
		d.Credentials = []Credential{}
	}
	if d.RevokedKeys == nil {
		d.RevokedKeys = []DraftRevokedKey{}
	}
	if d.RevokedCredentials == nil {
		d.RevokedCredentials = []DraftRevokedCredential{}
	}
}

func decodeDraftCredentials(v *jValue) ([]Credential, map[string]bool, error) {
	arr, err := v.asArray("credentials")
	if err != nil {
		return nil, nil, err
	}
	out := make([]Credential, 0, len(arr))
	pending := make(map[string]bool)
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, nil, err
		}
		if err := checkMembers(obj,
			[]string{"id", "node", "scope", "agents", "holder_for", "not_before", "not_after", "not_before_pending"},
			[]string{"id", "node", "scope", "agents", "holder_for", "not_before", "not_after"}, "credential"); err != nil {
			return nil, nil, err
		}
		id, err := obj["id"].asString("credential.id")
		if err != nil {
			return nil, nil, err
		}
		node, err := obj["node"].asString("credential.node")
		if err != nil {
			return nil, nil, err
		}
		scope, err := obj["scope"].asString("credential.scope")
		if err != nil {
			return nil, nil, err
		}
		agents, err := decodeStringArray(obj["agents"], "credential.agents")
		if err != nil {
			return nil, nil, err
		}
		holderFor, err := decodeStringArray(obj["holder_for"], "credential.holder_for")
		if err != nil {
			return nil, nil, err
		}
		nb, err := decodeTimestamp(obj["not_before"], "credential.not_before")
		if err != nil {
			return nil, nil, err
		}
		na, err := decodeTimestamp(obj["not_after"], "credential.not_after")
		if err != nil {
			return nil, nil, err
		}
		isPending := false
		if pv, ok := obj["not_before_pending"]; ok {
			if pv.kind != jBool {
				return nil, nil, NewError(CodeSchema, "credential.not_before_pending must be a boolean")
			}
			isPending = pv.b
		}
		if isPending {
			pending[id] = true
		}
		out = append(out, Credential{
			ID: id, Node: node, Scope: scope, Agents: agents, HolderFor: holderFor,
			NotBefore: nb, NotAfter: na,
		})
	}
	return out, pending, nil
}

// ValidateDraft checks the draft's schema, grammar, references and structural
// consistency while allowing pending revocation seqs and optional top-level
// sequence/timestamps.
func ValidateDraft(d *Draft) error {
	if d == nil {
		return NewError(CodeSchema, "nil draft")
	}
	if d.Version != Version {
		return NewError(CodeSchema, "version must be 1")
	}
	if d.Seq != nil && (*d.Seq < 1 || *d.Seq > MaxSequence) {
		return NewError(CodeSchema, "seq out of range")
	}
	if d.IssuedAt != nil && d.NotAfter != nil && d.IssuedAt.After(*d.NotAfter) {
		return NewError(CodeSchema, "issued_at must not be after not_after")
	}
	if d.NotBefore != nil && d.NotAfter != nil {
		if !d.NotBefore.Before(*d.NotAfter) {
			return NewError(CodeSchema, "not_before must be before not_after")
		}
		if d.NotAfter.Sub(*d.NotBefore) > MaxValidity {
			return NewError(CodeSchema, "validity window exceeds 90 days")
		}
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d.IssuedAt != nil {
		base = *d.IssuedAt
	}
	notBefore := base
	if d.NotBefore != nil {
		notBefore = *d.NotBefore
	}
	notAfter := notBefore.Add(24 * time.Hour)
	if d.NotAfter != nil {
		notAfter = *d.NotAfter
	}
	if notAfter.Before(base) {
		notAfter = base
	}
	if !notBefore.Before(notAfter) {
		notAfter = notBefore.Add(time.Hour)
	}
	tmp := Roster{
		Version:     d.Version,
		Seq:         MaxSequence,
		IssuedAt:    base,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		Threshold:   d.Threshold,
		SigningKeys: append([]SigningKey(nil), d.SigningKeys...),
		Nodes:       make([]Node, len(d.Nodes)),
		Agents:      make([]Agent, len(d.Agents)),
		Credentials: make([]Credential, len(d.Credentials)),
	}
	for i, n := range d.Nodes {
		n.Roles = cloneStrings(n.Roles)
		n.TLSSPKISHA256 = cloneStrings(n.TLSSPKISHA256)
		tmp.Nodes[i] = n
	}
	for i, a := range d.Agents {
		a.Holders = cloneStrings(a.Holders)
		tmp.Agents[i] = a
	}
	for i, c := range d.Credentials {
		c.Agents = cloneStrings(c.Agents)
		c.HolderFor = cloneStrings(c.HolderFor)
		if d.PendingCredentialNotBefore[c.ID] {
			dur := c.NotAfter.Sub(c.NotBefore)
			if dur <= 0 || dur > MaxValidity {
				return NewError(CodeSchema, "pending credential validity must be positive and at most 90 days")
			}
		}
		tmp.Credentials[i] = c
	}
	for _, rk := range d.RevokedKeys {
		seq := int64(1)
		if rk.Seq != nil {
			seq = *rk.Seq
		}
		tmp.RevokedKeys = append(tmp.RevokedKeys, RevokedKey{Key: rk.Key, Seq: seq})
	}
	for _, rc := range d.RevokedCredentials {
		seq := int64(1)
		if rc.Seq != nil {
			seq = *rc.Seq
		}
		tmp.RevokedCredentials = append(tmp.RevokedCredentials, RevokedCredential{ID: rc.ID, Seq: seq})
	}
	if err := validateRosterFields(&tmp); err != nil {
		return err
	}
	CanonicalizeRoster(&tmp)
	if err := validateRosterOrder(&tmp); err != nil {
		return err
	}
	if err := validateKids(&tmp); err != nil {
		return err
	}
	return validateRosterConsistency(&tmp)
}

// BuildRoster freezes a draft body into a roster with the given sequence and
// validity window. Pending revocation seqs are filled with seq. Signatures
// are left empty; call SignRoster afterwards.
func (d *Draft) BuildRoster(seq int64, issuedAt time.Time, validFor time.Duration) (*Roster, error) {
	if d == nil {
		return nil, NewError(CodeSchema, "nil draft")
	}
	if seq < 1 || seq > MaxSequence {
		return nil, NewError(CodeSchema, "seq out of range")
	}
	if validFor <= 0 || validFor > MaxValidity {
		return nil, NewError(CodeSchema, "validity duration must be positive and at most 90 days")
	}
	if d.Seq != nil && *d.Seq != 0 && seq != *d.Seq {
		// The explicit --seq/--prev value wins; the draft's stored optional
		// seq is only a template value.
	}
	issued := issuedAt.UTC().Truncate(time.Second)
	r := &Roster{
		Version:            d.Version,
		Seq:                seq,
		IssuedAt:           issued,
		NotBefore:          issued,
		NotAfter:           issued.Add(validFor),
		Threshold:          d.Threshold,
		SigningKeys:        append([]SigningKey(nil), d.SigningKeys...),
		Nodes:              make([]Node, len(d.Nodes)),
		Agents:             make([]Agent, len(d.Agents)),
		Credentials:        make([]Credential, len(d.Credentials)),
		RevokedKeys:        make([]RevokedKey, 0, len(d.RevokedKeys)),
		RevokedCredentials: make([]RevokedCredential, 0, len(d.RevokedCredentials)),
	}
	for i, n := range d.Nodes {
		n.Roles = cloneStrings(n.Roles)
		n.TLSSPKISHA256 = cloneStrings(n.TLSSPKISHA256)
		r.Nodes[i] = n
	}
	for i, a := range d.Agents {
		a.Holders = cloneStrings(a.Holders)
		r.Agents[i] = a
	}
	for i, c := range d.Credentials {
		c.Agents = cloneStrings(c.Agents)
		c.HolderFor = cloneStrings(c.HolderFor)
		if d.PendingCredentialNotBefore[c.ID] {
			dur := c.NotAfter.Sub(c.NotBefore)
			if dur <= 0 || dur > MaxValidity {
				return nil, NewError(CodeSchema, "pending credential validity must be positive and at most 90 days")
			}
			c.NotBefore = issued
			c.NotAfter = issued.Add(dur)
		}
		r.Credentials[i] = c
	}
	for _, rk := range d.RevokedKeys {
		rs := seq
		if rk.Seq != nil {
			rs = *rk.Seq
		}
		if rs < 1 || rs > seq {
			return nil, NewError(CodeInconsistent, "revocation seq exceeds roster seq")
		}
		r.RevokedKeys = append(r.RevokedKeys, RevokedKey{Key: rk.Key, Seq: rs})
	}
	for _, rc := range d.RevokedCredentials {
		rs := seq
		if rc.Seq != nil {
			rs = *rc.Seq
		}
		if rs < 1 || rs > seq {
			return nil, NewError(CodeInconsistent, "revocation seq exceeds roster seq")
		}
		r.RevokedCredentials = append(r.RevokedCredentials, RevokedCredential{ID: rc.ID, Seq: rs})
	}
	CanonicalizeRoster(r)
	if err := ValidateRosterForSigning(r); err != nil {
		return nil, err
	}
	return r, nil
}

// ApplyPreviousRoster reconciles a draft with the previous signed roster
// before a successor is built. Existing credential validity windows and
// revocation sequences are preserved, pending validity is resolved only for
// newly issued credentials, and a draft that drops a previous revocation is
// refused.
func (d *Draft) ApplyPreviousRoster(prev *Roster) error {
	if d == nil || prev == nil {
		return NewError(CodeSchema, "nil draft or previous roster")
	}
	prevCredWindows := make(map[string]Credential, len(prev.Credentials))
	for _, c := range prev.Credentials {
		prevCredWindows[c.ID] = c
	}
	for i := range d.Credentials {
		c := &d.Credentials[i]
		if prevC, ok := prevCredWindows[c.ID]; ok {
			c.NotBefore = prevC.NotBefore
			c.NotAfter = prevC.NotAfter
			delete(d.PendingCredentialNotBefore, c.ID)
		}
	}
	prevKeys := make(map[string]int64, len(prev.RevokedKeys))
	for _, rk := range prev.RevokedKeys {
		prevKeys[rk.Key] = rk.Seq
	}
	prevCreds := make(map[string]int64, len(prev.RevokedCredentials))
	for _, rc := range prev.RevokedCredentials {
		prevCreds[rc.ID] = rc.Seq
	}
	seenKeys := make(map[string]bool, len(d.RevokedKeys))
	for i := range d.RevokedKeys {
		rk := &d.RevokedKeys[i]
		seenKeys[rk.Key] = true
		if pseq, ok := prevKeys[rk.Key]; ok {
			if rk.Seq != nil && *rk.Seq != pseq {
				return NewError(CodeRevocationDropped, "revoked key sequence differs from previous roster")
			}
			seq := pseq
			rk.Seq = &seq
		}
	}
	for key := range prevKeys {
		if !seenKeys[key] {
			return NewError(CodeRevocationDropped, "a revoked key was dropped from the draft")
		}
	}
	seenCreds := make(map[string]bool, len(d.RevokedCredentials))
	for i := range d.RevokedCredentials {
		rc := &d.RevokedCredentials[i]
		seenCreds[rc.ID] = true
		if pseq, ok := prevCreds[rc.ID]; ok {
			if rc.Seq != nil && *rc.Seq != pseq {
				return NewError(CodeRevocationDropped, "revoked credential sequence differs from previous roster")
			}
			seq := pseq
			rc.Seq = &seq
		}
	}
	for id := range prevCreds {
		if !seenCreds[id] {
			return NewError(CodeRevocationDropped, "a revoked credential was dropped from the draft")
		}
	}
	return nil
}

// ValidateSuccessorHistory checks that next preserves the previous roster's
// monotonic revocation history and issued_at ordering.
func ValidateSuccessorHistory(prev, next *Roster) error {
	if prev == nil || next == nil {
		return NewError(CodeSchema, "nil previous or successor roster")
	}
	if next.IssuedAt.Before(prev.IssuedAt) {
		return NewError(CodeSeqRegression, "successor issued_at is earlier than previous roster")
	}
	nextKeys := make(map[string]int64, len(next.RevokedKeys))
	for _, rk := range next.RevokedKeys {
		nextKeys[rk.Key] = rk.Seq
	}
	for _, rk := range prev.RevokedKeys {
		seq, ok := nextKeys[rk.Key]
		if !ok || seq != rk.Seq {
			return NewError(CodeRevocationDropped, "a revoked key was dropped or changed")
		}
	}
	nextCreds := make(map[string]int64, len(next.RevokedCredentials))
	for _, rc := range next.RevokedCredentials {
		nextCreds[rc.ID] = rc.Seq
	}
	for _, rc := range prev.RevokedCredentials {
		seq, ok := nextCreds[rc.ID]
		if !ok || seq != rc.Seq {
			return NewError(CodeRevocationDropped, "a revoked credential was dropped or changed")
		}
	}
	return nil
}

type draftNodeWire struct {
	ID            string   `json:"id"`
	Key           string   `json:"key"`
	Roles         []string `json:"roles"`
	Listen        string   `json:"listen,omitempty"`
	TLSSPKISHA256 []string `json:"tls_spki_sha256"`
}

type draftAgentWire struct {
	ID      string   `json:"id"`
	Node    string   `json:"node"`
	Holders []string `json:"holders"`
}

type draftCredentialWire struct {
	ID               string   `json:"id"`
	Node             string   `json:"node"`
	Scope            string   `json:"scope"`
	Agents           []string `json:"agents"`
	HolderFor        []string `json:"holder_for"`
	NotBefore        string   `json:"not_before"`
	NotAfter         string   `json:"not_after"`
	NotBeforePending bool     `json:"not_before_pending,omitempty"`
}

type draftSigningKeyWire struct {
	KID string `json:"kid"`
	Key string `json:"key"`
}

type draftRevokedKeyWire struct {
	Key string `json:"key"`
	Seq *int64 `json:"seq,omitempty"`
}

type draftRevokedCredentialWire struct {
	ID  string `json:"id"`
	Seq *int64 `json:"seq,omitempty"`
}

type draftWire struct {
	Version            int64                        `json:"version"`
	Seq                *int64                       `json:"seq,omitempty"`
	IssuedAt           string                       `json:"issued_at,omitempty"`
	NotBefore          string                       `json:"not_before,omitempty"`
	NotAfter           string                       `json:"not_after,omitempty"`
	Threshold          int64                        `json:"threshold"`
	SigningKeys        []draftSigningKeyWire        `json:"signing_keys"`
	Nodes              []draftNodeWire              `json:"nodes"`
	Agents             []draftAgentWire             `json:"agents"`
	Credentials        []draftCredentialWire        `json:"credentials"`
	RevokedKeys        []draftRevokedKeyWire        `json:"revoked_keys"`
	RevokedCredentials []draftRevokedCredentialWire `json:"revoked_credentials"`
}

// EncodeDraft renders a normalized, human-readable draft JSON document.
func EncodeDraft(d *Draft) ([]byte, error) {
	if d == nil {
		return nil, NewError(CodeSchema, "nil draft")
	}
	CanonicalizeDraft(d)
	w := draftWire{
		Version:            d.Version,
		Seq:                d.Seq,
		Threshold:          d.Threshold,
		SigningKeys:        make([]draftSigningKeyWire, 0, len(d.SigningKeys)),
		Nodes:              make([]draftNodeWire, 0, len(d.Nodes)),
		Agents:             make([]draftAgentWire, 0, len(d.Agents)),
		Credentials:        make([]draftCredentialWire, 0, len(d.Credentials)),
		RevokedKeys:        make([]draftRevokedKeyWire, 0, len(d.RevokedKeys)),
		RevokedCredentials: make([]draftRevokedCredentialWire, 0, len(d.RevokedCredentials)),
	}
	if d.IssuedAt != nil {
		w.IssuedAt = FormatTimestamp(*d.IssuedAt)
	}
	if d.NotBefore != nil {
		w.NotBefore = FormatTimestamp(*d.NotBefore)
	}
	if d.NotAfter != nil {
		w.NotAfter = FormatTimestamp(*d.NotAfter)
	}
	for _, k := range d.SigningKeys {
		w.SigningKeys = append(w.SigningKeys, draftSigningKeyWire{KID: k.KID, Key: k.Key})
	}
	for _, n := range d.Nodes {
		listen := ""
		if n.HasListen {
			listen = n.Listen
		}
		roles := n.Roles
		if roles == nil {
			roles = []string{}
		}
		pins := n.TLSSPKISHA256
		if pins == nil {
			pins = []string{}
		}
		w.Nodes = append(w.Nodes, draftNodeWire{ID: n.ID, Key: n.Key, Roles: roles, Listen: listen, TLSSPKISHA256: pins})
	}
	for _, a := range d.Agents {
		holders := a.Holders
		if holders == nil {
			holders = []string{}
		}
		w.Agents = append(w.Agents, draftAgentWire{ID: a.ID, Node: a.Node, Holders: holders})
	}
	for _, c := range d.Credentials {
		agents := c.Agents
		if agents == nil {
			agents = []string{}
		}
		hf := c.HolderFor
		if hf == nil {
			hf = []string{}
		}
		w.Credentials = append(w.Credentials, draftCredentialWire{
			ID: c.ID, Node: c.Node, Scope: c.Scope, Agents: agents, HolderFor: hf,
			NotBefore: FormatTimestamp(c.NotBefore), NotAfter: FormatTimestamp(c.NotAfter),
			NotBeforePending: d.PendingCredentialNotBefore[c.ID],
		})
	}
	for _, rk := range d.RevokedKeys {
		w.RevokedKeys = append(w.RevokedKeys, draftRevokedKeyWire{Key: rk.Key, Seq: rk.Seq})
	}
	for _, rc := range d.RevokedCredentials {
		w.RevokedCredentials = append(w.RevokedCredentials, draftRevokedCredentialWire{ID: rc.ID, Seq: rc.Seq})
	}
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// DraftFromRoster converts a signed roster into a draft template.
func DraftFromRoster(r *Roster) *Draft {
	if r == nil {
		return nil
	}
	d := &Draft{
		Version:     r.Version,
		Threshold:   r.Threshold,
		SigningKeys: append([]SigningKey(nil), r.SigningKeys...),
		Nodes:       append([]Node(nil), r.Nodes...),
		Agents:      append([]Agent(nil), r.Agents...),
		Credentials: append([]Credential(nil), r.Credentials...),
	}
	for _, rk := range r.RevokedKeys {
		seq := rk.Seq
		d.RevokedKeys = append(d.RevokedKeys, DraftRevokedKey{Key: rk.Key, Seq: &seq})
	}
	for _, rc := range r.RevokedCredentials {
		seq := rc.Seq
		d.RevokedCredentials = append(d.RevokedCredentials, DraftRevokedCredential{ID: rc.ID, Seq: &seq})
	}
	return d
}
