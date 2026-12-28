package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Version is the only roster format version accepted.
	Version = 1
	// MaxFileSize is the maximum size of a roster file, 8 MiB.
	MaxFileSize = 8 << 20
	// MaxSequence is the largest integer that round-trips as an IEEE 754 double.
	MaxSequence int64 = 1<<53 - 1
	// MaxValidity is the maximum validity window of rosters and credentials.
	MaxValidity = 90 * 24 * time.Hour
	// TimestampLayout is the exact timestamp format from section 2.3.
	TimestampLayout = "2006-01-02T15:04:05Z"
	// RosterDomain is the roster signature domain separation prefix.
	RosterDomain = "AGENTSTATUS-ROSTER-V1"
	// RequestDomain is the request signature domain separation prefix.
	RequestDomain = "AGENTSTATUS-REQUEST-V1"
)

// SigningKey is one coordinator signing key entry.
type SigningKey struct {
	// KID is the derived 16-character lowercase hex key id.
	KID string
	// Key is the public key in ed25519:<hex> form.
	Key string
}

// Node is one node entry. HasListen distinguishes an absent listen member.
type Node struct {
	// ID is the node identifier.
	ID string
	// Key is the node's request-signing public key in ed25519:<hex> form.
	Key string
	// Roles are the node's role labels.
	Roles []string
	// Listen is the node's listen host:port when HasListen is true.
	Listen string
	// HasListen reports whether the listen member is present.
	HasListen bool
	// TLSSPKISHA256 lists the node's allowed leaf certificate SPKI pins.
	TLSSPKISHA256 []string
}

// Agent is one agent entry.
type Agent struct {
	// ID is the agent identifier.
	ID string
	// Node is the id of the owning node.
	Node string
	// Holders lists the named holder node ids.
	Holders []string
}

// Credential is one scoped credential entry.
type Credential struct {
	// ID is the credential identifier.
	ID string
	// Node is the id of the node holding the credential.
	Node string
	// Scope is the scope name mapped by the verifier's local scope table.
	Scope string
	// Agents lists the agent ids in the credential's scope.
	Agents []string
	// HolderFor lists the agents for which the credential may grant level 4.
	HolderFor []string
	// NotBefore is the start of the credential validity window.
	NotBefore time.Time
	// NotAfter is the exclusive end of the credential validity window.
	NotAfter time.Time
}

// RevokedKey is one revoked key entry.
type RevokedKey struct {
	// Key is the revoked public key in ed25519:<hex> form.
	Key string
	// Seq is the first roster sequence that carried the revocation.
	Seq int64
}

// RevokedCredential is one revoked credential id entry.
type RevokedCredential struct {
	// ID is the revoked credential identifier.
	ID string
	// Seq is the first roster sequence that carried the revocation.
	Seq int64
}

// Signature is one coordinator signature entry.
type Signature struct {
	// KID is the signing key id.
	KID string
	// Sig is the 128-character lowercase hex Ed25519 signature.
	Sig string
}

// Roster is the in-memory roster document model.
type Roster struct {
	// Version is the roster format version, always 1.
	Version int64
	// Seq is the roster sequence number.
	Seq int64
	// IssuedAt is when the coordinator produced the roster.
	IssuedAt time.Time
	// NotBefore is the start of the roster validity window.
	NotBefore time.Time
	// NotAfter is the exclusive end of the roster validity window.
	NotAfter time.Time
	// Threshold is the number of coordinator signatures required.
	Threshold int64
	// SigningKeys is the sorted coordinator signing key set.
	SigningKeys []SigningKey
	// Nodes is the sorted list of nodes.
	Nodes []Node
	// Agents is the sorted list of agents.
	Agents []Agent
	// Credentials is the sorted list of active scoped credentials.
	Credentials []Credential
	// RevokedKeys is the sorted list of revoked keys.
	RevokedKeys []RevokedKey
	// RevokedCredentials is the sorted list of revoked credential ids.
	RevokedCredentials []RevokedCredential
	// Signatures is the sorted list of coordinator signatures.
	Signatures []Signature
}

// Anchor is local trusted coordinator configuration.
type Anchor struct {
	// Version is the anchor format version, always 1.
	Version int64
	// Threshold is the number of coordinator signatures required.
	Threshold int64
	// SigningKeys is the sorted trusted coordinator signing key set.
	SigningKeys []SigningKey
}

// ParseTimestamp parses an exact section 2.3 timestamp. It returns false for
// any other format.
func ParseTimestamp(s string) (time.Time, bool) {
	if len(s) != len(TimestampLayout) {
		return time.Time{}, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return time.Time{}, false
		}
	}
	t, err := time.Parse(TimestampLayout, s)
	if err != nil {
		return time.Time{}, false
	}
	t = t.UTC()
	if t.Format(TimestampLayout) != s {
		return time.Time{}, false
	}
	return t, true
}

// FormatTimestamp formats t in the exact timestamp grammar.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampLayout)
}

// ValidNodeID reports whether s matches the node/agent id grammar.
func ValidNodeID(s string) bool {
	return validID(s, 63, false)
}

// ValidAgentID reports whether s matches the agent id grammar.
func ValidAgentID(s string) bool {
	return validID(s, 63, false)
}

// ValidCredentialID reports whether s matches the credential id grammar.
func ValidCredentialID(s string) bool {
	return validCredentialIDString(s, 64)
}

// ValidRole reports whether s matches the role/scope grammar.
func ValidRole(s string) bool {
	return validRoleString(s)
}

// ValidScope reports whether s matches the role/scope grammar.
func ValidScope(s string) bool {
	return validRoleString(s)
}

func validID(s string, maxLen int, allowUnderscore bool) bool {
	if len(s) < 1 || len(s) > maxLen {
		return false
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || (allowUnderscore && c == '_') {
			continue
		}
		return false
	}
	return true
}

func validCredentialIDString(s string, maxLen int) bool {
	if len(s) < 1 || len(s) > maxLen {
		return false
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validRoleString(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// ValidKID reports whether s is a 16-character lowercase hex key id.
func ValidKID(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

// ValidHexDigest reports whether s is a 64-character lowercase hex digest.
func ValidHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

// ValidSignatureHex reports whether s is a 128-character lowercase hex signature.
func ValidSignatureHex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

// ValidNonce reports whether s is a 32-character lowercase hex nonce.
func ValidNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexByte(s[i]) {
			return false
		}
	}
	return true
}

func isLowerHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func validPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseListenAddress validates the listen address grammar and returns the
// host exactly as written (including IPv6 brackets) and the port.
func ParseListenAddress(s string) (host, port string, ok bool) {
	if s == "" || !validPrintableASCII(s) {
		return "", "", false
	}
	if s[0] == '[' {
		end := strings.IndexByte(s, ']')
		if end < 0 || end+1 >= len(s) || s[end+1] != ':' {
			return "", "", false
		}
		ipPart := s[1:end]
		ip := net.ParseIP(ipPart)
		if ip == nil || !strings.Contains(ipPart, ":") {
			return "", "", false
		}
		host = s[:end+1]
		port = s[end+2:]
	} else {
		idx := strings.LastIndexByte(s, ':')
		if idx <= 0 || idx == len(s)-1 {
			return "", "", false
		}
		host = s[:idx]
		port = s[idx+1:]
		if strings.ContainsAny(host, ":[]") {
			return "", "", false
		}
		if !validListenHost(host) {
			return "", "", false
		}
	}
	if !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

func validListenHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	// Dotted IPv4?
	if strings.Count(host, ".") == 3 {
		parts := strings.Split(host, ".")
		allNumeric := true
		for _, p := range parts {
			if p == "" || len(p) > 3 {
				allNumeric = false
				break
			}
			if len(p) > 1 && p[0] == '0' {
				return false
			}
			for i := 0; i < len(p); i++ {
				if p[i] < '0' || p[i] > '9' {
					allNumeric = false
					break
				}
			}
			if !allNumeric {
				break
			}
		}
		if allNumeric {
			ip := net.ParseIP(host)
			return ip != nil && ip.To4() != nil
		}
	}
	// Lowercase DNS name.
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 || port[0] < '1' || port[0] > '9' {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// ListenHost returns the host part of a valid listen address exactly as
// written, including IPv6 brackets. It returns the empty string for invalid
// addresses.
func ListenHost(s string) string {
	host, _, ok := ParseListenAddress(s)
	if !ok {
		return ""
	}
	return host
}

// CanonicalizeRoster sorts every array according to section 3.6 and fills nil
// slices with empty slices. It does not validate the values.
func CanonicalizeRoster(r *Roster) {
	sortSigningKeys(r.SigningKeys)
	sortNodes(r.Nodes)
	sortAgents(r.Agents)
	sortCredentials(r.Credentials)
	sortRevokedKeys(r.RevokedKeys)
	sortRevokedCredentials(r.RevokedCredentials)
	sortSignatures(r.Signatures)
}

func sortSigningKeys(s []SigningKey) {
	sort.Slice(s, func(i, j int) bool { return s[i].KID < s[j].KID })
}
func sortNodes(s []Node) {
	for i := range s {
		sort.Strings(s[i].Roles)
		sort.Strings(s[i].TLSSPKISHA256)
		if s[i].Roles == nil {
			s[i].Roles = []string{}
		}
		if s[i].TLSSPKISHA256 == nil {
			s[i].TLSSPKISHA256 = []string{}
		}
	}
	sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
}
func sortAgents(s []Agent) {
	for i := range s {
		sort.Strings(s[i].Holders)
		if s[i].Holders == nil {
			s[i].Holders = []string{}
		}
	}
	sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
}
func sortCredentials(s []Credential) {
	for i := range s {
		sort.Strings(s[i].Agents)
		sort.Strings(s[i].HolderFor)
		if s[i].HolderFor == nil {
			s[i].HolderFor = []string{}
		}
	}
	sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
}
func sortRevokedKeys(s []RevokedKey) {
	sort.Slice(s, func(i, j int) bool { return s[i].Key < s[j].Key })
}
func sortRevokedCredentials(s []RevokedCredential) {
	sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
}
func sortSignatures(s []Signature) {
	sort.Slice(s, func(i, j int) bool { return s[i].KID < s[j].KID })
}

// ParseRoster parses and validates a complete roster file, including the
// byte-exact canonical check from section 2.1. It does not check signatures,
// validity windows, sequence numbers or the fork rule; see Verifier.Accept.
func ParseRoster(data []byte) (*Roster, error) {
	if len(data) > MaxFileSize {
		return nil, NewError(CodeTooLarge, "roster file exceeds 8 MiB")
	}
	v, err := parseStrictJSON(data, rosterJSONMode)
	if err != nil {
		return nil, err
	}
	obj, err := v.memberMap()
	if err != nil {
		return nil, err
	}
	r, err := decodeRosterObject(obj, true)
	if err != nil {
		return nil, err
	}
	if err := validateRosterSchema(r); err != nil {
		return nil, err
	}
	if err := validateRosterOrder(r); err != nil {
		return nil, err
	}
	canonical, err := encodeRoster(r, true)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, canonical) {
		return nil, NewError(CodeNoncanonical, "roster file is not byte-identical to its canonical encoding")
	}
	if err := validateKids(r); err != nil {
		return nil, err
	}
	if err := validateRosterConsistency(r); err != nil {
		return nil, err
	}
	return r, nil
}

var rosterAllowedMembers = []string{
	"version", "seq", "issued_at", "not_before", "not_after", "threshold",
	"signing_keys", "nodes", "agents", "credentials", "revoked_keys",
	"revoked_credentials", "signatures",
}

var rosterRequiredMembers = []string{
	"version", "seq", "issued_at", "not_before", "not_after", "threshold",
	"signing_keys", "nodes", "agents", "credentials", "revoked_keys",
	"revoked_credentials", "signatures",
}

func decodeRosterObject(obj map[string]*jValue, requireSignatures bool) (*Roster, error) {
	allowed := rosterAllowedMembers
	required := rosterRequiredMembers
	if !requireSignatures {
		allowed = rosterAllowedMembers[:len(rosterAllowedMembers)-1]
		required = rosterRequiredMembers[:len(rosterRequiredMembers)-1]
	}
	if err := checkMembers(obj, allowed, required, "roster"); err != nil {
		return nil, err
	}
	var r Roster
	var err error
	if r.Version, err = obj["version"].asNumber("version"); err != nil {
		return nil, err
	}
	if r.Seq, err = obj["seq"].asNumber("seq"); err != nil {
		return nil, err
	}
	if r.IssuedAt, err = decodeTimestamp(obj["issued_at"], "issued_at"); err != nil {
		return nil, err
	}
	if r.NotBefore, err = decodeTimestamp(obj["not_before"], "not_before"); err != nil {
		return nil, err
	}
	if r.NotAfter, err = decodeTimestamp(obj["not_after"], "not_after"); err != nil {
		return nil, err
	}
	if r.Threshold, err = obj["threshold"].asNumber("threshold"); err != nil {
		return nil, err
	}
	if r.SigningKeys, err = decodeSigningKeys(obj["signing_keys"]); err != nil {
		return nil, err
	}
	if r.Nodes, err = decodeNodes(obj["nodes"]); err != nil {
		return nil, err
	}
	if r.Agents, err = decodeAgents(obj["agents"]); err != nil {
		return nil, err
	}
	if r.Credentials, err = decodeCredentials(obj["credentials"]); err != nil {
		return nil, err
	}
	if r.RevokedKeys, err = decodeRevokedKeys(obj["revoked_keys"], false); err != nil {
		return nil, err
	}
	if r.RevokedCredentials, err = decodeRevokedCredentials(obj["revoked_credentials"], false); err != nil {
		return nil, err
	}
	if requireSignatures {
		if r.Signatures, err = decodeSignatures(obj["signatures"]); err != nil {
			return nil, err
		}
	}
	return &r, nil
}

func decodeTimestamp(v *jValue, field string) (time.Time, error) {
	s, err := v.asString(field)
	if err != nil {
		return time.Time{}, err
	}
	t, ok := ParseTimestamp(s)
	if !ok {
		return time.Time{}, NewError(CodeSchema, field+" is not an exact UTC timestamp")
	}
	return t, nil
}

func decodeStringArray(v *jValue, field string) ([]string, error) {
	arr, err := v.asArray(field)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(arr))
	for _, el := range arr {
		s, err := el.asString(field)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func decodeSigningKeys(v *jValue) ([]SigningKey, error) {
	arr, err := v.asArray("signing_keys")
	if err != nil {
		return nil, err
	}
	out := make([]SigningKey, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if err := checkMembers(obj, []string{"kid", "key"}, []string{"kid", "key"}, "signing_key"); err != nil {
			return nil, err
		}
		kid, err := obj["kid"].asString("signing_keys.kid")
		if err != nil {
			return nil, err
		}
		key, err := obj["key"].asString("signing_keys.key")
		if err != nil {
			return nil, err
		}
		out = append(out, SigningKey{KID: kid, Key: key})
	}
	return out, nil
}

func decodeNodes(v *jValue) ([]Node, error) {
	arr, err := v.asArray("nodes")
	if err != nil {
		return nil, err
	}
	out := make([]Node, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if err := checkMembers(obj,
			[]string{"id", "key", "roles", "listen", "tls_spki_sha256"},
			[]string{"id", "key", "roles", "tls_spki_sha256"}, "node"); err != nil {
			return nil, err
		}
		id, err := obj["id"].asString("node.id")
		if err != nil {
			return nil, err
		}
		key, err := obj["key"].asString("node.key")
		if err != nil {
			return nil, err
		}
		roles, err := decodeStringArray(obj["roles"], "node.roles")
		if err != nil {
			return nil, err
		}
		pins, err := decodeStringArray(obj["tls_spki_sha256"], "node.tls_spki_sha256")
		if err != nil {
			return nil, err
		}
		n := Node{ID: id, Key: key, Roles: roles, TLSSPKISHA256: pins}
		if lv, ok := obj["listen"]; ok {
			listen, err := lv.asString("node.listen")
			if err != nil {
				return nil, err
			}
			n.Listen = listen
			n.HasListen = true
		}
		out = append(out, n)
	}
	return out, nil
}

func decodeAgents(v *jValue) ([]Agent, error) {
	arr, err := v.asArray("agents")
	if err != nil {
		return nil, err
	}
	out := make([]Agent, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if err := checkMembers(obj, []string{"id", "node", "holders"}, []string{"id", "node", "holders"}, "agent"); err != nil {
			return nil, err
		}
		id, err := obj["id"].asString("agent.id")
		if err != nil {
			return nil, err
		}
		node, err := obj["node"].asString("agent.node")
		if err != nil {
			return nil, err
		}
		holders, err := decodeStringArray(obj["holders"], "agent.holders")
		if err != nil {
			return nil, err
		}
		out = append(out, Agent{ID: id, Node: node, Holders: holders})
	}
	return out, nil
}

func decodeCredentials(v *jValue) ([]Credential, error) {
	arr, err := v.asArray("credentials")
	if err != nil {
		return nil, err
	}
	out := make([]Credential, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if err := checkMembers(obj,
			[]string{"id", "node", "scope", "agents", "holder_for", "not_before", "not_after"},
			[]string{"id", "node", "scope", "agents", "holder_for", "not_before", "not_after"}, "credential"); err != nil {
			return nil, err
		}
		id, err := obj["id"].asString("credential.id")
		if err != nil {
			return nil, err
		}
		node, err := obj["node"].asString("credential.node")
		if err != nil {
			return nil, err
		}
		scope, err := obj["scope"].asString("credential.scope")
		if err != nil {
			return nil, err
		}
		agents, err := decodeStringArray(obj["agents"], "credential.agents")
		if err != nil {
			return nil, err
		}
		holderFor, err := decodeStringArray(obj["holder_for"], "credential.holder_for")
		if err != nil {
			return nil, err
		}
		nb, err := decodeTimestamp(obj["not_before"], "credential.not_before")
		if err != nil {
			return nil, err
		}
		na, err := decodeTimestamp(obj["not_after"], "credential.not_after")
		if err != nil {
			return nil, err
		}
		out = append(out, Credential{
			ID: id, Node: node, Scope: scope, Agents: agents, HolderFor: holderFor,
			NotBefore: nb, NotAfter: na,
		})
	}
	return out, nil
}

func decodeRevokedKeys(v *jValue, allowPending bool) ([]RevokedKey, error) {
	arr, err := v.asArray("revoked_keys")
	if err != nil {
		return nil, err
	}
	out := make([]RevokedKey, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if allowPending {
			if err := checkMembers(obj, []string{"key", "seq"}, []string{"key"}, "revoked_key"); err != nil {
				return nil, err
			}
		} else if err := checkMembers(obj, []string{"key", "seq"}, []string{"key", "seq"}, "revoked_key"); err != nil {
			return nil, err
		}
		key, err := obj["key"].asString("revoked_key.key")
		if err != nil {
			return nil, err
		}
		rk := RevokedKey{Key: key}
		if sv, ok := obj["seq"]; ok {
			if rk.Seq, err = sv.asNumber("revoked_key.seq"); err != nil {
				return nil, err
			}
		} else if !allowPending {
			return nil, NewError(CodeSchema, "missing revoked_key.seq")
		}
		out = append(out, rk)
	}
	return out, nil
}

func decodeRevokedCredentials(v *jValue, allowPending bool) ([]RevokedCredential, error) {
	arr, err := v.asArray("revoked_credentials")
	if err != nil {
		return nil, err
	}
	out := make([]RevokedCredential, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if allowPending {
			if err := checkMembers(obj, []string{"id", "seq"}, []string{"id"}, "revoked_credential"); err != nil {
				return nil, err
			}
		} else if err := checkMembers(obj, []string{"id", "seq"}, []string{"id", "seq"}, "revoked_credential"); err != nil {
			return nil, err
		}
		id, err := obj["id"].asString("revoked_credential.id")
		if err != nil {
			return nil, err
		}
		rc := RevokedCredential{ID: id}
		if sv, ok := obj["seq"]; ok {
			if rc.Seq, err = sv.asNumber("revoked_credential.seq"); err != nil {
				return nil, err
			}
		} else if !allowPending {
			return nil, NewError(CodeSchema, "missing revoked_credential.seq")
		}
		out = append(out, rc)
	}
	return out, nil
}

func decodeSignatures(v *jValue) ([]Signature, error) {
	arr, err := v.asArray("signatures")
	if err != nil {
		return nil, err
	}
	out := make([]Signature, 0, len(arr))
	for _, el := range arr {
		obj, err := el.memberMap()
		if err != nil {
			return nil, err
		}
		if err := checkMembers(obj, []string{"kid", "sig"}, []string{"kid", "sig"}, "signature"); err != nil {
			return nil, err
		}
		kid, err := obj["kid"].asString("signature.kid")
		if err != nil {
			return nil, err
		}
		sig, err := obj["sig"].asString("signature.sig")
		if err != nil {
			return nil, err
		}
		out = append(out, Signature{KID: kid, Sig: sig})
	}
	return out, nil
}

func validateRosterFields(r *Roster) error {
	if r == nil {
		return NewError(CodeSchema, "nil roster")
	}
	if r.Version != Version {
		return NewError(CodeSchema, "version must be 1")
	}
	if r.Seq < 1 || r.Seq > MaxSequence {
		return NewError(CodeSchema, "seq out of range")
	}
	if r.IssuedAt.After(r.NotAfter) {
		return NewError(CodeSchema, "issued_at must not be after not_after")
	}
	if !r.NotBefore.Before(r.NotAfter) {
		return NewError(CodeSchema, "not_before must be before not_after")
	}
	if r.NotAfter.Sub(r.NotBefore) > MaxValidity {
		return NewError(CodeSchema, "validity window exceeds 90 days")
	}
	if len(r.SigningKeys) < 1 || len(r.SigningKeys) > 16 {
		return NewError(CodeSchema, "signing_keys must have 1 to 16 entries")
	}
	if r.Threshold < 1 || r.Threshold > int64(len(r.SigningKeys)) {
		return NewError(CodeSchema, "threshold out of range")
	}
	for _, k := range r.SigningKeys {
		if !ValidKID(k.KID) {
			return NewError(CodeSchema, "invalid signing key kid")
		}
		pub, err := ParsePublicKeyText(k.Key)
		if err != nil {
			return NewError(CodeSchema, "invalid signing key")
		}
		if KeyID(pub) != k.KID {
			// Reported later as bad_kid by validateKids.
		}
	}
	if len(r.Nodes) > 4096 {
		return NewError(CodeSchema, "nodes must have at most 4096 entries")
	}
	for _, n := range r.Nodes {
		if !ValidNodeID(n.ID) {
			return NewError(CodeSchema, "invalid node id")
		}
		if _, err := ParsePublicKeyText(n.Key); err != nil {
			return NewError(CodeSchema, "invalid node key")
		}
		if len(n.Roles) > 16 {
			return NewError(CodeSchema, "node has too many roles")
		}
		for _, role := range n.Roles {
			if !ValidRole(role) {
				return NewError(CodeSchema, "invalid role")
			}
		}
		if n.HasListen {
			if _, _, ok := ParseListenAddress(n.Listen); !ok {
				return NewError(CodeSchema, "invalid listen address")
			}
		} else if n.Listen != "" {
			return NewError(CodeSchema, "listen must be absent when HasListen is false")
		}
		if len(n.TLSSPKISHA256) > 2 {
			return NewError(CodeSchema, "node has too many TLS pins")
		}
		for _, pin := range n.TLSSPKISHA256 {
			if !ValidHexDigest(pin) {
				return NewError(CodeSchema, "invalid TLS pin")
			}
		}
		if !n.HasListen && len(n.TLSSPKISHA256) > 0 {
			return NewError(CodeSchema, "tls_spki_sha256 must be empty when listen is absent")
		}
	}
	if len(r.Agents) > 16384 {
		return NewError(CodeSchema, "too many agents")
	}
	for _, a := range r.Agents {
		if !ValidAgentID(a.ID) {
			return NewError(CodeSchema, "invalid agent id")
		}
		if !ValidNodeID(a.Node) {
			return NewError(CodeSchema, "invalid agent node id")
		}
		if len(a.Holders) > 64 {
			return NewError(CodeSchema, "agent has too many holders")
		}
		for _, h := range a.Holders {
			if !ValidNodeID(h) {
				return NewError(CodeSchema, "invalid holder node id")
			}
		}
	}
	if len(r.Credentials) > 16384 {
		return NewError(CodeSchema, "too many credentials")
	}
	for _, c := range r.Credentials {
		if !ValidCredentialID(c.ID) {
			return NewError(CodeSchema, "invalid credential id")
		}
		if !ValidNodeID(c.Node) {
			return NewError(CodeSchema, "invalid credential node id")
		}
		if !ValidScope(c.Scope) {
			return NewError(CodeSchema, "invalid credential scope")
		}
		if len(c.Agents) < 1 || len(c.Agents) > 1024 {
			return NewError(CodeSchema, "credential agents must have 1 to 1024 entries")
		}
		for _, a := range c.Agents {
			if !ValidAgentID(a) {
				return NewError(CodeSchema, "invalid credential agent id")
			}
		}
		if len(c.HolderFor) > 1024 {
			return NewError(CodeSchema, "credential has too many holder_for entries")
		}
		for _, a := range c.HolderFor {
			if !ValidAgentID(a) {
				return NewError(CodeSchema, "invalid credential holder_for agent id")
			}
		}
		if !c.NotBefore.Before(c.NotAfter) {
			return NewError(CodeSchema, "credential not_before must be before not_after")
		}
		if c.NotAfter.Sub(c.NotBefore) > MaxValidity {
			return NewError(CodeSchema, "credential validity window exceeds 90 days")
		}
	}
	if len(r.RevokedKeys) > 65536 {
		return NewError(CodeSchema, "too many revoked_keys")
	}
	for _, rk := range r.RevokedKeys {
		if _, err := ParsePublicKeyText(rk.Key); err != nil {
			return NewError(CodeSchema, "invalid revoked key")
		}
		if rk.Seq < 1 || rk.Seq > MaxSequence {
			return NewError(CodeSchema, "invalid revoked key seq")
		}
	}
	if len(r.RevokedCredentials) > 65536 {
		return NewError(CodeSchema, "too many revoked_credentials")
	}
	for _, rc := range r.RevokedCredentials {
		if !ValidCredentialID(rc.ID) {
			return NewError(CodeSchema, "invalid revoked credential id")
		}
		if rc.Seq < 1 || rc.Seq > MaxSequence {
			return NewError(CodeSchema, "invalid revoked credential seq")
		}
	}
	return nil
}

func validateRosterSchema(r *Roster) error {
	if err := validateRosterFields(r); err != nil {
		return err
	}
	if len(r.Nodes) < 1 {
		return NewError(CodeSchema, "nodes must have 1 to 4096 entries")
	}
	if len(r.Signatures) < 1 || len(r.Signatures) > 16 {
		return NewError(CodeSchema, "signatures must have 1 to 16 entries")
	}
	for _, s := range r.Signatures {
		if !ValidKID(s.KID) {
			return NewError(CodeSchema, "invalid signature kid")
		}
		if !ValidSignatureHex(s.Sig) {
			return NewError(CodeSchema, "invalid signature value")
		}
	}
	return nil
}

// ValidateRosterForSigning validates a canonicalized roster body that has
// not yet been signed. Signatures are not required.
func ValidateRosterForSigning(r *Roster) error {
	if r == nil {
		return NewError(CodeSchema, "nil roster")
	}
	if err := validateRosterFields(r); err != nil {
		return err
	}
	if len(r.Nodes) < 1 {
		return NewError(CodeSchema, "nodes must have 1 to 4096 entries")
	}
	if len(r.Signatures) > 16 {
		return NewError(CodeSchema, "signatures must have at most 16 entries")
	}
	for _, s := range r.Signatures {
		if !ValidKID(s.KID) {
			return NewError(CodeSchema, "invalid signature kid")
		}
		if !ValidSignatureHex(s.Sig) {
			return NewError(CodeSchema, "invalid signature value")
		}
	}
	if err := validateRosterOrder(r); err != nil {
		return err
	}
	if err := validateKids(r); err != nil {
		return err
	}
	return validateRosterConsistency(r)
}

func validateSortedUniqueStrings(list []string, field string) error {
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			return NewError(CodeNoncanonical, field+" is not sorted and unique")
		}
	}
	return nil
}

func validateRosterOrder(r *Roster) error {
	for i := 1; i < len(r.SigningKeys); i++ {
		if r.SigningKeys[i-1].KID >= r.SigningKeys[i].KID {
			return NewError(CodeNoncanonical, "signing_keys is not sorted and unique")
		}
	}
	for i := 1; i < len(r.Signatures); i++ {
		if r.Signatures[i-1].KID >= r.Signatures[i].KID {
			return NewError(CodeNoncanonical, "signatures is not sorted and unique")
		}
	}
	for i := 1; i < len(r.Nodes); i++ {
		if r.Nodes[i-1].ID >= r.Nodes[i].ID {
			return NewError(CodeNoncanonical, "nodes is not sorted and unique")
		}
	}
	for _, n := range r.Nodes {
		if err := validateSortedUniqueStrings(n.Roles, "node.roles"); err != nil {
			return err
		}
		if err := validateSortedUniqueStrings(n.TLSSPKISHA256, "node.tls_spki_sha256"); err != nil {
			return err
		}
	}
	for i := 1; i < len(r.Agents); i++ {
		if r.Agents[i-1].ID >= r.Agents[i].ID {
			return NewError(CodeNoncanonical, "agents is not sorted and unique")
		}
	}
	for _, a := range r.Agents {
		if err := validateSortedUniqueStrings(a.Holders, "agent.holders"); err != nil {
			return err
		}
	}
	for i := 1; i < len(r.Credentials); i++ {
		if r.Credentials[i-1].ID >= r.Credentials[i].ID {
			return NewError(CodeNoncanonical, "credentials is not sorted and unique")
		}
	}
	for _, c := range r.Credentials {
		if err := validateSortedUniqueStrings(c.Agents, "credential.agents"); err != nil {
			return err
		}
		if err := validateSortedUniqueStrings(c.HolderFor, "credential.holder_for"); err != nil {
			return err
		}
	}
	for i := 1; i < len(r.RevokedKeys); i++ {
		if r.RevokedKeys[i-1].Key >= r.RevokedKeys[i].Key {
			return NewError(CodeNoncanonical, "revoked_keys is not sorted and unique")
		}
	}
	for i := 1; i < len(r.RevokedCredentials); i++ {
		if r.RevokedCredentials[i-1].ID >= r.RevokedCredentials[i].ID {
			return NewError(CodeNoncanonical, "revoked_credentials is not sorted and unique")
		}
	}
	return nil
}

func validateKids(r *Roster) error {
	for _, k := range r.SigningKeys {
		pub, err := ParsePublicKeyText(k.Key)
		if err != nil {
			return NewError(CodeSchema, "invalid signing key")
		}
		if KeyID(pub) != k.KID {
			return NewError(CodeBadKID, "signing key kid does not match its key")
		}
	}
	return nil
}

func validateRosterConsistency(r *Roster) error {
	nodeByID := make(map[string]Node, len(r.Nodes))
	nodeKeys := make(map[string]string, len(r.Nodes))
	signingKeys := make(map[string]struct{}, len(r.SigningKeys))
	for _, k := range r.SigningKeys {
		if _, dup := signingKeys[k.Key]; dup {
			return NewError(CodeInconsistent, "duplicate signing key")
		}
		signingKeys[k.Key] = struct{}{}
	}
	for _, n := range r.Nodes {
		if _, dup := nodeByID[n.ID]; dup {
			return NewError(CodeInconsistent, "duplicate node id")
		}
		if _, dup := nodeKeys[n.Key]; dup {
			return NewError(CodeInconsistent, "duplicate node key")
		}
		if _, dup := signingKeys[n.Key]; dup {
			return NewError(CodeInconsistent, "node key also appears in signing_keys")
		}
		nodeByID[n.ID] = n
		nodeKeys[n.Key] = n.ID
	}
	agentByID := make(map[string]Agent, len(r.Agents))
	for _, a := range r.Agents {
		if _, dup := agentByID[a.ID]; dup {
			return NewError(CodeInconsistent, "duplicate agent id")
		}
		owner, ok := nodeByID[a.Node]
		if !ok {
			return NewError(CodeInconsistent, "agent owner node does not exist")
		}
		if !owner.HasListen {
			return NewError(CodeInconsistent, "agent owner node has no listen address")
		}
		for _, h := range a.Holders {
			if _, ok := nodeByID[h]; !ok {
				return NewError(CodeInconsistent, "agent holder node does not exist")
			}
		}
		agentByID[a.ID] = a
	}
	credIDs := make(map[string]struct{}, len(r.Credentials))
	for _, c := range r.Credentials {
		if _, dup := credIDs[c.ID]; dup {
			return NewError(CodeInconsistent, "duplicate credential id")
		}
		credIDs[c.ID] = struct{}{}
		node, ok := nodeByID[c.Node]
		if !ok {
			return NewError(CodeInconsistent, "credential node does not exist")
		}
		_ = node
		for _, aid := range c.Agents {
			if _, ok := agentByID[aid]; !ok {
				return NewError(CodeInconsistent, "credential agent does not exist")
			}
		}
		agentsSet := make(map[string]struct{}, len(c.Agents))
		for _, aid := range c.Agents {
			agentsSet[aid] = struct{}{}
		}
		for _, aid := range c.HolderFor {
			if _, ok := agentsSet[aid]; !ok {
				return NewError(CodeInconsistent, "credential holder_for is not a subset of agents")
			}
			a := agentByID[aid]
			if !containsString(a.Holders, c.Node) {
				return NewError(CodeInconsistent, "credential node is not a holder of holder_for agent")
			}
		}
	}
	revokedKeys := make(map[string]struct{}, len(r.RevokedKeys))
	for _, rk := range r.RevokedKeys {
		if _, dup := revokedKeys[rk.Key]; dup {
			return NewError(CodeInconsistent, "duplicate revoked key")
		}
		revokedKeys[rk.Key] = struct{}{}
		if _, ok := nodeKeys[rk.Key]; ok {
			return NewError(CodeInconsistent, "revoked key appears in nodes")
		}
		if _, ok := signingKeys[rk.Key]; ok {
			return NewError(CodeInconsistent, "revoked key appears in signing_keys")
		}
		if rk.Seq > r.Seq {
			return NewError(CodeInconsistent, "revoked key seq exceeds roster seq")
		}
	}
	revokedCreds := make(map[string]struct{}, len(r.RevokedCredentials))
	for _, rc := range r.RevokedCredentials {
		if _, dup := revokedCreds[rc.ID]; dup {
			return NewError(CodeInconsistent, "duplicate revoked credential")
		}
		revokedCreds[rc.ID] = struct{}{}
		if _, ok := credIDs[rc.ID]; ok {
			return NewError(CodeInconsistent, "revoked credential appears in credentials")
		}
		if rc.Seq > r.Seq {
			return NewError(CodeInconsistent, "revoked credential seq exceeds roster seq")
		}
	}
	return nil
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// encodeRoster renders the canonical JCS encoding. It preserves array order;
// callers that build rosters from scratch should call CanonicalizeRoster.
func encodeRoster(r *Roster, includeSignatures bool) ([]byte, error) {
	if r == nil {
		return nil, NewError(CodeSchema, "nil roster")
	}
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	writeKey := func(k string) {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteByte('"')
		b.WriteString(k)
		b.WriteString(`":`)
	}
	writeString := func(s string) error {
		if !validPrintableASCII(s) {
			return NewError(CodeSchema, "string contains a forbidden byte")
		}
		b.WriteByte('"')
		b.WriteString(s)
		b.WriteByte('"')
		return nil
	}
	writeStringArray := func(list []string) error {
		b.WriteByte('[')
		for i, s := range list {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(s); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	}

	writeKey("agents")
	b.WriteByte('[')
	for i, a := range r.Agents {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"holders":`)
		if err := writeStringArray(a.Holders); err != nil {
			return nil, err
		}
		b.WriteString(`,"id":`)
		if err := writeString(a.ID); err != nil {
			return nil, err
		}
		b.WriteString(`,"node":`)
		if err := writeString(a.Node); err != nil {
			return nil, err
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("credentials")
	b.WriteByte('[')
	for i, c := range r.Credentials {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"agents":`)
		if err := writeStringArray(c.Agents); err != nil {
			return nil, err
		}
		b.WriteString(`,"holder_for":`)
		if err := writeStringArray(c.HolderFor); err != nil {
			return nil, err
		}
		b.WriteString(`,"id":`)
		if err := writeString(c.ID); err != nil {
			return nil, err
		}
		b.WriteString(`,"node":`)
		if err := writeString(c.Node); err != nil {
			return nil, err
		}
		b.WriteString(`,"not_after":`)
		if err := writeString(FormatTimestamp(c.NotAfter)); err != nil {
			return nil, err
		}
		b.WriteString(`,"not_before":`)
		if err := writeString(FormatTimestamp(c.NotBefore)); err != nil {
			return nil, err
		}
		b.WriteString(`,"scope":`)
		if err := writeString(c.Scope); err != nil {
			return nil, err
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("issued_at")
	if err := writeString(FormatTimestamp(r.IssuedAt)); err != nil {
		return nil, err
	}

	writeKey("nodes")
	b.WriteByte('[')
	for i, n := range r.Nodes {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":`)
		if err := writeString(n.ID); err != nil {
			return nil, err
		}
		b.WriteString(`,"key":`)
		if err := writeString(n.Key); err != nil {
			return nil, err
		}
		if n.HasListen {
			b.WriteString(`,"listen":`)
			if err := writeString(n.Listen); err != nil {
				return nil, err
			}
		}
		b.WriteString(`,"roles":`)
		if err := writeStringArray(n.Roles); err != nil {
			return nil, err
		}
		b.WriteString(`,"tls_spki_sha256":`)
		if err := writeStringArray(n.TLSSPKISHA256); err != nil {
			return nil, err
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("not_after")
	if err := writeString(FormatTimestamp(r.NotAfter)); err != nil {
		return nil, err
	}

	writeKey("not_before")
	if err := writeString(FormatTimestamp(r.NotBefore)); err != nil {
		return nil, err
	}

	writeKey("revoked_credentials")
	b.WriteByte('[')
	for i, rc := range r.RevokedCredentials {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":`)
		if err := writeString(rc.ID); err != nil {
			return nil, err
		}
		b.WriteString(`,"seq":`)
		b.WriteString(strconv.FormatInt(rc.Seq, 10))
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("revoked_keys")
	b.WriteByte('[')
	for i, rk := range r.RevokedKeys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"key":`)
		if err := writeString(rk.Key); err != nil {
			return nil, err
		}
		b.WriteString(`,"seq":`)
		b.WriteString(strconv.FormatInt(rk.Seq, 10))
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("seq")
	b.WriteString(strconv.FormatInt(r.Seq, 10))

	if includeSignatures {
		writeKey("signatures")
		b.WriteByte('[')
		for i, s := range r.Signatures {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"kid":`)
			if err := writeString(s.KID); err != nil {
				return nil, err
			}
			b.WriteString(`,"sig":`)
			if err := writeString(s.Sig); err != nil {
				return nil, err
			}
			b.WriteByte('}')
		}
		b.WriteByte(']')
	}

	writeKey("signing_keys")
	b.WriteByte('[')
	for i, k := range r.SigningKeys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"key":`)
		if err := writeString(k.Key); err != nil {
			return nil, err
		}
		b.WriteString(`,"kid":`)
		if err := writeString(k.KID); err != nil {
			return nil, err
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKey("threshold")
	b.WriteString(strconv.FormatInt(r.Threshold, 10))

	writeKey("version")
	b.WriteString(strconv.FormatInt(r.Version, 10))

	b.WriteByte('}')
	return b.Bytes(), nil
}

// CanonicalRosterBytes returns the full canonical roster bytes including
// signatures.
func CanonicalRosterBytes(r *Roster) ([]byte, error) {
	return encodeRoster(r, true)
}

// EncodeRoster renders the canonical roster encoding. When includeSignatures
// is false the signatures member is omitted, matching the roster signing body.
func EncodeRoster(r *Roster, includeSignatures bool) ([]byte, error) {
	return encodeRoster(r, includeSignatures)
}

// RosterSigningBytes returns the exact bytes passed to Ed25519 for a roster:
// the domain string, one LF, and the canonical encoding with the signatures
// member removed.
func RosterSigningBytes(r *Roster) ([]byte, error) {
	body, err := encodeRoster(r, false)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(RosterDomain)+1+len(body))
	out = append(out, RosterDomain...)
	out = append(out, '\n')
	out = append(out, body...)
	return out, nil
}

// SignRoster adds or replaces the signature for the key's kid on a copy of the
// roster body. The caller is responsible for writing CanonicalRosterBytes.
func SignRoster(r *Roster, priv ed25519.PrivateKey) error {
	pub := priv.Public().(ed25519.PublicKey)
	kid := KeyID(pub)
	found := false
	for _, k := range r.SigningKeys {
		if k.KID == kid {
			if k.Key != PublicKeyText(pub) {
				return NewError(CodeBadKID, "private key kid matches a different signing key")
			}
			found = true
			break
		}
	}
	if !found {
		return NewError(CodeUnknownKID, "signing key is not in signing_keys")
	}
	signingBytes, err := RosterSigningBytes(r)
	if err != nil {
		return err
	}
	sig, err := Sign(priv, signingBytes)
	if err != nil {
		return err
	}
	sigText := hex.EncodeToString(sig)
	for i := range r.Signatures {
		if r.Signatures[i].KID == kid {
			r.Signatures[i].Sig = sigText
			return nil
		}
	}
	r.Signatures = append(r.Signatures, Signature{KID: kid, Sig: sigText})
	CanonicalizeRoster(r)
	return nil
}

// ParseAnchor parses a canonical anchor file.
func ParseAnchor(data []byte) (*Anchor, error) {
	v, err := parseStrictJSON(data, rosterJSONMode)
	if err != nil {
		return nil, err
	}
	obj, err := v.memberMap()
	if err != nil {
		return nil, err
	}
	if err := checkMembers(obj, []string{"version", "threshold", "signing_keys"},
		[]string{"version", "threshold", "signing_keys"}, "anchor"); err != nil {
		return nil, err
	}
	var a Anchor
	if a.Version, err = obj["version"].asNumber("version"); err != nil {
		return nil, err
	}
	if a.Version != Version {
		return nil, NewError(CodeSchema, "anchor version must be 1")
	}
	if a.Threshold, err = obj["threshold"].asNumber("threshold"); err != nil {
		return nil, err
	}
	if a.SigningKeys, err = decodeSigningKeys(obj["signing_keys"]); err != nil {
		return nil, err
	}
	if len(a.SigningKeys) < 1 || len(a.SigningKeys) > 16 {
		return nil, NewError(CodeSchema, "anchor signing_keys must have 1 to 16 entries")
	}
	if a.Threshold < 1 || a.Threshold > int64(len(a.SigningKeys)) {
		return nil, NewError(CodeSchema, "anchor threshold out of range")
	}
	for _, k := range a.SigningKeys {
		if !ValidKID(k.KID) {
			return nil, NewError(CodeSchema, "invalid anchor signing key kid")
		}
		if _, err := ParsePublicKeyText(k.Key); err != nil {
			return nil, NewError(CodeSchema, "invalid anchor signing key")
		}
	}
	if err := validateSortedSigningKeys(a.SigningKeys); err != nil {
		return nil, err
	}
	for _, k := range a.SigningKeys {
		pub, _ := ParsePublicKeyText(k.Key)
		if KeyID(pub) != k.KID {
			return nil, NewError(CodeBadKID, "anchor signing key kid does not match its key")
		}
	}
	seenKeys := map[string]struct{}{}
	for _, k := range a.SigningKeys {
		if _, dup := seenKeys[k.Key]; dup {
			return nil, NewError(CodeInconsistent, "duplicate anchor signing key")
		}
		seenKeys[k.Key] = struct{}{}
	}
	canonical, err := CanonicalAnchorBytes(&a)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, canonical) {
		return nil, NewError(CodeNoncanonical, "anchor file is not canonical")
	}
	return &a, nil
}

func validateSortedSigningKeys(keys []SigningKey) error {
	for i := 1; i < len(keys); i++ {
		if keys[i-1].KID >= keys[i].KID {
			return NewError(CodeNoncanonical, "signing_keys is not sorted and unique")
		}
	}
	return nil
}

// CanonicalAnchorBytes renders the canonical anchor file bytes.
func CanonicalAnchorBytes(a *Anchor) ([]byte, error) {
	if a == nil {
		return nil, NewError(CodeSchema, "nil anchor")
	}
	var b bytes.Buffer
	b.WriteString(`{"signing_keys":[`)
	for i, k := range a.SigningKeys {
		if i > 0 {
			b.WriteByte(',')
		}
		if !validPrintableASCII(k.Key) || !validPrintableASCII(k.KID) {
			return nil, NewError(CodeSchema, "anchor string contains a forbidden byte")
		}
		b.WriteString(`{"key":"`)
		b.WriteString(k.Key)
		b.WriteString(`","kid":"`)
		b.WriteString(k.KID)
		b.WriteString(`"}`)
	}
	b.WriteString(`],"threshold":`)
	b.WriteString(strconv.FormatInt(a.Threshold, 10))
	b.WriteString(`,"version":`)
	b.WriteString(strconv.FormatInt(a.Version, 10))
	b.WriteByte('}')
	return b.Bytes(), nil
}

// AnchorFromSnapshot builds an anchor holding a snapshot's signing keys and
// threshold.
func AnchorFromSnapshot(s *Snapshot) *Anchor {
	if s == nil {
		return nil
	}
	keys := s.SigningKeys()
	return &Anchor{Version: s.Version(), Threshold: s.Threshold(), SigningKeys: keys}
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
