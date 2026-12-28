package roster

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// RequestInput carries the fields covered by the ten-line request signing
// input from section 4.3.
type RequestInput struct {
	Method     string
	Path       string
	Query      string
	Audience   string
	Node       string
	Credential string
	Timestamp  string
	Nonce      string
	BodyDigest [32]byte
}

func validSigningLine(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// RequestSigningBytes builds the exact ten-line signing input including the
// final LF. It refuses bytes outside 0x20..0x7E (such as CR or LF) and
// asterisk-form targets with malformed_request.
func RequestSigningBytes(in RequestInput) ([]byte, error) {
	if in.Method == "" || !validSigningLine(in.Method) {
		return nil, NewError(CodeMalformedRequest, "invalid method for signing input")
	}
	if in.Path == "" || in.Path[0] != '/' || !validSigningLine(in.Path) {
		return nil, NewError(CodeMalformedRequest, "invalid path for signing input")
	}
	if !validSigningLine(in.Query) {
		return nil, NewError(CodeMalformedRequest, "invalid query for signing input")
	}
	if in.Audience == "" || !validSigningLine(in.Audience) {
		return nil, NewError(CodeMalformedRequest, "invalid audience for signing input")
	}
	if in.Node == "" || !validSigningLine(in.Node) {
		return nil, NewError(CodeMalformedRequest, "invalid node for signing input")
	}
	if !validSigningLine(in.Credential) {
		return nil, NewError(CodeMalformedRequest, "invalid credential for signing input")
	}
	if in.Timestamp == "" || !validSigningLine(in.Timestamp) {
		return nil, NewError(CodeMalformedRequest, "invalid timestamp for signing input")
	}
	if in.Nonce == "" || !validSigningLine(in.Nonce) {
		return nil, NewError(CodeMalformedRequest, "invalid nonce for signing input")
	}
	lines := []string{
		RequestDomain,
		in.Method,
		in.Path,
		in.Query,
		in.Audience,
		in.Node,
		in.Credential,
		in.Timestamp,
		in.Nonce,
		hex.EncodeToString(in.BodyDigest[:]),
	}
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

// SignRequestHeader signs a request input and returns the value for the
// AgentStatus-Auth header. The header member order is stable and uses the
// member names from section 4.2.
func SignRequestHeader(priv ed25519.PrivateKey, in RequestInput) (string, error) {
	signingBytes, err := RequestSigningBytes(in)
	if err != nil {
		return "", err
	}
	sig, err := Sign(priv, signingBytes)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("v=1; node=")
	b.WriteString(in.Node)
	b.WriteString("; aud=")
	b.WriteString(in.Audience)
	b.WriteString("; ts=")
	b.WriteString(in.Timestamp)
	b.WriteString("; nonce=")
	b.WriteString(in.Nonce)
	if in.Credential != "" {
		b.WriteString("; cred=")
		b.WriteString(in.Credential)
	}
	b.WriteString("; sig=")
	b.WriteString(hex.EncodeToString(sig))
	return b.String(), nil
}
