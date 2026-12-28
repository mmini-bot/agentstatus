package rosterauth

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	// HeaderName is the HTTP header carrying the request signature.
	HeaderName = "AgentStatus-Auth"
	// RequestDomain is the request signature domain separation prefix.
	RequestDomain = "AGENTSTATUS-REQUEST-V1"
	// CodeMalformedRequest is returned when an input cannot be signed.
	CodeMalformedRequest = "malformed_request"
	// TimestampLayout is the exact section 2.3 timestamp format.
	TimestampLayout = "2006-01-02T15:04:05Z"
)

// Error is a typed request-signing error carrying a stable error code.
type Error struct {
	// Code is the stable machine-readable error code.
	Code string
	// Message is a short diagnostic message.
	Message string
}

// Error returns the code and a short diagnostic message.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// ErrorCode returns the stable error code carried by e.
func (e *Error) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// ErrorCode extracts the stable code from err, or the empty string when err
// is not a typed request error.
func ErrorCode(err error) string {
	var re *Error
	if errors.As(err, &re) {
		return re.Code
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return ""
}

// RequestInput carries the fields covered by the ten-line request signing
// input from section 4.3.
type RequestInput struct {
	// Method is the HTTP method exactly as sent.
	Method string
	// Path is the raw request path starting with a slash.
	Path string
	// Query is the raw query string without the leading question mark.
	Query string
	// Audience is the target audience in <agent_id>@<host> form.
	Audience string
	// Node is the signing node id.
	Node string
	// Credential is the optional credential id; empty omits the cred member.
	Credential string
	// Timestamp is the signing time in section 2.3 timestamp form.
	Timestamp string
	// Nonce is the 32-character lowercase hex single-use nonce.
	Nonce string
	// BodyDigest is the SHA-256 digest of the request body.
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
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid method for signing input"}
	}
	if in.Path == "" || in.Path[0] != '/' || !validSigningLine(in.Path) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid path for signing input"}
	}
	if !validSigningLine(in.Query) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid query for signing input"}
	}
	if in.Audience == "" || !validSigningLine(in.Audience) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid audience for signing input"}
	}
	if in.Node == "" || !validSigningLine(in.Node) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid node for signing input"}
	}
	if !validSigningLine(in.Credential) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid credential for signing input"}
	}
	if in.Timestamp == "" || !validSigningLine(in.Timestamp) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid timestamp for signing input"}
	}
	if in.Nonce == "" || !validSigningLine(in.Nonce) {
		return nil, &Error{Code: CodeMalformedRequest, Message: "invalid nonce for signing input"}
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
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key length")
	}
	signingBytes, err := RequestSigningBytes(in)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, signingBytes)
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
