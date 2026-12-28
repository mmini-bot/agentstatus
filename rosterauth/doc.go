// Package rosterauth implements client-side request authentication for
// AgentStatus roster-backed endpoints as specified in docs/roster-spec.md.
//
// It builds the AgentStatus-Auth header for section 4 request signatures and
// provides an http.RoundTripper that signs every request and applies section 6
// TLS certificate pinning or standard validation. The package depends only on
// the Go standard library.
//
// The request authentication wire format is frozen at version 1 (see
// docs/roster-spec.md and docs/schema-v1.md).
package rosterauth
