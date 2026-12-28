// Package rosterauth implements client-side request authentication for
// AgentStatus roster-backed endpoints as specified in docs/roster-spec.md.
//
// It builds the AgentStatus-Auth header for section 4 request signatures and
// provides an http.RoundTripper that signs every request and applies section 6
// TLS certificate pinning or standard validation. The package depends only on
// the Go standard library.
//
// This package is unstable until 1.0 (M6). Its API may change without
// compatibility guarantees before then.
package rosterauth
