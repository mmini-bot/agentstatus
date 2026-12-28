// Package roster implements client-side parsing, canonical acceptance and
// lookup of version 1 AgentStatus rosters as specified in docs/roster-spec.md.
//
// It provides roster document parsing, the section 3.8 acceptance rules with
// anchor and previous-roster chaining, immutable verified snapshots, and
// lookups for nodes, agents, credentials, revocations and TLS pins. The
// package depends only on the Go standard library.
//
// This package is unstable until 1.0 (M6). Its API may change without
// compatibility guarantees before then.
package roster
