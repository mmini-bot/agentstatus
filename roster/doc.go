// Package roster implements client-side parsing, canonical acceptance and
// lookup of version 1 AgentStatus rosters as specified in docs/roster-spec.md.
//
// It provides roster document parsing, the section 3.8 acceptance rules with
// anchor and previous-roster chaining, immutable verified snapshots, and
// lookups for nodes, agents, credentials, revocations and TLS pins. The
// package depends only on the Go standard library.
//
// The roster wire format is frozen at version 1 (see docs/schema-v1.md and
// docs/roster-spec.md); additive optional members are allowed within version 1.
package roster
