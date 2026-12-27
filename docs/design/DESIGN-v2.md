# agent-status: Design Document (Revision 2)

Status: Approved 2026-12-27
Licence: pending decision (MIT proposed)
Repository: public

## Decision record (2026-12-27)

The maintainer reviewed this revision and the ten open questions in section 11.

- **Q1 Discovery:** accepted as recommended: no registry in the core; the optional
  per-host directory resource stays off by default. In addition, because this is
  an open-source project, the roster format the roster backend depends on must be
  published as a written standard, and the repository must show users how to
  create and maintain a roster (documentation plus a small helper command).
- **Q2-Q10:** accepted as recommended. One process per agent; no OAuth backend
  in 1.0; `gone` endpoints retained 24 hours; sensitive data dropped when the
  agent is gone; level 0 hides existence; hang threshold 10 minutes; clock-skew
  window 60 seconds; no Windows support before 1.0; the official Go MCP SDK is
  the single accepted dependency, vendored and isolated behind
  `internal/mcpserver`.
- **Roadmap additions:** after 1.0, add Windows support. Adapters: the first
  reference adapter is for Hermes Agent; the second is for DeepSeek Harness.


## 1. Summary

agent-status is a small open-source service that reports the live status of AI agent processes. Each agent gets its own status endpoint, which is a Model Context Protocol (MCP) server. Trusted peers connect to it as MCP clients. The project has no central registry and no default aggregation. If someone wants a fleet-wide view, they build it as a separate consumer that calls the per-agent endpoints one by one, under the same permission rules as any other caller.

This revision changes three things from the previous round:

1. **Topology:** a central registry is replaced by per-agent MCP servers, started by a host supervisor.
2. **Access control:** access is decided by permission, not by network segment. A pluggable policy provider interface ships with two backends: a roster-backed backend that reuses the sibling project's permission model, and a static-token backend for single-host use.
3. **Field filtering:** what a caller sees depends on their permission level. Sensitive fields go only to named holders.

These parts carry over from the previous round: per-field visibility levels, effective availability, reject-don't-mask redaction with a known-bad corpus, failure semantics, milestones, and open questions.

## 2. Goals and Non-Goals

### Goals

- Answer "is this agent alive, working, stuck, or gone, and what is it doing?" for an authorised peer, in under a second.
- Work for a single developer on one machine with no extra infrastructure.
- Fit into multi-host deployments that already use the sibling project's roster, without a second permission system.
- Never return private data to an unauthenticated caller. Never return sensitive data to anyone except a named holder.
- Report correctly when the agent has crashed, hung, or lost its adapter. A dead agent must never look healthy.

### Non-Goals

- Global aggregation, dashboards, or alerting. These are consumers, not part of the core.
- Controlling agents: no start, stop, or message tools. The endpoint is read-only.
- Storing conversation history. The highest level exposes summaries only.
- Inventing a new identity or key-distribution system.

## 3. Architecture Overview

```
+---------------------------- host ----------------------------+
|                                                              |
|  harness A          harness B           arbitrary command    |
|  +---------+        +---------+         +---------------+    |
|  | agent 1 |        | agent 2 |         | agent 3       |    |
|  +----+----+        +----+----+         +-------+-------+    |
|       | adapter          | adapter              | wrapper    |
|       v                  v                      v            |
|  +----------+       +----------+         +----------+        |
|  | endpoint |       | endpoint |         | endpoint |        |
|  |  (MCP)   |       |  (MCP)   |         |  (MCP)   |        |
|  +----+-----+       +----+-----+         +----+-----+        |
|       ^                  ^                    ^              |
|       +---------- supervisor (one per host) --+              |
+-------|------------------|--------------------|--------------+
        |                  |                    |
   MCP clients (trusted peers, a fleet-view consumer, local tools)
```

There are four components. All of them ship in one binary, `agentstatus`, as subcommands:

- **Endpoint** (`agentstatus serve`): one process per agent. It is an MCP server. It holds the latest status snapshot for exactly one agent. It computes effective availability, applies policy, filters fields, and answers MCP requests. It runs separately from the agent so that it can report the agent's death.
- **Adapter**: harness-specific code that feeds status into the endpoint. Adapters talk to their endpoint over a local Unix domain socket using a small line-delimited JSON protocol (section 6). An adapter can be built into a harness, run as a sidecar, or be the generic wrapper.
- **Generic wrapper** (`agentstatus run -- <command>`): an adapter for harnesses that have no integration. It launches the command, tracks the process, and reports process-level availability plus output-activity signals. On its own, this is enough for the first slice.
- **Supervisor** (`agentstatus supervise`): one per host. It starts, restarts, and retires endpoint processes. It does not read or aggregate status.

### 3.1 Why one endpoint process per agent

The maintainer's decision says each agent exposes its own endpoint. We implement that literally, as one OS process per agent, rather than one multi-tenant host process with many virtual servers. The reasons:

- **Fault isolation:** a panic or memory leak caused by one agent's adapter traffic cannot affect another agent's endpoint.
- **Per-agent policy and listen configuration** falls out naturally. Different agents on one host can have different holders.
- **Simple model:** the address and the identity of an endpoint are the agent's own, so authorization audience binding (section 5.4) is unambiguous.

The cost is a few megabytes of resident memory per agent. That is acceptable at the expected scale of tens of agents per host. Section 11 discusses the alternative.

### 3.2 Supervisor behaviour

The supervisor learns about agents in two ways:

1. **Static registrations:** JSON files in a configuration directory, one per agent. Each gives the agent ID, harness kind, listen address, policy backend reference, and retention settings.
2. **Dynamic registrations:** a harness that launches an agent calls `agentstatus register` (or speaks the same request directly) over the supervisor's local control socket. The request carries the agent ID, the agent PID, and the PID start time. The control socket is owner-only (mode 0600) and checks peer credentials (SO_PEERCRED on Linux), so only processes running as the configured user can register agents.

For each registration, the supervisor:

- Allocates a listen address, from a configured port range or an explicit address. It also creates the adapter socket under a private runtime directory.
- Spawns `agentstatus serve` with a generated configuration and its own process group.
- Restarts the endpoint with exponential backoff (1s doubling to 60s) if it exits unexpectedly. After 10 failures in 10 minutes it marks the registration failed and logs the reason.
- Writes a local, owner-readable index file that maps agent IDs to endpoint addresses. This is for local tooling only and is not served on the network.
- Retires the endpoint once the agent is gone and the retention period has passed (section 7).

The supervisor can run under any init system. A systemd unit file and a launchd plist ship in `contrib/`. If the supervisor itself dies, endpoints keep running. On restart, the supervisor re-adopts them through PID files in the runtime directory. Endpoints never depend on the supervisor to answer requests.

### 3.3 Several harnesses on one host

Harnesses differ in what they can report. The adapter protocol has one required message, `heartbeat`, and several optional ones (`progress`, `runtime`, `summary`, `work_items`, `operator`). The endpoint records which signals each adapter has declared. Effective availability uses only declared signals. For example, the generic wrapper never claims to know about progress, so a missing progress update cannot make its agent look hung.

## 4. MCP Surface

The endpoint is a standard MCP server with two transports:

- **Streamable HTTP**, for peers. TLS is required whenever the bind address is not loopback.
- **stdio**, for local clients that start `agentstatus serve --stdio --attach <agent-id>` themselves. This connects to an existing endpoint's state, read-only, through the endpoint's local socket.

It exposes:

| Kind | Name | Description |
|---|---|---|
| Resource | `status://self` | The filtered status snapshot as JSON. Supports subscription; `notifications/resources/updated` fires when the snapshot changes, at most once per second. |
| Tool | `get_status` | Returns the same snapshot. Optional `fields` argument narrows output (it can never widen it). Provided because some clients handle tools better than resources. |
| Tool | `whoami` | Returns the caller's authenticated principal, effective level, and credential expiry. Returns nothing else. It helps debug "why can't I see X" without guessing. |

There are no write tools and no prompts. Server info (name, version, protocol version) is the only thing available before authentication.

### 4.1 Status snapshot

Example at the highest level:

```json
{
  "schema": 1,
  "agent_id": "agent-7f3a",
  "level": "holder",
  "availability": {
    "effective": "busy",
    "since": "2026-12-27T10:14:03Z",
    "heartbeat_age_ms": 1840,
    "process": "running",
    "hang_suspected": false
  },
  "progress": {
    "phase": "testing",
    "step": 14,
    "steps_total": 20,
    "last_progress_age_ms": 9200
  },
  "runtime": {
    "harness": "generic-wrapper",
    "harness_version": "0.3.0",
    "model": "example-model",
    "host": "build-node-2",
    "pid": 41822,
    "started_at": "2026-12-27T09:02:11Z",
    "rss_bytes": 512000000
  },
  "sensitive": {
    "conversation_summary": "Refactoring the parser module; tests 14 of 20 pass.",
    "work_items": ["issue#123"],
    "operator": "on-call operator name"
  },
  "withheld": []
}
```

The `withheld` array lists field paths that exist but were rejected by redaction (section 8). It names fields only and never includes content.

## 5. Permission Model

### 5.1 Levels

| Level | Name | Adds |
|---|---|---|
| 0 | none | Server info only. No agent ID, no availability. |
| 1 | presence | `agent_id`, `availability.effective`, `availability.since` |
| 2 | progress | Full `availability` block, `progress` block |
| 3 | runtime | `runtime` block |
| 4 | holder | `sensitive` block |

Each level includes everything below it. Every field in the schema has a fixed level, assigned in code by a single table (`fields.go`). A unit test fails if any schema field is missing from the table. Unknown fields from adapters are rejected at ingestion, so they cannot be served by accident.

Level 0 deliberately hides even the agent ID and whether the agent is alive. To an unauthenticated caller, the existence of an agent is private.

### 5.2 Policy provider interface

```go
type Principal struct {
    ID       string    // stable identity, e.g. node ID or token name
    Holder   bool      // explicitly named holder for this agent
    NotAfter time.Time // credential expiry
}

type Decision struct {
    Level  Level
    Until  time.Time // re-evaluate no later than this
    Reason string    // logged, never returned to the caller
}

type PolicyProvider interface {
    // Authenticate verifies the request. Returns ErrUnauthenticated
    // for missing or invalid credentials; never panics on input.
    Authenticate(ctx context.Context, r *Request) (Principal, error)
    // Authorize maps a principal to a level for this agent.
    Authorize(ctx context.Context, p Principal, agentID string) (Decision, error)
}
```

`Request` contains the method, path, selected headers, a hash of the body, and the endpoint's audience string. The endpoint enforces these invariants no matter which backend is in use:

- Any error from either call yields level 0. The system fails closed.
- Level 4 requires `Principal.Holder == true`. A backend that returns level 4 without this flag is capped at 3, and the endpoint logs a warning.
- `Decision.Until` is capped at the credential's `NotAfter`. Long-lived subscriptions re-authorize when `Until` passes. If the level drops, the next notification is filtered at the new level. If it drops to 0, the subscription is closed.

### 5.3 Static-token backend

This backend is for single-host use and for the first slice.

- A JSON file lists entries of the form `{name, sha256_of_token, level, agents, holder_for, not_before, not_after}`.
- Tokens are presented as `Authorization: Bearer <token>`. The backend hashes them and compares with `subtle.ConstantTimeCompare`.
- `holder_for` lists the agent IDs for which this token is a named holder. A token is never a holder by default.
- The file is reloaded on SIGHUP or when its modification time changes. Deleting an entry revokes it on the next request.
- Tokens are generated by `agentstatus token new`, which prints the token once and stores only its hash.

### 5.4 Roster-backed backend

This backend reuses the sibling project's model and adds no concepts of its own:

- **Roster:** a coordinator-signed document listing nodes, their Ed25519 public keys, and their roles. The backend loads it from a file path or local URL, verifies the coordinator signature against a configured coordinator public key, and checks the roster's version and validity window. An expired or unverifiable roster yields level 0 for everyone; the last good roster is not silently kept past its expiry.
- **Per-request authentication:** the caller signs a canonical string with its node key. The string covers method, path, body hash, timestamp, nonce, and audience. The audience is this endpoint's agent ID plus host, so a signature captured for one agent cannot be replayed against another. The timestamp must be within a skew window (default 60s), and a bounded nonce cache rejects replays inside the window. The canonical string format is exactly the sibling project's. We do not define a variant.
- **Scoped credentials:** credentials issued under the sibling model carry scope, not-before and not-after, and can be revoked. The backend maps a credential scope to a level through a small configured table (for example, scope `status.read.progress` maps to level 2). Revocation lists are read from the same source as the roster and checked on every request.
- **Named holders:** level 4 requires that the credential explicitly names the caller's node ID as a holder for this agent ID. Role membership alone never grants holder access, which matches the sibling rule that sensitive data goes only to named holders.

The backend is written against the sibling project's published wire format and test vectors. It does not import the sibling's code. The vectors are copied into `testdata/roster/` under their original licence notice, and CI checks that we accept every valid vector and reject every invalid one. This keeps agent-status standalone while guaranteeing interoperability.

### 5.5 Transport security

Signatures prove identity but do not hide content. Non-loopback HTTP listeners require TLS. With the roster backend, the endpoint's certificate can be self-signed and pinned by a fingerprint published alongside the agent's address. With static tokens, any certificate the operator provides works. Plain HTTP is allowed only on loopback, and only with the static-token backend.

## 6. Adapter Protocol

Adapters send line-delimited JSON over the endpoint's Unix socket. The socket is mode 0600 and checks peer credentials. Example:

```json
{"type":"hello","adapter":"generic-wrapper","version":"0.3.0","signals":["heartbeat","process"],"agent_pid":41822,"agent_start":"..."}
{"type":"heartbeat","seq":1051,"state":"busy"}
{"type":"progress","phase":"testing","step":14,"steps_total":20}
{"type":"summary","text":"..."}
```

Rules:

- `hello` must come first and declares the signals the adapter will send. Messages for undeclared signals are rejected.
- Each message is validated against the schema. Every string field has a length limit, and the summary is capped at 2 KiB.
- The endpoint replies `{"ok":true}` or `{"ok":false,"rejected":["sensitive.conversation_summary"],"reason":"redaction"}`. Adapters therefore learn about rejections immediately and can fix their output.
- The endpoint records the adapter's own PID (from peer credentials) separately from the agent PID. Adapter death and agent death then stay distinguishable.

## 7. Effective Availability and Failure Semantics

### 7.1 Inputs

- **Heartbeat age:** time since the last heartbeat. Thresholds are per harness, default `stale = 15s` and `lost = 60s`.
- **Process existence:** checked every 2s by PID *and* process start time, using `/proc/<pid>/stat` on Linux and `proc_pidinfo` on macOS, so a reused PID is never mistaken for the agent.
- **Hang detection:** if the adapter declared `progress`, "busy, with no progress change for longer than `hang_after`" (default 10 min) sets `hang_suspected`. For the generic wrapper, the hang signal is "busy, no output written and CPU time unchanged for `hang_after`".
- **Adapter liveness:** whether the adapter's PID is alive and its socket is connected.

### 7.2 States

| Effective state | Condition |
|---|---|
| `available` | Process alive, heartbeat fresh, adapter reports idle |
| `busy` | Process alive, heartbeat fresh, adapter reports busy, no hang |
| `stalled` | Process alive, heartbeat fresh, hang suspected |
| `unresponsive` | Process alive, adapter alive, heartbeat older than `lost` |
| `unobserved` | Process alive, adapter dead or disconnected |
| `gone` | Process does not exist (or PID start time mismatch) |
| `unknown` | Endpoint has not received `hello` yet or has no PID |

Rules for computing the state:

- The rules are applied top to bottom, and the most pessimistic matching rule wins.
- No combination of stale inputs ever yields `available` or `busy`.
- A heartbeat aged between `stale` and `lost` keeps the adapter's reported state but sets `heartbeat_age_ms` so level-2 callers can judge it themselves.

### 7.3 Failure cases

- **Agent crash:** the state becomes `gone` within one process-check interval. The endpoint keeps serving, with the last snapshot frozen and marked `gone`. The exit code and signal are reported at level 3 when the wrapper knows them. Sensitive fields are dropped from memory at the moment the agent is seen gone; holders get `withheld: ["sensitive"]` with reason `agent_gone`. After the retention period (default 24h) the supervisor stops the endpoint, and its address refuses connections. Clients must treat "connection refused" as `unknown`, never as `available`.
- **Agent hang:** the state becomes `stalled` or `unresponsive`. The endpoint does not kill the agent, because control is out of scope.
- **Adapter death:** the state becomes `unobserved`. The process check continues, so a later crash still becomes `gone`. A restarted adapter sends `hello` again and normal states resume.
- **Endpoint crash:** the supervisor restarts it. The last non-sensitive snapshot is persisted to the runtime directory (owner-only, at most every 5s) and reloaded. Sensitive fields are never written to disk. While restarting, peers get connection errors, which they must read as `unknown`.
- **Supervisor crash:** endpoints are unaffected and get re-adopted on restart.
- **Roster or token source unavailable:** every caller drops to level 0 until it is valid again. This failure is logged at error level.

## 8. Redaction: Reject, Don't Mask

The fields most likely to leak secrets are free text: the conversation summary, phase names, and work-item references. Policy is applied at **ingestion**:

1. Every incoming string runs through a detector set:
   - private key headers
   - common API key and token formats
   - JWT-shaped strings
   - credential-bearing URLs (`scheme://user:pass@`)
   - high-entropy runs above a threshold
   - long base64 and hex blobs
   - email addresses outside an allowlist of domains
   - configurable operator patterns
2. If any detector matches, the **whole field is rejected**. It is not stored, the adapter is told, and the field path appears in `withheld`. We never replace substrings with asterisks. Partial masking keeps the surrounding context, can miss encoded or split variants, and gives readers false confidence that the rest is clean.
3. Detectors run on normalised text, after Unicode NFKC normalisation, collapsing whitespace, and percent-decoding plus one level of base64 decoding of candidate runs, so simple encoding tricks do not get through.
4. Regular expressions use a linear-time engine (Go's RE2-based `regexp`), so a hostile adapter cannot cause catastrophic backtracking.

**Known-bad corpus in CI.** `testdata/redaction/bad/` holds synthetic secrets: fake keys in every supported format, plus variants that are split across lines, URL-encoded, base64-wrapped, padded with zero-width characters, and mixed case. Every entry must be rejected. `testdata/redaction/good/` holds realistic summaries that must be accepted, which keeps false positives visible. CI fails on any miss in `bad/`, and fails if `good/` acceptance drops below the recorded baseline. Every redaction bug report adds a corpus entry before the fix is merged. The corpus contains no real secrets. Any entry that resembles a real vendor format uses obviously invalid checksums.

## 9. Implementation Language

### 9.1 Comparison

| Criterion | Go | Rust |
|---|---|---|
| Static single binary | `CGO_ENABLED=0`, trivial | musl target, needs toolchain setup |
| Cross-compilation | `GOOS`/`GOARCH`, no extra tools | Per-target linkers or `cross`, container-based |
| Standard library coverage | HTTP server, TLS, Ed25519, JSON, process control, constant-time compare | No HTTP, TLS or Ed25519 in std; needs tokio, hyper/axum, rustls, ed25519-dalek, serde |
| Official MCP SDK | Yes | Yes (`rmcp`) |
| Dependency count | Core stdlib only; one SDK dependency | Dozens of transitive crates |
| Memory safety | Yes (GC) | Yes (ownership) |
| Contributor ramp-up | Low | Higher; async plus borrow checker |
| Sibling project alignment | Same language: shared review habits, test-vector tooling, possible future shared module | Interop through test vectors only |
| Build time in CI | Seconds | Minutes without caching |

### 9.2 Recommendation: Go

Go is the better fit. The reasons, in order of weight:

1. **The security-critical parts need only the standard library.** Ed25519 verification, TLS, constant-time comparison, HTTP, and linear-time regular expressions are all in Go's standard library. That means the code reviewers must trust is small and the supply-chain surface is minimal. In Rust the same parts depend on several third-party crates, however good they are.
2. **Rust's main advantage does not apply here.** Its benefit over Go is memory safety without a garbage collector and fine control over allocation. This is a small, I/O-bound daemon that handles a few requests per second. Go is already memory safe, and GC pauses do not matter at this scale.
3. **Alignment with the sibling project.** The roster backend must match the sibling's wire format exactly. Sharing a language means the same people can review both, and the test-vector harness can follow the same patterns.
4. **Operational simplicity.** Cross-compiling for linux/amd64, linux/arm64, darwin/amd64, and darwin/arm64 is a four-line Makefile target with no extra toolchains.

**On "standard library only".** The project keeps the stdlib-only rule for every package except the MCP protocol layer. That layer uses the official Go MCP SDK, pinned, vendored, and isolated behind an internal package (`internal/mcpserver`) that exposes only what we use. Hand-writing MCP means owning protocol version negotiation, the Streamable HTTP session rules, and future spec changes forever. That is a worse risk than one well-maintained, officially supported dependency. If the SDK ever becomes a problem, the isolation package lets us swap in a minimal in-house implementation of the subset we use (initialize, resources/read, resources/subscribe, tools/call) without touching anything else. Authentication does not go through the SDK's auth hooks. It runs as plain `net/http` middleware in front of the SDK handler, so the policy code stays pure stdlib.

### 9.3 What changes if Rust is chosen

- **Runtime:** everything becomes async on tokio. That includes the supervisor's process management (`tokio::process`), the adapter socket listener, and the process-existence poller.
- **Policy interface:** a trait with native `async fn` methods. `Principal` and `Decision` become owned types, to avoid lifetime coupling with request bodies.
- **Dependencies:** `rmcp`, `rustls`, `ed25519-dalek`, `serde`/`serde_json`, `regex`, `unicode-normalization`, `nix`. We would add `cargo-deny` and `cargo-vet` to CI to make up for the larger supply-chain surface, and the stdlib-only rule would be dropped.
- **Builds:** releases use `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` targets through container-based cross builds, plus native macOS runners. CI needs a build cache to keep times reasonable.
- **Sibling interop:** this would rely entirely on the vendored test vectors, with no chance of sharing code.
- **Unchanged:** the protocol, level table, state machine, redaction rules, corpus, and milestones stay the same. The design is deliberately language-neutral at its interfaces.

## 10. Milestones

**M1: Local wrapper slice (useful on its own).**
- `agentstatus run -- <command>` starts a command together with an embedded endpoint.
- Static-token backend, levels 0 to 2, stdio and loopback HTTP transports.
- States `available`, `busy`, `stalled`, `gone`, and `unknown`, from process checks plus output and CPU activity.

A developer can point any MCP client at a long-running agent and ask "is it alive and is it stuck?" No supervisor, no roster, no adapters needed.

**M2: Supervisor and adapter protocol.**
- `agentstatus supervise`, static and dynamic registration, restart backoff, re-adoption.
- Adapter socket protocol with `hello` and declared signals.
- Level 3, persisted non-sensitive snapshots, retention and retirement.
- Full failure semantics, including the `unresponsive` and `unobserved` states.

**M3: Redaction and holder level.**
- Ingestion-time detectors, `withheld` reporting, and the known-bad and known-good corpora in CI.
- Level 4 with static-token `holder_for`.
- Sensitive fields kept in memory only.

**M4: Roster backend.**
- Roster verification, per-request signatures with audience binding, nonce cache, scoped credentials, revocation, named holders.
- TLS requirement for non-loopback listeners, with certificate pinning.
- Sibling test vectors in CI.

**M5: Subscriptions and ecosystem.**
- Resource subscriptions with re-authorization on expiry.
- Adapter guide plus a reference adapter for one widely used open-source agent harness.
- An example fleet-view consumer in `examples/`, built as a separate binary that only uses the public MCP interface.

**M6: 1.0.**
- Freeze the schema (version 1) and adapter protocol.
- Security review and fuzzing of the adapter parser and auth middleware.
- Published threat model.

## 11. Open Questions

1. **How do peers discover endpoint addresses without a registry?**
   Recommended: discovery stays out of the core. With the roster backend, deployments publish agent addresses wherever they already publish node metadata. Optionally, the supervisor can serve a per-host MCP directory resource that lists agent IDs and addresses. It requires level 1 for each listed agent and filters the list per caller. It reads no status, so it is not an aggregator. Off by default.

2. **Should we use one multi-tenant process per host instead of one process per agent?**
   Recommended: no, keep one process per agent, as decided. Revisit only if a deployment runs hundreds of agents per host. The internal structure (one `Endpoint` value per agent) keeps that change cheap.

3. **Should we support the MCP specification's OAuth-based authorization?**
   Recommended: not in 1.0. Signed requests from the roster and static tokens cover the stated use cases. An OAuth resource-server backend can be added later as a third `PolicyProvider` without changing the core.

4. **How long should a `gone` agent's endpoint stay up?**
   Recommended: 24 hours by default, configurable per registration. This is long enough for a peer to see why an agent disappeared overnight, and short enough not to pile up stale endpoints.

5. **Should holders be able to read a sensitive summary after the agent is gone?**
   Recommended: no. Sensitive fields are dropped when the agent is seen gone. Anyone who needs post-mortem detail should get it from the harness's own logs, under that system's controls.

6. **Should level 0 reveal that an agent exists?**
   Recommended: no. Level 0 sees server info only. Revealing existence lets an attacker map agents across a network.

7. **What are the default hang thresholds?**
   Recommended: 10 minutes without progress while busy. Adapters can override per phase (for example, a long build phase can declare a longer threshold in its `progress` message, capped at 2 hours).

8. **What should the default clock-skew window be for signed requests?**
   Recommended: 60 seconds. Make it configurable, and log rejected requests that fall just outside the window so drift is visible.

9. **Should Windows be supported?**
   Recommended: not before 1.0. Process start-time checks and Unix socket peer credentials need platform-specific work. Linux and macOS cover the expected users.

10. **Should the Go MCP SDK dependency be accepted, given the stdlib-only goal?**
    Recommended: yes, as the single exception, vendored and isolated behind `internal/mcpserver` (section 9.2). Write the exception into `CONTRIBUTING.md` so it does not become a precedent.

## 12. Security Summary

- The design fails closed: any policy, roster, or credential error gives level 0.
- No private data at level 0. Sensitive data only for explicitly named holders, held only in memory, and dropped when the agent is gone.
- Redaction rejects whole fields at ingestion, is tested by a known-bad corpus in CI, and runs on linear-time regular expressions.
- Signed requests are bound to a specific agent endpoint, checked for clock skew and replay, and checked against revocation on every request.
- Endpoints are read-only and run in separate processes per agent. They do not need privileges beyond reading process information for their own user's processes.
- A dead, hung, or unobserved agent is never reported as `available`, and an unreachable endpoint must be read as `unknown`.
