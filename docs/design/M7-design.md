# M7 design note: two-node agentstatus 1.0.1 pilot gaps

Status: design only, no code changes. Baseline is agentstatus 1.0.1, schema v1 frozen, no new dependency; commands use the existing offline toolchain.

## 1. Gap 1: static registration cannot re-attach after wrapper restart

### Current failure path

A static registration with no `agent_pid`/`agent_start` becomes a
`serve.Config` with `AgentPID == 0`. The first adapter `hello` reaches
`adapter.Ingest.OnAdapterHello`, binds the declared PID after
`adapter.CheckProcess` verifies it alive, calls `endpoint.Store.SetProcess`, and
`ExportPersisted` writes `pid`, `expected_start`, `gone` and snapshot data to
`state.json`. After the wrapper exits, `Endpoint.checkProcess` calls
`Store.ObserveProcess(ProcessObservationGone, ...)`; `markGoneLocked` freezes
the gone snapshot and starts the 24h retention timer, leaving the old identity
in `state.json`.

A new wrapper on the same `adapter.sock` is then rejected in
`Ingest.OnAdapterHello`: `monitoredPID` is the old PID from
`Store.ProcessIdentity`, so `reqPID != monitoredPID` returns
`agent_pid does not match monitored process` before the gone branch.
Restarting `serve` does not help because `persistedMatchesConfiguredIdentity`
returns true when `configuredPID <= 0`, so `Store.RestorePersisted` restores
the old PID/start and gone state; `cleanupEndpointDirForRestart` removes PID,
identity, socket and marker files but not `state.json`. When retention elapses,
`serve` writes `retention.expired` and exits 75; `supervisor.retire` removes the
static entry from `s.agents` and deletes the agent directory, so a still-present
static registration is not respawned until the supervisor restarts.

### Identity modes, states and exact lifecycle rules

- **Pinned**: static registration with `agent_pid`/`agent_start`, or any
  dynamic registration. The `(pid, start_token)` identity is fixed for the
  endpoint lifetime; existing behaviour is unchanged.
- **Elastic**: static registration with both fields absent. The supervisor sets
  additive `serve.Config.ReattachOnGone = true` (JSON `reattach_on_gone`, CLI
  `--reattach-on-gone`); standalone `serve` defaults false. Eligibility comes
  from the static source, never from a persisted `registration.json`.

States for one incarnation, with identity pair `I = (pid, start_token)`:

| State | Meaning | Allowed transitions |
|---|---|---|
| `U` unbound | Elastic, no bound process; availability `unknown` | `U -> B` on valid hello with live PID/token |
| `B(I)` bound | Process verified/being verified; hello/heartbeat accepted | `B -> G` on confirmed absence or start mismatch; same-identity reconnect stays `B` |
| `G(I)` gone | Frozen gone snapshot, `goneAt` set, retention running | `G -> B(I')` elastic re-attach; `G -> R` on retention; old `I` may still send terminal hello for exit metadata |
| `R` retired | Marker written, endpoint exits | Static: supervisor creates a fresh endpoint (`U` or pinned per config); dynamic: registration removed |

- **Re-attach during gone retention:** only an elastic `G` endpoint (or one whose
  old identity is freshly confirmed `ProcessObservationGone`) accepts a hello
  with a different live `agent_pid` and without `retention.expired`. The new
  PID must be `ProcessObservationAlive` by `adapter.CheckProcess`; an optional
  `agent_start` must match the observed token, otherwise the OS token is bound.
  Identity comparison is the `(pid, start_token)` pair, so a new process reusing
  the old PID with a new token is a new incarnation.
- **While the old process is alive or unverifiable** no re-attach occurs: a
  different PID keeps `agent_pid does not match monitored process`; an
  unverifiable old identity gets a new rejection below.
- **In-place reset:** add `Store.ResetForReattach(pid, start, at)` rather than
  weakening `SetProcess` (which stays a no-op when gone). Clear `gone`/`goneAt`,
  process evidence, heartbeat/activity, progress, process-derived runtime
  (`pid`, `started_at`, `exit_code`, `signal`, `rss_bytes`, model/version),
  sensitive and withheld state; set the new identity and availability
  `unknown`; re-apply configured `harness`/`host` with `SetRuntimeInfo`.
- **Terminal hello:** a late hello with old `G` identity and matching start
  token keeps the v1 terminal path for exit metadata. A dead new PID is rejected
  so it cannot extend retention.
- **Persistence:** `PersistedState` keeps `PID`, `ExpectedStart`, `Gone`,
  `GoneAt`; no new wire/status schema is needed. Force a state write on first
  bind, re-attach and gone transition (not only the 5s interval). A fresh
  endpoint generation removes `state.json` with `endpoint.json`, PID files,
  sockets and marker; extend `cleanupEndpointDirForRestart` (or a new helper)
  to remove `layout.StateFile`. `serve` restart before retention restores `Gone`
  and original `goneAt`, preserving remaining retention and elastic eligibility.
- **Retirement:** on retention expiry, dynamic registrations retire as today
  (index entry, runtime dir and persisted `registration.json` removed). A static
  registration is desired state: keep it in `s.agents`; stop the old endpoint,
  remove the full runtime state including `state.json` and marker, keep the
  effective listen/index entry, reset `agentState`, clear backoff/failures and
  spawn a fresh `serve`. Elastic static starts `U`; pinned static starts pinned
  to config. A supervisor restart with the marker takes the same fresh path.
- **Open subscriptions:** in-place re-attach keeps the process, listener and MCP
  sessions; the `Store` version bump notifies open `status://self` subscriptions
  with the new snapshot. Old sensitive data was already dropped at gone and is
  never resurrected. No reconnect is required. Static respawn and dynamic
  retirement close sessions/SSE streams; clients reconnect and resubscribe.

### Identity pinning and additive rejection reasons

While `(pid, start_token)` is verified alive, every hello with another PID or
token is rejected and `CheckProcess`/`ProcessAlive` still reject PID reuse by
token. Elastic mode narrows pinning from registration lifetime to one process
incarnation: the slot is released only after the bound process is positively
confirmed gone, so no live monitored process is replaced. Residual property:
during gone retention any same-UID local process may claim an unbound static
slot with its own verified live identity; deployments that must prevent this
should set an explicit `agent_pid`. Pinned registrations keep lifetime pinning.

All existing v1 rejection strings are unchanged. Add these whole-hello
rejections (rejected path `["hello.agent_pid"]`) to `docs/schema-v1.md` and the
generated adapter tables:

| New additive reason | Trigger |
|---|---|
| `re-attach not allowed for pinned agent identity` | New PID/start after gone on a pinned endpoint |
| `cannot confirm monitored process is gone for re-attach` | Old identity observation is unknown/unverifiable |
| `new agent process is not alive for re-attach` | Elastic re-attach names a PID/token confirmed gone |
| `re-attach not allowed after retention expired` | Hello races shutdown after the marker is written |

Existing reasons still cover live mismatch (`agent_pid does not match monitored
process`, `agent_start does not match process`), fixed-config mismatch
(`agent_pid does not match registration`) and missing terminal identity.

## 2. Gap 2: dynamic registration cannot use the roster backend

### Current failure path

`supervisor.Options` has only `TokenFile`, `TLSCertFile` and `TLSKeyFile`
defaults, applied by `defaultRegistration`. `Registration` and
`RegisterRequest` have TLS/token fields and `Policy *serve.PolicyRef` but no
flat roster fields; `registerCLI` has neither roster flags nor a way to send
`Policy`. Static files can use `policy: {backend: "roster", ...}`, but dynamic
registration cannot. Such an endpoint starts with no roster and usually plain
HTTP (`http://<IP>:<port>`); `serve.prepareTransport` refuses roster without
TLS, and a roster client requires HTTPS, node pin and matching audience. Missing
or mismatched agent entries fail in `RosterProvider.expectedAudienceFromSnapshot`
with `bad_audience`.

### Recommended configuration surface

- Add `RosterFile`, `AnchorFile`, `NodeID`, `ScopeTable map[string]int`,
  `RoleBaseline map[string]int`, `RosterSkew serve.Duration`, `NonceCapacity`,
  `NoncePerNodeCapacity`, `RequestBodyLimit`, `SuppressErrorCodes` to
  `supervisor.Options`, `Registration` and `RegisterRequest` (same names as
  `serve.Config` flat fields).
- Add `supervise` flags matching `serve`: `--roster`/`--roster-file`,
  `--roster-anchor`/`--anchor-file`/`--anchor`, `--node-id`, repeatable
  `--scope name=level` and `--role-baseline role=level` (reuse
  `parseLevelMapFlags`), `--roster-skew`, `--nonce-capacity`,
  `--nonce-per-node-capacity`, `--request-body-limit`,
  `--suppress-error-codes`. Add the same flags to `register` and keep its
  existing `--tls-cert`/`--tls-key`.
- In `defaultRegistration`, start from supervisor defaults, then apply
  per-registration non-zero scalar/string values; a non-nil per-registration map
  replaces the default map. Explicit static-token `Policy`/`TokenFile` suppresses
  inherited roster defaults for that registration; roster+token for one endpoint
  is rejected. Copy merged values in `buildServeConfig` and compare them in
  `sameEndpointConfig`; persisted dynamic `registration.json` retains them.
- Validate before spawn: any roster-selected endpoint requires valid `node_id`,
  roster file, anchor file and a complete TLS cert/key pair (supervisor default
  or per-register override). Missing values fail `supervise` startup or
  `register` with a clear reason and never bind plain HTTP; `serve` transport
  checks remain the final guard.

### Dynamic agent ownership

Roster agents are coordinator-signed; the node must not hold a coordinator key,
so dynamic registration cannot invent or edit roster entries. Recommended rule,
documented as a limitation: **accept a dynamic `agent_id` only if it already
exists in the currently verified roster, `agent.Node` equals the configured
`node_id`, and the node has a valid `listen`**. The operator ensures the id
exists with `roster agent add` and a signed/distributed roster before calling
`register`; auto-provisioning needs a new online signing path and is out of
scope.

Enforce at `supervisor.handleRegister` before `initFreshState`/spawn through a
shared helper such as `policy.CheckRosterAgentOwnership` (using
`roster.ParseAnchor`, `roster.NewVerifier` and `Snapshot.AgentByID` with the
same skew/canonical/fork/expiry checks as `policy.NewRosterProvider`). Reject
invalid/unavailable rosters and missing/unowned agents with additive control
replies such as `roster_unavailable` and `roster_agent_not_owned`. Keep endpoint
enforcement in `RosterProvider.expectedAudienceFromSnapshot`, `Authorize` and
`transport.authorizeRoster` (self-signed pin check): a later roster that removes
or reassigns the agent makes requests fail closed with 401 `bad_audience` until
fixed. Dynamic TLS defaults must carry the certificate whose SPKI pin is in the
owned node's roster entry; dynamic `--listen` must be reachable at the node's
roster `listen` (or through an operator proxy).

## 3. Files likely to change and test matrix

| Area | Files / symbols |
|---|---|
| Endpoint state | `internal/endpoint/state.go` (`Store.ResetForReattach`, gone/withheld clearing), `internal/endpoint/persist.go` |
| Adapter/schema | `internal/adapter/ingest.go` (`Ingest.OnAdapterHello`, `IngestConfig.ReattachOnGone`), `internal/adapter/schema.go`, generated `docs/adapters.md`, `docs/schema-v1.md` |
| Endpoint process | `internal/serve/config.go` (`Config.ReattachOnGone`), `internal/serve/serve.go` (restore, forced persist, retention, roster preflight), `internal/serve/transport.go` |
| Supervisor | `internal/supervisor/config.go` (`Registration`, `RegisterRequest`, `Options`, `defaultRegistration`), `internal/supervisor/supervisor.go` (`buildServeConfig`, `loadAndAdopt`, `cleanupEndpointDirForRestart`, `retire`, `handleRegister`, static respawn) |
| Policy/ownership | `internal/policy/roster.go` (shared ownership/snapshot helper) |
| CLI/docs | `cmd/agentstatus/serve_cli.go` (`superviseCLI`, `registerCLI`), `cmd/agentstatus/main.go` usage, `README.md` if surface documented |
| Tests | `internal/endpoint/*_test.go`, `internal/adapter/*_test.go`, `internal/serve/*_test.go`, `internal/supervisor/*_test.go`, `cmd/agentstatus/*_test.go` |

| # | Test case | Expected |
|---|---|---|
| G1-1 | Elastic static first hello binds PID/start; same identity reconnects | Accepted; identity persisted |
| G1-2 | Different live PID/start while old alive; pinned registration | Existing v1 rejection; fixed pinning unchanged |
| G1-3 | Old exits to gone, new live wrapper attaches within retention | Accepted via `ResetForReattach`; new identity persisted; old sensitive/progress gone |
| G1-4 | Same after `serve` restart and supervisor restart (adopt or respawn) | Allowed while original `goneAt`+retention remain |
| G1-5 | Dead new PID, unverifiable old identity, pinned post-gone, post-retention race | Rejected with the four additive reasons; no retention extension |
| G1-6 | Static vs dynamic retention expiry | Static removes old state (`state.json` included) and respawns fresh endpoint same listen; dynamic removes registration/runtime dir |
| G1-7 | Open subscription across in-place re-attach and across respawn | Version update without reconnect; respawn closes old stream; old sensitive never reappears |
| G1-8 | Schema/adapter drift for new reasons | Existing v1 strings unchanged; additive reason docs pass drift tests |
| G2-1 | `supervise` roster defaults reach static/dynamic `config.json`; overrides/maps/conflict | Merged as specified; token+roster conflict rejected |
| G2-2 | Dynamic owned agent with TLS defaults; signed roster request | Starts HTTPS/roster; request reaches expected level |
| G2-3 | Missing agent, other owner, invalid/expired roster, missing TLS/node id | Rejected before spawn with clear reason; no orphan endpoint |
| G2-4 | Later roster removes/reassigns dynamic agent | Endpoint fails closed `bad_audience`; new register rejected |

Commands: `GOTOOLCHAIN=go1.26.12 GOPROXY=off GOFLAGS=-mod=vendor go test ./internal/adapter ./internal/endpoint ./internal/serve ./internal/supervisor ./cmd/agentstatus` and `GOTOOLCHAIN=go1.26.12 GOPROXY=off GOFLAGS=-mod=vendor go test ./...`.

## 4. Open questions and recommended defaults

1. **Elastic opt-in:** only static registrations omitting both `agent_pid` and `agent_start`; supervisor derives `ReattachOnGone=true`, standalone `serve` defaults false.
2. **Retention on re-attach:** reset to full configured retention for the new incarnation; a dead new PID must not reset it.
3. **Static retention expiry:** respawn a fresh endpoint for a still-registered static agent (same effective listen/URL, fresh runtime dir); dynamic registrations retire and require a new `register`.
4. **Subscriptions:** keep open on in-place re-attach; close on endpoint respawn/retirement and require resubscribe.
5. **Snapshot reset:** clear progress, process-derived runtime/exit metadata, sensitive/withheld state; retain configured harness/host; availability `unknown` until fresh hello/heartbeat.
6. **Roster ownership:** require a pre-provisioned agent in the verified roster owned by `node_id`; no dynamic roster mutation; changes only through a new signed roster.
7. **Merge precedence:** per-register non-zero fields override supervisor defaults; per-register maps replace default maps; explicit static-token policy suppresses inherited roster defaults; roster+token conflicts fail closed.
8. **Roster defaults:** require `node_id`, roster/anchor paths and TLS pair; defaults skew 60s, nonce capacity 65536, per-node 4096, body limit 1 MiB (matching `policy.NewRosterProvider`); fail startup on incomplete defaults.
9. **Roster reload/retirement:** validate ownership at `register`; let endpoints reload/fail closed on roster changes; do not proactively retire running endpoints in M7.
10. **Listen vs roster `listen`:** reject or warn when dynamic effective `listen` differs from the owned node's roster `listen`; roster clients dial `roster.ResolveAgentNode`'s node address unless proxied.
