# Changelog

All notable changes to this project are recorded here. The project follows the
milestones of the design document. The status snapshot schema, adapter socket
protocol and shim event schema are frozen at version 1; additive optional
members are allowed within version 1, while removals, renames or semantic
changes require a new schema version (see `docs/schema-v1.md` and
"Compatibility" in `docs/adapters.md`).

## 1.1.1

- Fix macOS attach launchd wrapper identity: when supervisor discovery binds a
  launcher/wrapper pid P and a verified same-user shim connects from a bounded
  parent-pid descendant Q of P, keep the bound P identity unchanged, attach the
  shim, upgrade the reported identity source to `peer_cred` with full
  observation, and do not re-hello or bump the generation. Unrelated live pids
  remain conflicts and failed required corroboration is still rejected. The
  initial supervisor discovery pass now runs before shim connections are
  served, so an observer restart rebinds the surviving wrapper P before a
  reconnecting descendant Q is admitted; Q attaches to P instead of becoming
  the reported identity (and corroboration-off unbound admission is unchanged).
  The accepted descendant pid and start token are persisted with the bound
  identity, restored only on a same-wrapper rebind, and cleared on exit or
  replacement, so a sibling descendant is rejected as a conflict after restart.
- Fix `doctor` endpoint_snapshot on roster-backed endpoints on Unix: the local
  status socket serves the non-sensitive snapshot (sensitive block cleared) to
  same-user peers when socket token auth is disabled, while cross-user peers,
  roster watch access and the Windows socketauth/roster-refusal path stay
  unchanged.
- Fix the generated launchd observer plist: `KeepAlive` is now
  `{SuccessfulExit=false}` so launchd restarts only after a non-zero exit and a
  clean exit 0 (lock held) no longer loops.

## 1.1.0

- Observer restarts keep hello.agent_started_at stable for the same harness
  identity: the bound start time is persisted in the observer state file and
  reused on same-H rebinds; legacy state without it stays unknown (the field
  is omitted so the endpoint keeps its fixed value) and malformed persisted
  timestamps fail closed.
- Attach-mode design (docs/design/M8-attach-design.md): the adapter can observe
  an externally supervised harness as a sibling observer service instead of
  wrapping its service definition. Slice 1 (Unix core):
  - new adapter `attach` subcommand: runtime dir, atomic owner-only discovery
    record, short event socket path with permission checks, single-instance
    lock, observer state file with generation counter, OS peer-pid verification,
    start-token double read bracketing the shim handshake, binding/reconnect/
    conflict/exit rules, 1s polling exit detection;
  - additive optional adapter-v1 members on hello/heartbeat (supervision,
    identity_source, observer_pid/start_token/instance, session_seq, generation,
    shim_connected, events_stale, conflict, shim_session/seq, dropped_events);
    parent mode output is byte-identical (fixture-tested);
  - Python shim dual mode: parent env path or install-time plugin config
    (shim_token, rendezvous) with reconnect backoff, 5s ping and a bounded
    non-blocking queue; single-record fallback requires the shim token env;
  - golden compatibility test with an unmodified previous decoder proves the
    pre-M8 endpoint rejects the new members (attach mode requires an upgraded
    endpoint; decoder tolerance ships in slice 2);
  - tests: state machine rows, forged pid/wrong token/missing hello/oversized
    frame/handshake timeout/zombie rejections, exit-after-drain interleaving,
    old-connection disconnect fencing, parent-sender fixture.

- Attach-mode follow-up (supervisor-only discovery, after the 1.1.0 review):
  - an unbound observer scans the native supervisor (systemd MainPID,
    launchctl, Windows process scan) every 2 s, binds a verified identity with
    identity_source "supervisor" and reports liveness_only/shim_missing until a
    shim connects; a later same-H shim upgrades the source in the existing
    session without a new hello or undeclared capabilities; stale scans are
    guarded by the generation counter; Windows scan excludes PID 0/4, session 0
    and system-service owners and fails closed on indeterminate same-session
    candidates;
  - docs updated (design 2.4/2.5, adapters.md 10.7, discovery prerequisites).

- Attach-mode slice 4b (fault-injection integration tests and liveness-only reporting):
  - observation "liveness_only" with shim_missing reporting while the bound
    harness still verifies live (returns to "full" on same-H reconnect); the
    endpoint stores and surfaces it without deriving liveness; fixes a monitor
    race that could mark an externally supervised agent unobserved before grace;
  - Unix integration and fault-injection tests with real processes: harness
    SIGKILL (poll exit_observed), observer SIGKILL grace expiry and same-H
    restart, harness death during grace, all six start orders, shim reconnect
    without re-hello, service-file rewrite, forged hellos, injected PID reuse,
    SIGSTOP/SIGCONT, plugin removal/reinstall, full-event-channel teardown;
  - CI: attach-integration job (ubuntu-latest), attach-darwin job
    (macos-latest running the adapter attach suite);
  - docs: adapters.md parent-to-attach upgrade, operator commands,
    liveness-only semantics and rollback; README attach section; design
    slice-status note closing M8.
- Review: cage Codex rounds 1-4, final PASS.

- Attach-mode slice 4a (Windows support):
  - Windows attach listener: loopback TCP 127.0.0.1:0 with a per-run token
    file under the protected owner-only DACL, transport "tcp" discovery
    record, LockFileEx single-instance lock, WSAPoll/WSARecv(MSG_PEEK)
    liveness probe;
  - peer identity via GetExtendedTcpTable with same-user SID check and
    fail-closed fallback behind explicit --identity-source token (requires
    corroboration); GetProcessTimes T0/T1 bracket around the shim handshake
    (preliminary shim_pid line in TCP mode); handle-based exit watcher with
    1 s polling fallback;
  - Windows shim: tcp discovery only, transport token + shim_token handshake,
    strict per-platform transport (Unix shim rejects tcp records);
  - Task Scheduler XML rendering plus schtasks registration (base trigger
    elements before extension, case-insensitive task-name collision guard,
    principal from process token SID), Windows doctor/migrate paths with ACL
    preflight;
  - CI: windows-latest job runs go vet ./... plus the Windows attach surface
    tests (socketauth, adapter attach Windows/TCP tests); full-suite Windows
    parity for the older packages is a separate follow-up; Windows-only tests
    and native ACL/probe tests; platform-aware private-file assertions.
- Review: cage Codex rounds 1-3, final PASS.

- Attach-mode slice 3 (Unix operator tooling):
  - supervisor corroboration for attach identities: --corroborate
    required|preferred|off (default required), --harness-ref; systemd MainPID
    and cgroup scope/uid validation on Linux, launchctl list plus bounded
    parent-pid walk on macOS; fail-closed when supervisor state is unreadable;
  - install-observer (our own launchd plist or systemd user unit only;
    --plan writes nothing; system scope prints the sudo commands),
  - doctor (lock, permissions, discovery record, live identity with current
    start token and peer-cred connection, corroboration, endpoint external
    with full observation; --json; non-zero on failure),
  - migrate (idempotent: plugin config observer-shim.json with redacted
    token output, observer definition installed not started, preflight of all
    targets including launchd log directory with case-folded darwin checks;
    never edits harness files or definitions).

- Attach-mode slice 2 (endpoint side):
  - adapters' new optional hello/heartbeat/runtime members accepted; parent-mode
    messages unchanged;
  - supervision "external": observer_pid must equal the adapter connection peer
    pid, observer_start_token verified, duplicate hello rejected, live-identity
    conflict fencing (identity_conflict while the old identity verifies live),
    exit_observed goes gone immediately, observer-down grace (default 300 s)
    with 5 s re-verification, elastic auto-enable scoped to external hellos,
    configured identity pins stay enforced;
  - additive snapshot fields and nested observer object (omitted in parent mode,
    progress level);
  - optional owner-only observer control socket (v1 line protocol, strict
    allowlist, bound to its hello, never changes liveness);
  - new config/CLI options observer_grace, observer_socket (disable supported),
    baseline agent directory selection preserved.

## 1.0.4

- Windows Hermes shim transport: CPython on Windows has no `socket.AF_UNIX`
  (the shim silently failed to connect and the sidecar stayed on
  generic-wrapper signals). On Windows the sidecar's shim event server now
  listens on loopback TCP (`127.0.0.1:0`) guarded by the same 256-bit token
  handshake (`AGENTSTATUS_HERMES_EVENTS=tcp://127.0.0.1:PORT`,
  `AGENTSTATUS_HERMES_EVENTS_TOKEN=<path>`); Unix platforms keep the Unix
  socket. Verified end-to-end on a real Windows host (harness 1.0.6, phase
  idle reported).
- Added a TCP token-handshake test for the shim event server.

## 1.0.3

- Windows runtime support: process identity, liveness sampling and termination via
  standard-library WinAPI; exclusive supervisor/serve locks; socket credentials as
  connection-bound token files created with an owner-only protected DACL; persistent
  supervised run via the contrib scheduled-task helper.
- Hermes shim: register hook handlers with the exact two-parameter signature
  `(ctx, event)` that the Hermes plugin SDK (`Plugin.on`) validates; the
  previous variadic wrapper was rejected at import time on a real Hermes Agent
  1.0.6 host ("expected (ctx: HookContext, event: ...)"), leaving the sidecar
  in generic-wrapper fallback.
- Hermes shim manifest: declare the twelve observer hooks in `provides_hooks`
  so `hermes plugins validate` accepts the plugin.
- Shim tests: the fake SDK now enforces the two-positional-parameter handler
  signature, so a regression fails in CI.

## 1.0.2


- Elastic static re-attach: static registrations omitting both `agent_pid` and
  `agent_start` derive `reattach_on_gone` (`serve` JSON `reattach_on_gone`,
  CLI `--reattach-on-gone`); a gone elastic endpoint accepts a verified live
  new process during retention via `Store.ResetForReattach`, clearing old
  progress, runtime, sensitive and withheld state while preserving configured
  harness/host and restarting full retention. Forced state persistence on first
  bind, re-attach and gone; fresh endpoint generations remove `state.json`;
  static retention expiry respawns a fresh endpoint on the same listen while
  dynamic registrations still retire; open subscriptions survive in-place
  re-attach and close on respawn/retirement. Added the four additive whole-hello
  rejection reasons (`re-attach not allowed for pinned agent identity`,
  `cannot confirm monitored process is gone for re-attach`, `new agent process
  is not alive for re-attach`, `re-attach not allowed after retention
  expired`) to `docs/schema-v1.md` and the generated adapter tables.
- Roster-backed dynamic registrations: `supervise` and `register` accept the
  flat roster/TLS/default flags and per-registration overrides with roster
  defaults merged into generated `config.json` and persisted dynamic
  `registration.json` (non-nil maps replace defaults; explicit static-token
  policy suppresses inherited roster defaults; roster+token conflicts rejected;
  incomplete defaults fail startup). `register` verifies the agent exists in
  the verified roster, is owned by the configured `node_id` and has a valid
  node listen, rejecting with `roster_unavailable` / `roster_agent_not_owned`
  before spawn; later roster changes make endpoints fail closed with
  `bad_audience`. Documented the dynamic ownership limitation and roster listen
  warning in the README.


Review follow-up also in 1.0.2: supervisor recovery retries a transient bind
failure on the same address with bounded backoff (reserving the agent id and
listen address while pending); roster verification history stays at its
original per-agent path and is preserved by every cleanup path; registration is
serialized per agent id; roster file reads and metadata probes use a bounded
four-slot pool with a two-second deadline and fail closed on saturation.

## M6 part 1: schema freeze and fuzzing

- Frozen version-1 contract in `docs/schema-v1.md`: status snapshot JSON per
  permission level (including `withheld` and `withheld_reason`), adapter
  socket messages and reply shapes with rejection reasons, and shim event
  schema version 1 including the optional `blocked` member.
- Golden snapshot JSON fixtures under `testdata/schema-v1/` enforced per level,
  schema-version constant checks, and a consumer check for schema 1.
- Native fuzz targets for the shim event line parser, adapter socket message
  decoder plus shared ingestion validator, request authentication header
  parser and signing-input builder, and roster JSON decoding and canonical
  encoding, seeded from the testdata corpus.
- CI fuzz job running the five native fuzz targets over their seed corpus only
  (`go test -run='^Fuzz'`); active mutation fuzzing with `-fuzztime` lives in a
  separate manual `workflow_dispatch` job.

## 1.0.1

- Security: subscriptions now record the node public key that authenticated the
  request; re-authorization fails closed to level 0 when that key is missing, is
  in revoked_keys, or is no longer the node's current key, so a key rotation or
  revocation closes open subscriptions (ARCH-542).
- Robustness: the public roster verifier no longer panics when used without
  NewVerifier on a roster carrying credentials; HTTP request bodies have a read
  timeout (default 10 s, configurable); CI runs the race detector over the
  concurrent core.

## 1.0 (M6)

- Schema version 1 and the adapter protocol are frozen: docs/schema-v1.md
  records the snapshot JSON per level, the adapter socket messages and reply
  shapes with every rejection reason, and the shim event schema v1; additive
  optional members remain allowed, removals or semantic changes need a new
  version.
- Native fuzz targets for the shim event parser, the adapter protocol decoder
  and shared validator, the request authentication header and signing input, and
  the roster decoder/canonical encoder; CI runs their seed corpora.
- Published threat model: docs/threat-model.md.
- Version string 1.0.0.

## M5: subscriptions and ecosystem

- Resource subscriptions on `status://self`: coalesced notifications (leading
  edge plus one trailing edge, at least one second between sends), per-level
  stable keys with volatile fields excluded, re-authorization at decision expiry
  and on policy change, level-drop filtering, level-0 closure, session and
  subscription limits, idle timeout, stdio attach baseline checks.
- `roster` and `rosterauth` public packages (stdlib only; version 1 wire format):
  roster verification and lookup, request signing and pinned TLS transport.
- `examples/fleetview`: separate binary that reads a roster, signs every
  request, pins TLS and queries agents over the public MCP interface (one-shot
  and `--watch`).
- `docs/adapters.md` and `agentstatus adapter-check` with generated message
  reference tables and a drift test.
- Reference adapter for Hermes Agent (`agentstatus adapter hermes`): Go
  sidecar, embedded stdlib-only Python shim, simulator, event fixtures,
  contract test and an optional build-tagged smoke test.

## M4: roster-backed policy backend and transport security

- `agentstatus serve` with a roster-backed policy provider: roster
  verification (canonical encoding, signatures, validity window, sequences, fork
  rule), per-request signed authentication (`AgentStatus-Auth`), bounded nonce
  cache, scoped credentials, revocation on every request, named-holder rule.
- `docs/roster-spec.md` (roster and request authentication, version 1) and
  helper commands to create and maintain a roster.
- Transport security: TLS 1.3 listeners, startup enforcement of the listener
  rules, per-connection SPKI pinning with no trust on first use, session
  resumption disabled, sanitized certificate errors.

## M3: redaction and the holder level

- Ingestion-time redaction: detectors over normalized text (NFKC, zero-width
  removal, collapsed whitespace, percent decoding, line folding, one level of
  base64 decoding); whole-field rejection, `withheld` paths, never partial
  masking.
- Sensitive block (`conversation_summary`, `work_items`, `operator`), level 4
  holder with `holder_for`, sensitive data dropped when the agent is gone and
  never persisted.
- Known-bad and known-good corpora under `testdata/redaction/` and CI.

## M2: supervisor and adapter protocol

- `agentstatus supervise`: static and dynamic registration, listen address
  allocation, exponential restart backoff, failure marking, index file,
  retention and retirement, PID-file re-adoption, singleton lock.
- `agentstatus serve` standalone endpoint with an owner-only adapter socket,
  hello and declared signals, the full state machine (`unresponsive`,
  `unobserved`), level 3 runtime block, persisted non-sensitive snapshots.
- Adapter client with reconnect; systemd unit and launchd plist.

## M1: local wrapper slice

- `agentstatus run -- <command>`: embedded endpoint, static-token backend,
  levels 0 to 2, stdio and loopback Streamable HTTP transports.
- States `available`, `busy`, `stalled`, `gone`, `unknown` from process checks
  and output/CPU activity.
- Design revision 2 (`docs/design/DESIGN-v2.md`), Apache-2.0 licence.
