# Changelog

All notable changes to this project are recorded here. The project follows the
milestones of the design document; while the version is pre-1.0 the adapter
protocol and the MCP surface may still change (see "Compatibility" in
`docs/adapters.md`).

## M5: subscriptions and ecosystem

- Resource subscriptions on `status://self`: coalesced notifications (leading
  edge plus one trailing edge, at least one second between sends), per-level
  stable keys with volatile fields excluded, re-authorization at decision expiry
  and on policy change, level-drop filtering, level-0 closure, session and
  subscription limits, idle timeout, stdio attach baseline checks.
- `roster` and `rosterauth` public packages (stdlib only, unstable until 1.0):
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
