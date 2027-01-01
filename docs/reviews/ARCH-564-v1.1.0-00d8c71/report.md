# ARCH-564 report: M8 attach mode (v1.0.4 -> 1.1.0 candidate)

Head: 00d8c71920edf8c67881b46e0d421b6b34d3e842
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (v1.0.4)

## Why

The 1.0.x way to see a harness's real state wrapped the harness service
definition (adapter as parent), so a harness that rewrites its own service
definition (self-restart, self-update) drops the wrapper and observation
breaks. M8 moves the adapter to a sibling observer service that attaches to an
already-running harness without touching harness source, launcher or service
definition. Agreed design: docs/design/M8-attach-design.md.

## Commits

1. 959386c docs: M8 attach-mode design (merged from two independent proposals)
2. 04de1b4 adapter: attach-mode observer core, slice 1 (Unix) + dual-mode shim
3. 9f0399a endpoint: attach-mode external supervision, slice 2
4. 82e260d attach: observer lifecycle tooling, slice 3 (Unix)
5. 7f818ad attach: Windows support, slice 4a
6. 64da377 ci: scope windows job to attach-surface tests; skip Unix-only attach tests on Windows
7. 71734cc docs: restore slice 4a changelog entry
8. 2e3e15a windows: direct protected-DACL hardening, UTF-16 task XML, scoped CI
9. 708d7ff ci: separate windows test steps; narrow Windows skips to Unix-only tests
10. 00d8c71 attach: fault-injection integration tests, liveness-only reporting, docs (slice 4b)

## What changed, by slice

Slice 1 (adapter, Unix):
- New `adapter attach` mode: runtime dir, atomic owner-only discovery record
  observer.json, short event socket path (/tmp/<bin>-<uid>/<hash>.sock, 0700
  dir, 0600 socket, no symlinks), single-instance lock, owner-only state file
  with stable observer id, generation counter, last verified identity.
- Identity: OS peer pid (SO_PEERCRED / LOCAL_PEERPID), claimed pid must equal
  it, shim_token constant-time compare, harness start token read twice
  T0 == T1 bracketing the shim handshake; fail closed.
- Binding rules: first bind, same-H reconnect without new hello, different
  live H rejected with conflict, bound H failing verification -> gone; 1 s
  polling exit detection; additive optional hello/heartbeat members; parent
  mode output byte-identical (fixture test).
- Python shim dual mode: parent env path unchanged; otherwise plugin config
  (observer-shim.json with shim_token) or single discovery record (requires
  the shim token env); reconnect backoff, 5 s ping, bounded non-blocking
  queue, exceptions never escape hooks.
- Golden compatibility test with an unmodified old decoder: pre-M8 endpoints
  reject the new members (Q1 in the design).

Slice 2 (endpoint):
- Decoder tolerance for the new optional members; parent mode unchanged.
- supervision "external": observer_pid must equal the connection peer pid and
  observer_start_token verifies; duplicate hello rejected; conflict fencing
  (identity_conflict while old H verifies live; old H gone -> close old
  connection and accept new); exit_observed -> gone immediately; observer-down
  grace (default 300 s) with 5 s re-verification; elastic auto-enable only
  for external hellos; configured identity pins stay enforced.
- Additive snapshot fields plus nested observer object (external only,
  progress level); optional owner-only observer control socket (strict v1
  protocol bound to its hello, never changes liveness); observer_grace and
  observer_socket options; exit_observed.at never drives retention.

Slice 3 (Unix operator tooling):
- Supervisor corroboration: --corroborate required|preferred|off (default
  required) with --harness-ref; Linux systemd MainPID / cgroup scope+uid
  validation, macOS launchctl list plus bounded parent-pid walk; unreadable
  supervisor state fails closed.
- install-observer (own launchd plist or systemd user unit only; --plan
  writes nothing; system scope prints commands; --force to overwrite).
- doctor (lock, discovery record permissions, live identity with current
  start token and peer-cred connection, corroboration, endpoint external
  with full observation; --json; non-zero on failure).
- migrate (idempotent; plugin config with redacted token output; preflights
  all targets including the launchd log directory with case-folded darwin
  checks; never edits harness files or definitions).

Slice 4a (Windows):
- Attach listener on loopback TCP 127.0.0.1:0 with a per-run token file under
  a protected owner-only DACL, transport "tcp" discovery record, LockFileEx
  lock, WSAPoll/WSARecv(MSG_PEEK) liveness probe.
- Peer identity via GetExtendedTcpTable with same-user SID check and
  fail-closed fallback behind explicit --identity-source token (requires
  corroboration); preliminary shim_pid line so the start-token bracket holds
  in token mode too; handle-based exit watcher with 1 s fallback.
- Windows shim: tcp discovery only; transport token plus shim_token; strict
  per-platform transport (Unix shim rejects tcp records).
- Task Scheduler XML written as UTF-16LE with BOM (schtasks rejects UTF-8),
  base trigger elements before extension, case-insensitive task-name collision
  guard, principal from the process token SID; Windows doctor/migrate paths.
- socketauth: owner-only DACL set directly with SDDL + SetNamedSecurityInfoW
  (DACL|PROTECTED_DACL); icacls dropped; re-harden after creation-time SD.

Slice 4b (tests, liveness-only, docs):
- observation "liveness_only" with shim_missing while the bound harness still
  verifies live; back to "full" on same-H reconnect; endpoint never derives
  liveness from it. Fixes an endpoint monitor race that could mark an
  externally supervised agent unobserved before grace.
- Unix fault-injection integration tests with real observer processes and a
  re-executed fake harness/shim: harness SIGKILL (poll exit_observed),
  observer SIGKILL grace expiry and same-H restart, harness death during
  grace, all six start orders, shim reconnect without re-hello, service-file
  rewrite, forged hellos, injected PID reuse, SIGSTOP/SIGCONT, plugin removal
  and reinstall, full-event-channel teardown; deterministic transition
  counters instead of sleeps.
- CI: attach-integration (ubuntu-latest) and attach-darwin (macos-latest).
- Docs: adapters.md parent-to-attach upgrade, operator commands, liveness-only
  semantics, rollback; README attach section; design slice status.

## Review history

Every slice was implemented in an isolated staging tree and reviewed
read-only by an independent automated reviewer in multiple rounds until PASS.
Blockers found and fixed along the way included: identity bracketing of the
handshake, admission serialisation, endpoint session pinning, parent-mode
output drift, generation persistence, conflict fencing bypass, control socket
file deletion, Windows probe stub (Recvfrom), transport platform leaks,
Task XML schema order and encoding, runner ACL differences, and timing /
teardown races in the integration tests.
