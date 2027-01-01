# ARCH-564 round 2 report: supervisor-only discovery (delta for 1.1.0)

Head: fabc7cdb51d01c25273e927ee3e2f34800a78ebc
Base of the release: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (v1.0.4)
Round 1 head: 00d8c71920edf8c67881b46e0d421b6b34d3e842 (CHANGES_REQUIRED)

## What round 1 asked for

Design sections 2.4 (source 2) and 2.5 and docs/adapters.md 10.7 promise that
an unbound observer learns the harness identity H from the native supervisor
and reports observation "liveness_only" with shim_missing true, including a
harness started without the plugin and an observer restart while the harness
stays up. Round 1 found bindSupervisor called only from tests: no production
path scanned the supervisor. Required: wire that into the running observer, or
defer it explicitly and correct the docs.

## What the delta implements

- New attach_supervisor.go: a bounded scan loop started by RunAttach (default
  interval 2 s, configurable via SupervisorPollInterval, immediate first scan,
  wakes on state changes, stops while bound, harmless on shutdown). It resolves
  the candidate from the platform supervisor reader only when a supervisor
  reference is configured and corroboration mode is required or preferred.
- Verification: the supervisor association is re-resolved between the two
  start-token reads; a changed candidate or failed association is rejected; the
  identity must be live with matching tokens; any reader error fails closed.
- Binding: through attach_core.go with identity_source "supervisor"; the scan
  captures the generation observed before verification and admits only if the
  observer is still unbound at that same generation under the admission lock.
- Reporting: while bound via the supervisor and without a shim, heartbeat and
  runtime report observation "liveness_only" with shim_missing true.
- Source upgrade: a same-H shim that connects later upgrades identity_source to
  peer_cred (or the Windows token path) inside the existing endpoint session,
  with no new hello and without changing the negotiated hello capabilities
  (conn.full stays as negotiated); observation returns to "full".
- Exit: a bound identity that exits returns to unbound; the loop may bind the
  next launch as a new identity; generations increment as usual.
- Windows reader (attach_windows_supervisor.go, attach_process_image_windows.go):
  Toolhelp32 process enumeration behind an injectable seam; PID 0/4, session 0
  processes and SYSTEM / LOCAL SERVICE / NETWORK SERVICE owners are confirmed
  exclusions; confirmed other-user is a dedicated sentinel error (errors.Is
  only, no message matching); any indeterminate same-session candidate or
  unreadable image fails the scan closed; a unique confirmed match is required.
- Unix readers (attach_corroborate.go): systemd MainPID, launchctl list pid.
- Docs: design sections 2.4/2.5 corrected (double-read guarantee now states the
  association re-resolution), docs/adapters.md 10.7 states the prerequisites
  (--harness-ref, corroborate required or preferred, resolver support, Windows
  image requirement).

## Independent review of the delta (automated, read-only)

Round 1 accepted the production wiring and raised: Windows unreadable
candidates treated as exclusions; PID reuse before verification (and an
overclaim in the design text); in-session upgrade touching negotiated
capabilities; stale scans without a generation guard; missing doc
prerequisites. Round 2 confirmed four fixed and raised two Windows items
(error-string matching instead of the sentinel; system processes making the
scan fail for ordinary users). Round 3 confirmed both fixed; final PASS.
