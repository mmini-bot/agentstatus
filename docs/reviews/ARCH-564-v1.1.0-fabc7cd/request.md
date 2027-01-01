# ARCH-564-v1.1.0-fabc7cd review request

Ticket: ARCH-564
Round: 2
Repo: mmini-bot/agentstatus
Branch: main
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (tag v1.0.4)
Head: fabc7cdb51d01c25273e927ee3e2f34800a78ebc
Decision: CODE (pre-release review for version 1.1.0)

Read-only review. Do not modify the branch.

This is round 2. Round 1 on head 00d8c71920edf8c67881b46e0d421b6b34d3e842
returned CHANGES_REQUIRED with one blocker: supervisor-only binding was not
wired into the running observer, although design sections 2.4/2.5 and
docs/adapters.md 10.7 describe it. Round 1's verdict is archived at
docs/reviews/ARCH-564-v1.1.0-00d8c71/verdict.md. This package sits in
docs/reviews/ARCH-564-v1.1.0-fabc7cd, added by a documentation-only commit on
top of Head; if main has moved past Head, this request is void.

Delta since round 1 (two commits: 96aaede6152ef5918b3ac711564c75d2ee50f215 and
fabc7cdb51d01c25273e927ee3e2f34800a78ebc, the second only injects the session
seam into Windows supervisor reader test fixtures; 13 files):
- adapter package: new attach_supervisor.go and attach_supervisor_test.go;
  changes in attach.go, attach_core.go, attach_corroborate.go,
  attach_windows_supervisor.go, attach_process_image_windows.go,
  attach_process_image_other.go, attach_sender.go, sender.go.
- docs/design/M8-attach-design.md, docs/adapters.md, CHANGELOG.md.
No other code changed. The fixture fix was needed because the injected fake
pids do not exist on a real Windows host, where the default session lookup
then fails and leaves the candidates unresolved; verified on a real Windows
host.

What the delta does (full detail in report.md):
- Unbound observer scans the native supervisor every 2 s (immediate first scan):
  systemd MainPID (Linux), launchctl pid (macOS), Windows process scan with
  session-0, PID 0/4 and system-account exclusions and fail-closed handling of
  indeterminate same-session candidates.
- Identity is admitted only with a live process and matching double-read start
  tokens, with the supervisor association re-resolved between the two token
  reads; a later same-H shim upgrades identity_source in the existing session
  without a new hello and without touching negotiated hello capabilities;
  stale scans are guarded by the generation counter.
- Observation liveness_only with shim_missing true is reported while bound via
  the supervisor until a shim connects; docs updated to match.

Prior independent review of this delta (automated, read-only): three rounds;
round 1 accepted the wiring and raised Windows unreadable candidates, PID
reuse before verification, capability negotiation on in-session upgrade,
stale-scan generation guard and doc prerequisites; rounds 2-3 fixed them;
final PASS.

Tests (run by the maintainer and CI on the head; details in tests.txt):
- gofmt -l . empty, go vet ./... clean, go test -count=1 ./... pass on macOS
  arm64 (Go 1.26.0).
- Linux staging (Go 1.26.12): go vet, package tests, -race on the adapter
  package, GOOS=windows go vet and build clean.
- CI on Head: see tests.txt.

Focus:
- attach_supervisor.go, attach_core.go, attach_windows_supervisor.go,
  attach_process_image_windows.go, attach_corroborate.go, attach_sender.go,
  sender.go, attach.go;
- docs/design/M8-attach-design.md 2.4/2.5, docs/adapters.md 10.7.

Reply by: 2027-01-01T07:50Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-564-v1.1.0-fabc7cd/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-564-v1.1.0-fabc7cd/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
fabc7cdb51d01c25273e927ee3e2f34800a78ebc.
