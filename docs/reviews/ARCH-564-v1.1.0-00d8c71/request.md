# ARCH-564-v1.1.0-00d8c71 review request

Ticket: ARCH-564
Round: 1
Repo: mmini-bot/agentstatus
Branch: main
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (tag v1.0.4)
Head: 00d8c71920edf8c67881b46e0d421b6b34d3e842
Decision: CODE (pre-release review for version 1.1.0)

Read-only review. Do not modify the branch.

This package covers the M8 attach-mode work: ten commits from v1.0.4 to Head.
This docs/reviews directory was added in a documentation-only commit on top of
Head; the code under review is Head: 00d8c71920edf8c67881b46e0d421b6b34d3e842.
If main has moved past it, this request is void.

Design: docs/design/M8-attach-design.md (agreed design, merged before the
implementation slices). Detailed description: report.md in this directory.
Tests and CI evidence: tests.txt in this directory. Diff: git diff
066e77ca..00d8c719.

Focus:
- Adapter attach observer (Unix + Windows): internal/adapters/hermes/attach*.go,
  attach_listener.go, attach_peer*.go, attach_corroborate.go, attach_ops*.go,
  attach_ops_wintask.go, attach_discovery.go, attach_exit_windows.go,
  attach_windows_supervisor.go, attach_process_image*.go, attach_sender.go,
  sender.go; cmd/agentstatus/attach_cli.go, attach_ops_cli.go.
- Endpoint external supervision: internal/endpoint/external.go, fields.go,
  snapshot.go, state.go, m8.go; internal/serve/observer_control.go,
  observer_socket*.go, serve.go, config.go; internal/adapter/protocol.go,
  ingest.go.
- Socket credential hardening: internal/socketauth/acl_windows.go,
  acl_sddl.go, acl_other.go, token.go.
- Shim dual mode: adapters/hermes/shim/agentstatus_shim.py, plugin.yaml,
  embed.go, tests.
- Docs: docs/schema-v1.md, docs/adapters.md, docs/design/M8-attach-design.md,
  README.md, CHANGELOG.md.
- CI: .github/workflows/ci.yml (windows job now runs go vet plus socketauth
  and the adapter attach surface tests; new attach-integration job on
  ubuntu-latest and attach-darwin job on macos-latest).

Tests (run by the maintainer and CI on the head; details in tests.txt):
- gofmt -l . (empty), go vet ./..., go test -count=1 ./... on macOS arm64
  (Go 1.26.0) and on Linux amd64 (Go 1.26.12): pass.
- CI run 53099132041 for 00d8c719: test, race, fuzz, shim-python, windows,
  attach-integration, attach-darwin all success.
- Real Windows host (Go 1.26.12): socketauth tests and the adapter attach
  surface tests pass, including a real schtasks registration.

Prior independent review (automated, per slice, read-only): slice 1 rounds 1-3
PASS; slice 2 rounds 1-2 PASS; slice 3 rounds 1-5 PASS; slice 4a rounds 1-7
PASS (including Windows CI fixes and two adjudication rounds); slice 4b
rounds 1-4 PASS. All blockers fixed; no open blocker recorded.

Deliberate limits stated in advance:
- Attach mode requires an upgraded endpoint: pre-M8 endpoints reject the new
  optional members (proved by a golden test with the unmodified old decoder).
- Full-suite Windows parity for older packages is not part of this release;
  the windows CI job is scoped to the Windows attach surface and socketauth.
- The attach mode is not yet deployed on any cluster node; the pilot follows
  the release.

Reply by: 2027-01-01T07:00Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-564-v1.1.0-00d8c71/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-564-v1.1.0-00d8c71/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
00d8c71920edf8c67881b46e0d421b6b34d3e842.
