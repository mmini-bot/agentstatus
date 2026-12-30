# ARCH-552-v1.0.2-d6ae5ae review request (round 2)

Ticket: ARCH-552
Round: 2
Repo: mmini-bot/agentstatus
Branch: main
Base: 4e508f495a4d23de4e63c7ac63c70cd1c7424610 (1.0.1 docs head)
Previous reviewed head: 3fb969692ef84b0625d7842c97054e25d5513de7 (round 1: CHANGES_REQUIRED)
Head: d6ae5aec05eb312f7dd961236f89ca8e43401995
Decision: CODE

Read-only review. Do not modify the branch.

Round 1 verdict (archived at docs/reviews/ARCH-552-v1.0.2-3fb9696/verdict.md)
raised one blocker and two non-blocking observations; the fixes then went
through several internal review rounds (bounded recovery retry, roster-history
preservation instead of relocation, per-agent registration locking, bounded
roster file reads). Commit on top of the previous head: d6ae5ae.

What changed since the previous reviewed head (report.md below has the detail):
- supervisor recovery: a transient listen-probe failure no longer drops a
  static/persisted registration; retries stay on the same address with bounded
  backoff and reserve the agent id and listen address while pending;
- roster verification history: the relocation to roster-state/<agent>.json and
  its migration/reconciliation code are removed; the history files stay at the
  original <agent dir>/roster-fork.json(.state) and every cleanup path
  (retirement, respawn, dynamic cleanup, failed registration) preserves them;
- registration: serialized per agent id (reference-counted per-agent lock), live
  duplicate checked before any history-persisting verification;
- roster file reads: process-wide four-slot bounded pool, two-second deadline
  covering open/stat/read/close, saturation fails fast and fails closed on the
  provider authorization path (no authorization while the roster cannot be
  probed);
- notifier test read-under-mutex fix (test-only, already in the previous head).

Focus: internal/supervisor/supervisor.go, internal/serve/config.go,
internal/serve/serve.go, internal/policy/roster.go, internal/policy/rosterfile*.go,
internal/endpoint/state.go, internal/adapter/ingest.go, docs/schema-v1.md,
docs/adapters.md; new tests m7_*.go, roster_round12_test.go, rosterfile_test.go.

Tests: gofmt/vet/build clean; go test ./... pass on macOS; CI run for the head
(test, race, shim-python, fuzz) success; evidence in tests.txt.

Reply by: 2026-12-30T06:40Z
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-552-v1.0.2-d6ae5ae/verdict.md (or
/home/grok/reviews/ARCH-552-v1.0.2-d6ae5ae/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
d6ae5aec05eb312f7dd961236f89ca8e43401995.
