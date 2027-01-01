# ARCH-564-v1.1.0-026ac58 review request

Ticket: ARCH-564
Round: 3
Repo: mmini-bot/agentstatus
Branch: main
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (tag v1.0.4)
Head: 026ac58a4a0f8604d2177d19a83f15d12c451a51
Decision: CODE (pre-tag confirmation for version 1.1.0)

Read-only review. Do not modify the branch.

Your round 2 verdict (APPROVE on fabc7cdb51d01c25273e927ee3e2f34800a78ebc) is
archived at docs/reviews/ARCH-564-v1.1.0-fabc7cd/verdict.md and was followed by
the release commit 65b02f1359bf864648b4a7436430c0c67336a40f (version 1.0.4 ->
1.1.0, CHANGELOG heading, archived verdict). CI on that release commit then
failed intermittently in the darwin attach job, exposing a real defect, so
this head adds the fix commit 026ac58 on top of the release commit.

Defect and fix:
- Symptom: TestAttachFaultUnixObserverKillAndRestart / restart within grace
  timed out; the endpoint rejected the reattaching observer hello with
  "agent_started_at does not match monitored process".
- Cause: attach binds set identity StartedAt = time.Now(); a new observer
  instance binding the same harness identity (same pid and start token)
  produced a different agent_started_at whenever a second boundary was
  crossed, and the endpoint keeps the first hello's value fixed.
- Fix (026ac58, 10 files): the bound started_at is persisted in the observer
  state file and reused when rebinding the same pid and start token; legacy
  state without a persisted value stays unknown (hello and runtime omit the
  field so the endpoint keeps its fixed value); malformed persisted timestamps
  fail closed at load and at bind; deterministic tests move the observer
  clock by -5 s on restart; a parent-mode test keeps the rejection for a
  changed agent_started_at on the same identity. Docs updated.

Prior independent review of this delta (automated, read-only): two rounds,
final PASS (legacy backfill and malformed-state findings fixed).

Tests (run by the maintainer and CI on the head; details in tests.txt):
- macOS arm64 Go 1.26.0: gofmt, go vet, go test ./... pass.
- Linux staging Go 1.26.12: adapter package tests pass, GOOS=windows go vet
  clean.
- CI on Head: see tests.txt.

Reply by: 2027-01-01T08:30Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-564-v1.1.0-026ac58/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-564-v1.1.0-026ac58/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
026ac58a4a0f8604d2177d19a83f15d12c451a51.
