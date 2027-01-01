VERDICT: APPROVE
Head: 026ac58a4a0f8604d2177d19a83f15d12c451a51
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (v1.0.4)
Round 2 head: fabc7cdb51d01c25273e927ee3e2f34800a78ebc (APPROVE)
Ticket: ARCH-564
Round: 3
Decision: CODE (pre-tag confirmation for version 1.1.0)

main is b2e560e5a2756c2a33f6cc4298b5be89b60b359b, one documentation-only commit whose parent is this head. It adds only docs/reviews/ARCH-564-v1.1.0-026ac58/{request.md,report.md,tests.txt}. The request is not void. The branch was not modified.

Between the round 2 APPROVE and this head there are two commits. Release commit 65b02f1359bf864648b4a7436430c0c67336a40f sets internal/version/version.go to 1.1.0, renames the CHANGELOG heading from Unreleased to 1.1.0, and archives the round 2 verdict. It does not change adapter code. Fix commit 026ac58a4a0f8604d2177d19a83f15d12c451a51 is the code delta under review.

The intermittent darwin failure is addressed. attach.go completeShimConnection and attach_supervisor.go supervisorScanOnce still stamp a fresh bind time, but a restart rebind of the same pid and start token goes through admitShimLocked in attach_core.go while unbound. That restored path replaces the fresh bind time with the persisted started_at. Supervisor admission calls the same admitShimLocked path. persistedIdentityFor writes that value on a new bind, a replacement, and an exit whose last identity did not already carry it. A same-H source upgrade keeps the existing last identity.

Legacy state with no started_at stays unknown: the restored identity is bound with a zero StartedAt, and buildAttachHello plus maybeSendAttachRuntime omit the empty field because endpoint.FormatTime returns empty for a zero time. The restored path does not persist a backfill. A later exit also leaves an unknown persisted value unknown, because the exit rewrite copies the current started_at only when it is non-zero.

Malformed persisted timestamps fail closed. readObserverState rejects them, and RunAttach returns that error from initObserverState before the observer serves. If a malformed value is already in the core, admitShimLocked returns bindInvalidState without changing the binding or rewriting state. attach.go rejects the shim, and supervisorScanOnce logs the refusal.

Endpoint validation is unchanged. A non-empty hello.agent_started_at that differs from an already fixed value is still rejected. TestM8ParentModeChangedStartedAtStillRejected covers that rejection in parent mode.

BLOCKERS:
- None.

NON-BLOCKING:
- On this review host (Go 1.27.3, linux/amd64), gofmt -l was empty, and go vet ./... was clean, including GOOS=windows and GOOS=darwin. go test -count=1 ./... failed only in internal/serve TestRemoteStoreWatchRejectsReplacedEndpointSocket. That package is unchanged since the round 2 head, and three isolated reruns passed, so this is the same intermittent failure noted in earlier rounds and is not introduced by this delta. go test -race -count=1 ./internal/adapters/hermes ./internal/adapter passed. The restart, legacy, malformed-state, and parent-mode started_at tests passed.
- GitHub checks on 026ac58a4a0f8604d2177d19a83f15d12c451a51, run 53108536147: test, race, fuzz, shim-python, windows, attach-integration, and attach-darwin succeeded; fuzz-mutation was skipped.
- The request describes the fix as 10 files; the commit touches 11, including the parent-mode test in internal/adapter/m8_test.go. The extra file is part of the reviewed delta.
- A persisted started_at that parses but differs from the endpoint's already fixed value is still rejected by the unchanged endpoint check. The docs state that condition.
- Release tagging and deployment remain Mark's decision. This verdict does not approve a tag.
