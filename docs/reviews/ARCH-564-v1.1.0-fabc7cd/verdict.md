VERDICT: APPROVE
Head: fabc7cdb51d01c25273e927ee3e2f34800a78ebc
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (v1.0.4)
Round 1 head: 00d8c71920edf8c67881b46e0d421b6b34d3e842
Ticket: ARCH-564
Decision: CODE (pre-release review for version 1.1.0)

main is 297b4d6dcc974da184bfe00cf4a8381966cb90ae, one documentation-only commit whose parent is this head. It adds only docs/reviews/ARCH-564-v1.1.0-fabc7cd/{request.md,report.md,tests.txt}. The request is not void. The branch was not modified.

The round 1 blocker is fixed. RunAttach in internal/adapters/hermes/attach.go starts supervisorLoop. While the observer is unbound, supervisorScanOnce in attach_supervisor.go resolves a pid from the platform SupervisorPIDReader, reads the start token, re-resolves the supervisor pid between the two token reads, and admits the identity only through admitSupervisorIfUnboundAtGeneration in attach_core.go. That admission requires the observer to still be unbound at the generation captured before verification. A successful bind uses identity_source "supervisor". attachObservation and attachShimMissing in attach_sender.go then report liveness_only with shim_missing true until a shim is connected. A later same-H shim upgrades supervisor to peer_cred or token inside admitShimLocked, and the endpoint loop keeps the existing session when connSource is supervisor, leaving conn.full as negotiated. The scan returns while an identity is bound, and notifyChange wakes supervisorWake after a state change so the next launch can be discovered.

WindowsSupervisorReader.ResolveHarnessPID excludes PID 0 and 4, session 0, and confirmed SYSTEM / LOCAL SERVICE / NETWORK SERVICE or other-user owners via errors.Is on the dedicated sentinels. An unreadable image, or an unknown owner or session on a matching image, is unresolved and fails the scan closed. A readable non-matching image is excluded even if the owner is unknown. fabc7cd only injects the session seam into the Windows reader fixtures.

BLOCKERS:
- None.

NON-BLOCKING:
- internal/version/version.go still says 1.0.4, and CHANGELOG.md keeps these changes under "## Unreleased". This matches the previous pre-release pattern and is not a code blocker.
- On this review host (Go 1.27.3, linux/amd64), gofmt -l was empty, and go vet ./... was clean, including GOOS=windows and GOOS=darwin. go test -count=1 ./... failed only in internal/serve TestRemoteStoreWatchRejectsReplacedEndpointSocket. That test is unchanged since the round 1 head, and three isolated reruns passed, so this is the same intermittent failure noted in round 1 and is not introduced by this delta. go test -race -count=1 ./internal/adapters/hermes passed. Targeted supervisor discovery tests passed.
- GitHub checks on fabc7cdb51d01c25273e927ee3e2f34800a78ebc, run 53104870774: test, race, fuzz, shim-python, windows, attach-integration, and attach-darwin succeeded; fuzz-mutation was skipped.
- verifyWindowsProcessSameUser now returns the system-process sentinel before comparing SIDs. resolveTCPPeerPID uses that check, so a shim whose process owner is SYSTEM, LOCAL SERVICE, or NETWORK SERVICE is rejected even when the observer runs as that same account. The documented Windows observer task runs as the current user, and the discovery docs treat those accounts as unable to be a user-session harness, so this is not a blocker for the stated deployment.
- Windows discovery fails closed when any remaining same-session candidate has an unreadable image. That is the documented fail-closed rule. A persistently unreadable same-session process would keep supervisor-only discovery from binding on that host. The Windows tests inject the process list and do not exercise a live process scan.
- Progress stays off after an in-session supervisor-to-shim upgrade because the hello did not negotiate it. docs/adapters.md 10.7 states that negotiated hello capabilities do not change in-session.
- Release tagging and deployment remain Mark's decision. This verdict does not approve a tag.
