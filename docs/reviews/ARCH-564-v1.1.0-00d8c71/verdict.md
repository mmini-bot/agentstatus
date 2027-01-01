VERDICT: CHANGES_REQUIRED
Head: 00d8c71920edf8c67881b46e0d421b6b34d3e842
Base: 066e77ca5bb5218c0d8c59e3d4577487e72e811f (v1.0.4)
Ticket: ARCH-564
Decision: CODE (pre-release review for version 1.1.0)

main is 2ff2743fc4231a593ef38a796b680a9610339afd, one documentation-only commit whose parent is this head. It adds only docs/reviews/ARCH-564-v1.1.0-00d8c71/{request.md,report.md,tests.txt}. The request is not void. The branch was not modified.

BLOCKERS:
- Supervisor-only binding is not wired into the running observer. Design section 2.4 source 2 and section 2.5 say that when no shim is connected, the observer learns H from the native supervisor and reports observation "liveness_only" with shim_missing true, including a harness that starts without the plugin and an observer restart while the harness stays up. docs/adapters.md section 10.7 repeats that a bound harness discovered before its first shim connection reports liveness_only/shim_missing immediately.
  bindSupervisor in internal/adapters/hermes/attach_core.go only admits an identity with source "supervisor". Its only callers are tests (attach_review_test.go, attach_state_test.go). RunAttach in internal/adapters/hermes/attach.go starts the shim accept loop, pollLoop, and the endpoint loop. pollLoop only re-verifies an already bound identity and watches its exit. SupervisorReader.Corroborate only checks a candidate pid supplied by a shim connection. No production path reads systemd MainPID, launchctl PID, or a Windows process scan in order to bind. After the bound harness exits, or after the observer restarts, a harness whose plugin is absent is never bound, so the endpoint does not get that degraded live observation.
  The slice 4b note that a fresh harness started without the plugin is not exercised end-to-end does not make this a stated release limit. The request's deliberate limits are the upgraded-endpoint requirement, scoped Windows CI, and the later pilot.
  Required: have the running observer discover and bind a verified supervisor identity when unbound, or record an explicit decision that this behavior is deferred and correct the docs that currently claim it.

NON-BLOCKING:
- internal/version/version.go still says 1.0.4, and CHANGELOG.md keeps these changes under "## Unreleased". Previous releases bumped the version and renamed the changelog heading in a later release commit, so this is not a code blocker for this pre-release review.
- On this review host (Go 1.27.3, linux/amd64), gofmt -l was empty, go vet ./... was clean, and GOOS=windows and GOOS=darwin go vet ./... were clean. go test -count=1 ./... failed only in internal/serve TestRemoteStoreWatchRejectsReplacedEndpointSocket. That test file is unchanged from v1.0.4, and the same test also fails intermittently on the base tree here, so it is not introduced by this head. go test -race -count=1 on the touched packages passed, including internal/serve. Python shim tests passed: test_attach_shim.py 10 tests, test_agentstatus_shim.py 16 tests.
- GitHub checks on 00d8c71920edf8c67881b46e0d421b6b34d3e842, run 53099132041: test, race, fuzz, shim-python, windows, attach-integration, and attach-darwin succeeded; fuzz-mutation was skipped.
- Windows CI runs the adapter attach surface with -run 'Windows|TCP|AttachExitWatcher'. tests.txt also names PrivateDir. TestWindowsTokenFileAndPrivateDirOwnerOnlyACL is in internal/socketauth, which the windows job runs separately.
- Parent-mode sender changes are gated on sidecar.attach != nil, so parent-mode output stays on the old path.
- Shim hello validation compares shim_token with crypto/subtle.ConstantTimeCompare, and Unix peer credentials are checked before the hello is trusted. Endpoint external hello rejects observer_pid that does not match the peer, rejects a different live harness with identity_conflict, and observer-down grace re-verifies the pinned harness.
- The observer control socket authenticates the same user or the Windows token and writes only the informational observer object.
- Release tagging and deployment remain Mark's decision. This verdict does not approve a tag.
