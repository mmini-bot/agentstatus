VERDICT: APPROVE
Head: 60fc348a005c4bf7705a10c58e869c603b61474f
Base: bf5b7012ff08bd44c43d6da2910446cce2945b8c (main after 1.1.0 release docs)
Ticket: ARCH-565
Round: 2
Decision: CODE (patch release 1.1.1)

main is cd695b0a537cbac260bd0ba29dd4b981f3cefcbc, one documentation-only commit whose parent is this head. It adds docs/reviews/ARCH-565-v1.1.1-60fc348/{request.md,report.md,tests.txt} and archives the round-1 verdict at docs/reviews/ARCH-565-v1.1.1-2b3c26d/verdict.md. The request is not void. The branch was not modified.

The round-1 blocker is fixed. RunAttach writes the discovery record, then, when supervisor discovery is enabled, runs supervisorScanOnce synchronously before starting acceptLoop. attach_supervisor.go no longer repeats that initial scan inside supervisorLoop. A descendant shim that connects while the initial scan is still running stays in the listen backlog and is admitted only after the scan returns. If the scan rebinds the persisted wrapper P, the unbound same-identity branch in admitShimLocked restores P without bumping the generation and copies a persisted accepted_descendant onto that binding when its pid differs from P. The queued descendant Q then either matches that restored descendant or, if none was recorded, takes the first accepted-descendant path while the binding is still supervisor-derived. The bound identity stays P, the reported source becomes peer_cred with full observation, and generation is unchanged. TestObserverRestartOrderingBindsSupervisorBeforeDescendantShim holds the initial scan, dials Q during that window, and checks that the hello reports P at the persisted generation and that Q is stored as the accepted descendant.

If the initial scan finds no supervisor identity, or supervisor discovery is disabled because corroboration is off, acceptLoop still starts afterwards and unbound shim admission is unchanged. TestObserverRestartCorroborationOffBindsShimDirectly checks that the descendant shim then binds directly and that supervisor discovery is not called.

The round-1 persistence gap is also fixed. ObserverStateFile stores accepted_descendant, and readObserverState rejects an incomplete pid or start token. On first descendant acceptance, admitShimLocked persists that pid and start token before publishing the in-memory acceptance, and a write failure returns bindPersistFailed without installing the shim connection. The connection path rejects bindPersistFailed and does not welcome the shim. TestDescendantAcceptancePersistFailureDoesNotPublishBinding checks that the supervisor binding stays unpublished as a descendant upgrade. Restoration happens only when the unbound incoming identity matches the persisted wrapper. A sibling descendant is then a conflict while P is live, including after the restart ordering, which TestObserverRestartSiblingDescendantRejectedAsConflict and TestPersistedAcceptedDescendantRestoredAcrossRestart cover. The restored accepted descendant can reconnect and upgrade a supervisor-derived binding to the verified source without changing P or the generation. Fresh unbound binding, dead-binding replacement, and pollExitAndReset persist accepted_descendant as null and clear the in-memory copy. TestPersistedAcceptedDescendantClearedOnExitAndReplacement covers exit and replacement.

BLOCKERS:
- None.

NON-BLOCKING:
- blockingLaunchdSupervisor in attach_descendant_test.go blocks the synchronous initial scan on release. If a restart-ordering test fails before closing that channel, cleanup can wait on the blocked scan. This is a test teardown issue, not a runtime defect.
- internal/version/version.go is still 1.1.0 on this head. That matches a later release commit and is not a code defect in this delta.
- An already installed launchd plist is left unchanged unless install is run with --force, so an existing KeepAlive=true job is not rewritten by this commit alone.
- GitHub checks on 60fc348a005c4bf7705a10c58e869c603b61474f: test, race, fuzz, shim-python, windows, attach-integration, and attach-darwin succeeded; fuzz-mutation was skipped. This review did not rerun the suite locally.
- Release and deployment remain Mark's decision. This verdict does not approve a tag.
