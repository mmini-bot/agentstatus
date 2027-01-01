VERDICT: CHANGES_REQUIRED
Head: 2b3c26d98816431dde3611de971dc2442205572e
Base: bf5b7012ff08bd44c43d6da2910446cce2945b8c (main after 1.1.0 release docs)
Ticket: ARCH-565
Round: 1
Decision: CODE (patch release 1.1.1)

main is a1f12ff2cf73bb23ba27cf4248af2ead3c517d68, one documentation-only commit whose parent is this head. It adds only docs/reviews/ARCH-565-v1.1.1-2b3c26d/{request.md,report.md,tests.txt}. The request is not void. The branch was not modified.

The in-session descendant upgrade works when supervisor discovery has already bound the wrapper. In admitShimLocked, a verified peer_cred shim Q is accepted only while the binding is still supervisor-derived, no descendant has been accepted, the bound wrapper is live, and Q is a bounded descendant of P. The bound identity stays P, the source becomes peer_cred, and generation does not change. A later reconnect of that same descendant pid and start token is bindReconnect while P is live. A sibling, a reused accepted-descendant pid with a different start token, and an unrelated live pid stay conflicts. After an equal-pid shim upgrade, supervisorDerived is cleared, so a later descendant is a conflict. If P is dead, the accepted-descendant reconnect and pid-reuse branches do not keep the dead wrapper; admission falls through to replacement. A failed required corroboration is rejected in completeShimConnection before admission. disconnectShim accepts the descendant peer identity, and commitShimEvent checks the connection against the bound wrapper identity, so descendant events can commit.

That upgrade does not cover an observer restart when the descendant shim is admitted before supervisor discovery rebinds P. RunAttach writes the discovery record, then starts acceptLoop, and only afterwards starts supervisorLoop. The shim re-reads the record on reconnect, so Q can be admitted while the core is still unbound. In that unbound path, restoration requires lastIdentity to have the same pid and start token as the incoming shim. Q differs from persisted P, so the new-bind branch binds Q itself, increments generation, and replaces the persisted identity. buildAttachHello then reports Q. The endpoint still has live P, and ingest rejects a differing hello with identity_conflict. This matches the pilot symptom that a restarted observer's hello was rejected because P was still alive. The descendant tests bind the supervisor identity before the shim connects, so they do not cover this order.

The accepted descendant and supervisorDerived flags are in memory only. ObserverStateFile persists observer id, generation, and last identity, not the accepted descendant. Even when restart does rebind P through supervisor discovery, supervisorDerived becomes true again and acceptedDescendant is empty, so the first descendant admitted after that rebind can be a sibling of the previously accepted shim.

The other two fixes match the request. In status.go handle, when socket auth is disabled, a same-user peer may read the snapshot on a roster-backed endpoint, and Sensitive is cleared before the response. Cross-user peers are refused. Roster watch stays refused when socket auth is disabled, and the socket-auth roster refusal is unchanged. The doctor roster test covers a healthy snapshot passing and degraded or unreachable snapshots failing. The generated launchd plist sets KeepAlive to SuccessfulExit=false, and RunAtLoad and ThrottleInterval are unchanged. A lock-held observer returns nil and exits 0, so launchd does not restart that clean exit.

BLOCKERS:
- Restart ordering can still bind the descendant as the reported identity. admitShimLocked unbound admission in attach_core.go binds shim Q when Q is not the persisted pid, and RunAttach starts acceptLoop before supervisorLoop. If Q connects first after an observer restart, the hello reports Q instead of the still-live wrapper P, and the endpoint can reject it with identity_conflict. The descendant upgrade only applies after P is already bound.

NON-BLOCKING:
- acceptedDescendant is not persisted. After a restart that rebinds P from supervisor discovery, a sibling descendant can be accepted as the first descendant, because the previous accepted pid and start token are gone.
- internal/version/version.go is still 1.1.0 on this head. That matches a later release commit and is not a code defect in this delta.
- An already installed launchd plist is left unchanged unless install is run with --force, so an existing KeepAlive=true job is not rewritten by this commit alone.
- GitHub checks on 2b3c26d98816431dde3611de971dc2442205572e: test, race, fuzz, shim-python, windows, attach-integration, and attach-darwin succeeded; fuzz-mutation was skipped. This review did not rerun the suite locally.
- Release and deployment remain Mark's decision. This verdict does not approve a tag.
