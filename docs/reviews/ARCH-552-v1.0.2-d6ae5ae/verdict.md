VERDICT: APPROVE
Head: d6ae5aec05eb312f7dd961236f89ca8e43401995
Base: 4e508f495a4d23de4e63c7ac63c70cd1c7424610
Previous reviewed head: 3fb969692ef84b0625d7842c97054e25d5513de7

BLOCKERS:
None. The round-1 blocker is fixed.

Round-1 blocker: supervisor restart recovery dropped a static registration when rebinding the persisted listen address hit a transient bind failure.
- internal/supervisor/supervisor.go, Supervisor.allocateListenLockedFor now returns *listenProbeError when an explicit listen address fails the bind probe.
- Supervisor.loadAndAdopt queues that failure for both static and persisted registrations via Supervisor.reservePending, instead of logging and dropping the registration.
- Supervisor.recoverPendingRegistration retries Supervisor.initFreshState on the same address with BackoffBase/BackoffMax. It does not allocate an alternate port. A non-probe error stops the retry; cancellation releases the reservation.
- While pending, Supervisor.pendingReservationConflict refuses a register for the same agent id or the reserved listen address, and Supervisor.addressInUseByOtherLocked keeps another agent from allocating that address.
- Supervisor.Run starts the control accept loop only after loadAndAdopt, so a register cannot race ahead of the reservation.

Round-1 non-blocking items:
- Roster verification history is back at <agent dir>/roster-fork.json and roster-fork.json.state (serve.RosterStateFile). The roster-state location and its directory creation are gone.
- removeAgentDirPreservingRosterHistory keeps those two files. It is used by fresh-generation cleanup, retirement, respawn, dynamic retirement cleanup, failed-registration replacement, ownership failure, and abortAgent.
- endpoint.Store.ResetForReattach now evaluates retention with the store clock, matching TryResetForReattach, so a future at cannot expire retention early.

Other checks in this delta:
- Supervisor.handleRegister takes the per-agent registration lock and rejects a live duplicate before roster ownership verification, so a duplicate cannot persist over newer accepted history or clear a fork marker.
- policy.readRosterFileBounded and probeRosterFileBounded use a process-wide four-slot pool and a two-second deadline covering open/stat/read/close. A timed-out worker keeps its slot until it finishes. Saturation returns busy immediately.
- RosterProvider.validSnapshotAt and ExpectedAudience fail closed when ensureFresh hits pool busy or timeout, and recover after the pool drains. Ordinary missing-file behavior still keeps the cached snapshot for chaining.

NON-BLOCKING:
1. internal/policy/roster.go RosterProvider.loadStateLocked treats a pool busy or timeout while reading persisted verification history as unreadable history and calls RestoreForkState(roster.MaxSequence). That in-memory fork cannot be cleared by a later higher sequence, so the same provider stays failed closed until it is reconstructed. This matches TestRosterProviderPersistedHistoryReadsBounded and is fail-closed, but a transient startup read stall is sticky for that process.
2. internal/supervisor/supervisor.go listenProbeError covers every bind error on an explicit address, including a permanent failure such as permission denied. Recovery then retries until success or cancellation and keeps the agent id and listen reserved. This does not drop the registration, but a permanent bind failure never releases the reservation on its own.
3. The elastic re-attach residual risk from round 1 is unchanged: during gone retention any same-UID local process may claim an unbound elastic slot. Pinned and dynamic registrations stay lifetime-pinned.
4. GitHub CI on d6ae5aec05eb312f7dd961236f89ca8e43401995: test, race, shim-python and fuzz success. fuzz-mutation was skipped. I did not rerun the suite locally.
5. main is f36a1c811bd7a5d5b5d7e2e1f4851bae90fb1ebd, a documentation-only commit whose parent is this head. The code under review remains d6ae5aec05eb312f7dd961236f89ca8e43401995.
6. Merge and release remain Mark's decision.
