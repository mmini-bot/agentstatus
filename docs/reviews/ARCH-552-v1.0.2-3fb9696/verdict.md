VERDICT: CHANGES_REQUIRED
Head: 3fb969692ef84b0625d7842c97054e25d5513de7
Base: 4e508f495a4d23de4e63c7ac63c70cd1c7424610

BLOCKERS:
1. Supervisor restart recovery can permanently drop a static registration when rebinding the persisted listen address hits a transient bind failure.
   - internal/supervisor/supervisor.go, Supervisor.loadAndAdopt calls Supervisor.initFreshState, which calls Supervisor.allocateListenLocked.
   - allocateListenLocked probes the persisted listen with net.Listen and, on error, returns "listen address ... is unavailable".
   - loadAndAdopt then logs "registering static agent failed" or "restarting persisted agent failed" and returns without registering the agent. Nothing retries that registration.
   - Reproduced on Linux at this head: TestM7G1_4SupervisorAdoptAndRespawnPreserveGoneRetention/respawn and TestM7G1_4PersistedOnlyStaticSourceRemovedIsNotElastic intermittently time out because the rebound address fails with "bind: address already in use". A retry of the same bind about 200 ms later succeeded, and no listener owned the port; the failure is transient, but the agent is left out of the index for the rest of the supervisor lifetime.
   - This breaks the M7 recovery requirement that a supervisor restart restores the same static generation, including gone retention, so a later elastic re-attach can proceed.
   - Fix direction: treat a transient listen-probe failure as retryable during recovery, or retry the registration instead of dropping it. Do not allocate a different port, because the effective listen/URL must stay the same.

NON-BLOCKING:
1. internal/serve/serve.go Start now stores roster verification state at serve.RosterStateFile, <runtime>/roster-state/<agent>.json, instead of <agent dir>/roster-fork.json. No migration reads the old location. On upgrade from 1.0.1, a missing new state file is treated as no prior sequence/fork history, so an older signed roster can be accepted once. Copy or read the legacy files before the first verification.
2. internal/endpoint/state.go Store.ResetForReattach is unused by production callers; ingest uses Store.TryResetForReattach. ResetForReattach evaluates the retention deadline with max(store clock, at), so a future start timestamp can expire retention early. Not on the hello path.
3. Elastic re-attach residual risk is documented: during gone retention any same-UID local process may claim an unbound elastic slot. Pinned and dynamic registrations stay lifetime-pinned.
4. internal/notifier/notifier_test.go closedCount reads closed events under the harness mutex. Test-only.
5. GitHub CI on this head reported test, race, shim-python and fuzz success. Local gofmt/vet/build passed. Local go test failed only the supervisor restart cases above; other packages passed.
6. main is c275bc4, a documentation-only commit whose parent is this head. The code under review remains 3fb969692ef84b0625d7842c97054e25d5513de7.
7. Merge and release remain Mark's decision.
