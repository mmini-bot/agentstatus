# ARCH-552-v1.0.2-d6ae5ae report (round 2)

## Round 1 blocker and how it was addressed

Blocker (round 1): a transient bind failure during supervisor restart recovery
permanently dropped a static registration
(loadAndAdopt -> initFreshState -> allocateListenLocked).

Fix: listen-probe failures on the persisted listen address are typed as
retryable; static and persisted registrations are queued for background retry
with BackoffBase/BackoffMax on the same address and URL; pending retries reserve
the agent id and listen address until recovery completes or is cancelled;
register refuses/queues against the reservation. Test:
TestM7G1_4SupervisorRecoversStaticRegistrationAfterTransientBindFailure.

## Round 1 non-blocking items

1. Roster verification state path change. After internal review the repository
   state now is: the path change was reverted. History lives at
   <agent dir>/roster-fork.json and roster-fork.json.state again; the
   roster-state/<agent>.json location, the migration and the reconciliation
   helper are gone. Instead every cleanup path preserves those two files:
   retirement, respawn, dynamic registration cleanup, failed registration and
   fresh-generation cleanup delete everything else and keep the history files.
   Rollback and revoked-credential rejection after retirement and
   re-registration are covered by tests.
2. ResetForReattach deadline: both reattach methods share the store-clock reset
   implementation; a future "at" cannot expire retention early.

## Internal review follow-up (rounds between this request and the last head)

- registration is serialized per agent id; the live-registration check happens
  before any roster verification that persists history, so a duplicate or
  concurrent registration cannot overwrite newer accepted state or clear a fork
  marker;
- roster/anchor file reads and metadata probes go through a process-wide
  four-slot bounded pool: admission before any filesystem work, deadline
  covering open/stat/read/close, slot released only after the worker closes the
  file (timed-out operations keep their slot), saturation fails fast with a
  busy error;
- provider authorization fails closed on pool bus/ timeout (no cached-snapshot
  authorization while the roster cannot be probed); the cached snapshot stays
  for verification chaining; recovery restores authorization;
- persisted verification-history reads also use the bounded reader with
  fail-closed fork-state behaviour.

## Verification limits

Race CI covers the concurrent core; sandboxed reviewers cannot open sockets, so
some integration suites were verified by the maintainer and CI.
