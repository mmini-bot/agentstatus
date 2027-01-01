# ARCH-564 round 3 report: stable agent_started_at across observer restarts

Head: 026ac58a4a0f8604d2177d19a83f15d12c451a51
Previous approved code head: fabc7cdb51d01c25273e927ee3e2f34800a78ebc
Release commit in ancestry: 65b02f1359bf864648b4a7436430c0c67336a40f (version 1.1.0)

## Why this head exists

CI on the release commit failed intermittently in the darwin attach job:
TestAttachFaultUnixObserverKillAndRestart / restart within grace timed out
(3.25 s), and the endpoint log showed a hello rejection:
  "agent_started_at does not match monitored process".
Investigation: attach binds set identity StartedAt = time.Now() (shim path and
supervisor discovery path). A new observer instance binding the same harness
identity H (same pid and start token) therefore sends a later
agent_started_at; the endpoint fixes the value from the first hello
(ingest startedAtFixed path) and rejects any different value. The test passed
only when both binds landed in the same wall-clock second. In production any
observer restart crossing a second boundary would fail to reattach and the
agent would go gone after grace.

## Fix in 026ac58 (10 files)

- Observer state persists started_at in PersistedIdentity on every
  bind/replacement/exit and reuses it when restoring/rebinding the same pid
  and start token after an observer restart (attach_discovery.go,
  attach_core.go).
- Legacy persisted identities without started_at are not backfilled with a
  fresh bind time: the identity binds with unknown started_at and hello and
  runtime omit agent_started_at / runtime.started_at, so the endpoint keeps
  its fixed value; the persisted value stays unknown across restarts.
- Malformed persisted timestamps fail closed at load and at bind
  (bindInvalidState), leaving state and binding untouched; refusal wired in
  attach.go and attach_supervisor.go.
- Endpoint validation is unchanged and stays strict in parent mode; new test
  TestM8ParentModeChangedStartedAtStillRejected keeps the rejection for a
  changed started_at on the same identity in parent mode.
- Deterministic tests: restart with the helper clock moved by -5 s asserts
  reattach without gone and runtime.started_at unchanged; legacy reattach with
  an endpoint-fixed T1; repeated restart; write-failure path; malformed state.
- Docs: adapters.md and design sections qualify the guarantee (persisted value
  must match the endpoint's fixed value) and describe legacy/malformed cases.

## Review history for this delta (automated, read-only)

Round 1: accepted the persistence design and raised legacy backfill (High,
can reproduce the mismatch with an endpoint-fixed value), malformed timestamps
treated as absent (Medium), and doc overclaim (Medium). Round 2: all three
fixed; PASS.
