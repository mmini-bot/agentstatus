# ARCH-565-v1.1.1-60fc348 review request

Ticket: ARCH-565
Round: 2
Repo: mmini-bot/agentstatus
Branch: main
Base: bf5b7012ff08bd44c43d6da2910446cce2945b8c (main after 1.1.0 release docs)
Head: 60fc348a005c4bf7705a10c58e869c603b61474f
Decision: CODE (patch release 1.1.1)

Read-only review. Do not modify the branch.

Round 1 verdict on 2b3c26d is archived at
docs/reviews/ARCH-565-v1.1.1-2b3c26d/verdict.md: CHANGES_REQUIRED with one
blocker (observer restart ordering could bind the descendant shim as the
reported identity before supervisor discovery rebound the wrapper) and
non-blocking notes (accepted descendant not persisted; version bump belongs to
the release commit; an installed launchd plist is only rewritten with
--force). This head adds the fix commit 60fc348 on top of 2b3c26d (plus
documentation-only review packages).

Fix in 60fc348 (delta m9-delta4.diff; 8 files, +670 -59):
- When supervisor discovery is configured, RunAttach runs the initial
  supervisor discovery pass synchronously before starting the shim accept
  loop, so a reconnecting descendant shim is admitted against the rebound
  wrapper identity: bound identity and hello stay the wrapper P, source
  peer_cred, full observation, generation unchanged. Discovery failure or
  disabled corroboration keeps direct unbound admission as before. The
  periodic supervisor loop no longer duplicates the initial scan.
- ObserverStateFile persists accepted_descendant (pid + start token) with the
  observer state; it is restored only when the same wrapper identity rebinds,
  upgraded to peer_cred on verified reconnect, cleared on exit or replacement,
  and a state write failure does not publish the binding.
- Docs (adapters.md, design, CHANGELOG) updated; six new regression tests
  cover restart ordering, sibling rejection under that ordering, corroboration
  off direct bind, persisted descendant across restart, clearing on
  exit/replacement, and persistence failure.

Prior independent review of this delta (automated, read-only): round 4 PASS
for the blocker and the persistence item; one non-blocking test cleanup note
(teardown release channel) recorded for a later cleanup. CI on Head: run
53124381846 green (test, race, fuzz, shim-python, windows, attach-integration,
attach-darwin).

Reply by: 2027-01-01T11:20Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-565-v1.1.1-60fc348/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-565-v1.1.1-60fc348/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
60fc348a005c4bf7705a10c58e869c603b61474f.
