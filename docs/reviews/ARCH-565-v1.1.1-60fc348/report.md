# ARCH-565 round 2 report: restart ordering and persisted accepted descendant

Head: 60fc348a005c4bf7705a10c58e869c603b61474f
Previous head: 2b3c26d98816431dde3611de971dc2442205572e (round 1 CHANGES_REQUIRED)

## What round 1 raised

Blocker: after an observer restart the shim accept loop started before the
supervisor discovery loop. If the descendant shim Q connected while the core
was still unbound, the new-bind path bound Q, incremented the generation and
replaced the persisted wrapper identity P, so the hello reported Q and the
endpoint (which still had live P) could reject it with identity_conflict.
Non-blocking: the accepted descendant pid+start token lived only in memory, so
after a restart with P rebound a sibling descendant could be accepted as the
first descendant.

## Changes in 60fc348

- attach.go RunAttach: when supervisor discovery is enabled, run the initial
  supervisor discovery pass synchronously before starting the shim accept
  loop; attach_supervisor.go drops the duplicate initial scan from the
  periodic loop. A queued descendant shim now meets the rebound wrapper P and
  takes the accepted-descendant path (source peer_cred, full observation,
  generation unchanged). When discovery finds nothing or corroboration is off,
  unbound admission binds the shim directly as before.
- attach_discovery.go ObserverStateFile: persists accepted_descendant
  (pid + start token) and validates it. attach_core.go restores it only in
  the same-identity restoration branch (same wrapper P), upgrades a verified
  reconnect without changing wrapper or generation, persists acceptance
  before publishing the binding (a write failure does not publish), and
  clears the descendant on fresh binding, replacement and exit.
- Tests (attach_descendant_test.go): restart ordering binds supervisor before
  descendant shim; sibling descendant rejected as conflict under that
  ordering; corroboration off binds shim directly; persisted accepted
  descendant restored across restart; cleared on exit and replacement;
  descendant acceptance persist failure does not publish binding.
- Docs: adapters.md, design, CHANGELOG.

## Review and CI

- Automated delta review round 4: PASS for the blocker and the persistence
  item; no new blocking defect; one non-blocking test cleanup note (teardown
  release channel in attach_descendant_test.go).
- Maintainer verification on the head: macOS gofmt/vet/full test pass; Linux
  staging full suite pass, -race on adapter and serve pass, GOOS=windows go
  vet and build clean.
- CI run 53124381846 on 60fc348: all jobs green.
