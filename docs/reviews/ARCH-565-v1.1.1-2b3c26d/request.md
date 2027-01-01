# ARCH-565-v1.1.1-2b3c26d review request

Ticket: ARCH-565
Round: 1
Repo: mmini-bot/agentstatus
Branch: main
Base: bf5b7012ff08bd44c43d6da2910446cce2945b8c (main after 1.1.0 release docs)
Head: 2b3c26d98816431dde3611de971dc2442205572e
Decision: CODE (patch release 1.1.1)

Read-only review. Do not modify the branch.

This package covers the three defects found in the macOS attach pilot on
v1.1.0 and their fixes. This docs/reviews directory is added by a
documentation-only commit on top of Head; the code under review is Head:
2b3c26d98816431dde3611de971dc2442205572e. If main has moved past it, this
request is void.

What the pilot found (details in report.md):
1. Required corroboration on macOS failed when the launchd job main pid P is a
   launcher (osascript) and the harness shim connects as a descendant Q:
   supervisor discovery bound P, the shim peer identity Q was rejected as
   identity conflict, and a restarted observer's hello was then rejected by
   the endpoint because P was still alive.
2. doctor's endpoint_snapshot check always failed on roster-backed endpoints:
   the Unix status socket returns nothing for roster backends without socket
   auth, so doctor saw an empty snapshot.
3. The generated launchd observer plist used KeepAlive=true, so a clean exit 0
   (another observer holds the lock) restarted the observer every 5 s.

Fixes in 2b3c26d (15 files):
- Descendant upgrade: when the bound identity came from supervisor discovery
  and a verified same-user shim peer Q is a bounded descendant of P (or equal
  pid), keep the bound P identity, attach the shim, upgrade the reported
  identity source to peer_cred with full observation, no re-hello and no
  generation bump; remember the accepted descendant pid+start token for its
  same-identity reconnects only; siblings, pid reuse and other live identities
  stay conflicts; a dead wrapper takes the normal dead-binding replacement
  path; failed corroboration is still rejected.
- Unix status socket without socket auth serves the non-sensitive snapshot
  (Sensitive cleared) to same-user peers also for roster-backed endpoints;
  cross-user, roster watch and the Windows socketauth path stay refused.
- launchd plist KeepAlive is {SuccessfulExit=false}; RunAtLoad and
  ThrottleInterval unchanged.
- Docs (adapters.md, design, threat-model) and CHANGELOG 1.1.1 updated.

Prior independent review of this delta (automated, read-only): three rounds:
round 1 raised descendant admission lifetime (High) and two nits; round 2
fixed those and raised liveness gating for accepted-descendant reconnect / pid
reuse (High); round 3 PASS.

Tests (run by the maintainer and CI on the head; details in tests.txt):
- macOS arm64 Go 1.26.0: gofmt, go vet, go test ./... pass.
- Linux staging Go 1.26.12: full suite pass, -race on adapter and serve
  packages pass, GOOS=windows go vet and build clean.
- CI on Head: see tests.txt.

Reply by: 2027-01-01T10:50Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-565-v1.1.1-2b3c26d/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-565-v1.1.1-2b3c26d/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
2b3c26d98816431dde3611de971dc2442205572e.
