# ARCH-552-v1.0.2-3fb9696 review request

Ticket: ARCH-552
Round: 1
Repo: mmini-bot/agentstatus
Branch: main
Base: 4e508f495a4d23de4e63c7ac63c70cd1c7424610
Head: 3fb969692ef84b0625d7842c97054e25d5513de7
Decision: CODE

Read-only review. Do not modify the branch.

This change closes the two operational gaps found in the two-node 1.0.1 pilot
(the candidate for 1.0.2). The design note is docs/design/M7-design.md in the
repository; the diff is docs/reviews/ARCH-552-v1.0.2-3fb9696/report.md and the
repository history (git diff 4e508f49..3fb96969). This docs/reviews directory
was added in a documentation-only commit on top of the head; the code under
review is Head: 3fb969692ef84b0625d7842c97054e25d5513de7. If main has moved past
it, this request is void.

Focus:
- internal/endpoint/state.go (ResetForReattach, ExpireRetention,
  TryResetForReattach, conditional process observations)
- internal/adapter/ingest.go, internal/adapter/schema.go,
  internal/adapter/doc_tables.go (elastic re-attach rules, additive rejection
  reasons, lexical-scope rejection inventory test in m7_test.go)
- internal/serve/config.go, internal/serve/serve.go, internal/serve/transport.go
- internal/supervisor/config.go, internal/supervisor/supervisor.go (roster
  defaults and overrides, ownership check, live adoption, retention expiry)
- internal/policy/roster.go (verification history location, ownership helper)
- cmd/agentstatus/serve_cli.go, cmd/agentstatus/main.go (flags)
- docs/schema-v1.md, docs/adapters.md, README.md, CHANGELOG.md
- new tests: internal/adapter/m7_test.go, m7_linux_test.go, m7_other_test.go,
  internal/endpoint/m7_review_test.go, internal/serve/m7_test.go,
  internal/supervisor/m7_test.go, internal/notifier/notifier_test.go (test-only
  race fix: reading closed events under the harness mutex)

Tests (run by the maintainer and by GitHub CI on the head):
- gofmt -l . (empty), go vet ./..., CGO_ENABLED=0 go build ./...
- go test -count=1 ./... (macOS arm64, Go 1.26.0): pass
- CI run for 3fb969692ef84b0625d7842c97054e25d5513de7: test, race, shim-python,
  fuzz success
- evidence: docs/reviews/ARCH-552-v1.0.2-3fb9696/tests.txt

Prior independent review (automated): five rounds; round 1 raised 8 blockers
(state loss on supervisor restart, retention deadline race, stale process
observations, elastic eligibility from persisted values, roster/token conflict
bypass, roster history discarded on retirement, empty-map serialization, and
the rejection-inventory test), rounds 2-4 narrowed to deadline race, live
adoption eligibility, and the inventory test's lexical-scope weakness; round 5
PASS.

Reply by: 2026-12-30T04:30Z (about 40 minutes)
A new head invalidates this request.

Write verdict to docs/reviews/ARCH-552-v1.0.2-3fb9696/verdict.md in the
repository (or on the review host at
/home/grok/reviews/ARCH-552-v1.0.2-3fb9696/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head
3fb969692ef84b0625d7842c97054e25d5513de7.
