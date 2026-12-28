# ARCH-542-v1.0.1-5b6de89 review request

Ticket: ARCH-542
Round: 1
Repo: mmini-bot/agentstatus
Branch: main
Base: 6a7871483165e0a60f4679b16b5f17eb45430cca
Head: 5b6de8966d3c2d40013029104bc14cbfa61d9c3b
Decision: CODE

Read-only review. Do not modify the branch.

This is the follow-up to the v1.0.0 review feedback. The repository directory
docs/reviews/ARCH-542-v1.0.1-5b6de89/ (request, report, tests) was added in a
documentation-only commit on top of the head above; the code under review is
at Head: 5b6de8966d3c2d40013029104bc14cbfa61d9c3b. If main has moved past it, this request is void.

Focus:
- internal/policy/reauthorize.go, internal/policy/roster.go (authenticating
  node key recorded in the binding; Reauthorize fail-closed cases)
- internal/notifier/notifier.go, internal/mcpserver/authctx.go,
  internal/mcpserver/subscriptions.go, internal/mcpserver/server.go
  (key carried through the auth wire encoding and the subscription binding)
- roster/verify.go (nil-map guard in the public verifier)
- internal/mcpserver/server.go (request body read timeout)
- .github/workflows/ci.yml (race job scope), internal/adapters/hermes/
  sidecar_test.go (sim test tolerances only)
- internal/mcpserver/subscription_rotation_test.go,
  internal/mcpserver/roster_e2e_test.go, internal/policy/reauthorize_test.go,
  roster/public_test.go, internal/mcpserver/server_test.go

Tests (run by the maintainer, and by the GitHub CI run for 5b6de89):
- gofmt -l . (empty), go vet ./..., CGO_ENABLED=0 go build ./...
- go test -count=1 ./... (macOS arm64, Go 1.26.0): pass
- CI run 52348598273: test, race, shim-python, fuzz all success
- evidence: docs/reviews/ARCH-542-v1.0.1-5b6de89/tests.txt

Reply by: 2026-12-28T18:35Z (about 30 minutes)
A new head invalidates this request.

Write verdict to: docs/reviews/ARCH-542-v1.0.1-5b6de89/verdict.md in the
repository (or return it through A2A / the file API path
</home/grok/reviews/ARCH-542-v1.0.1-5b6de89>/verdict.md).
Format: VERDICT / BLOCKERS / NON-BLOCKING; cite file and function.
VERDICT must be APPROVE or CHANGES_REQUIRED and must cite head 5b6de8966d3c2d40013029104bc14cbfa61d9c3b.
