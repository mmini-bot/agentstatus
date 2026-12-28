VERDICT: APPROVE
Head: 5b6de8966d3c2d40013029104bc14cbfa61d9c3b

BLOCKERS:
- none

NON-BLOCKING:
- internal/mcpserver/server.go readAndRestoreBody: if http.ResponseController.SetReadDeadline is unsupported, the body-read timeout is skipped and the request continues. The production listener is the standard net/http server, which supports read deadlines, so this does not reopen the revocation gap.
- .github/workflows/ci.yml race job: race detection covers the concurrent core only (policy, notifier, mcpserver, internal/roster, redact, pinning, roster, rosterauth), as the workflow comment states. Subprocess timing packages stay on the plain test job.

Notes:
- main is c94cf18176505d2ddbb8aa57dc0e780ed0bfc46b, a documentation-only commit whose parent is 5b6de8966d3c2d40013029104bc14cbfa61d9c3b. The reviewed code is that head.
- internal/policy/roster.go Authenticate stores the snapshot node key that verified the request in rosterAuthBinding.key. internal/policy/reauthorize.go BindingFor copies it into Binding.Key.
- internal/mcpserver/server.go sets info.binding from bindingFor after authentication, and encodeAuthInfo/decodeAuthInfo in internal/mcpserver/authctx.go carry Key on the internal header, which the server overwrites.
- internal/mcpserver/subscriptions.go handleSubscribe copies Key into notifier.Binding, and reauthorizeSubscription copies it back into policy.Binding before RosterProvider.Reauthorize.
- internal/policy/reauthorize.go Reauthorize returns level 0 when the recorded key is empty (malformed_auth), is in revoked_keys (revoked_key), or differs from the node's current key (bad_signature). A rotation that does not list the old key as revoked is still rejected by the current-key comparison.
- roster/verify.go accept lazily creates credExpiry, so a zero-value Verifier no longer panics on a credential roster.
- Local checks on this head: gofmt -l empty, go vet ./... clean, focused package tests passed, and go test -race on the concurrent core passed. GitHub CI run 52348598273 on this head: test, race, shim-python, and fuzz succeeded.
- The branch was not modified. Merge remains Mark's decision.
