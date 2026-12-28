# ARCH-542-v1.0.1-5b6de89 report

## Context

The v1.0.0 review raised one security finding and four non-blocking
observations. This change addresses all of them. Three commits between
v1.0.0 (6a787148) and head 5b6de896:

- ad52f530 security: close subscriptions when the authenticating node key is
  rotated or revoked
- 434bd822 ci: scope the race job to the concurrent core and widen sim test
  tolerances
- 5b6de896 ci: race job on the concurrent core only

## Security finding: revoked node key keeps an open subscription

Defect as reported: the subscription re-authorization binding recorded only the
node id and credential id, not the node public key that verified the request.
After a legal roster rotation (same node id, new key, old key in revoked_keys),
Reauthorize checked whether the node's current key is revoked, which a valid
roster never allows, so the old-key subscription kept renewing.

Fix:

- internal/policy/reauthorize.go: Binding gains the authenticating node key;
  Reauthorize compares the recorded key against the snapshot node key and
  revoked_keys, failing closed to level 0 when the recorded key is empty
  (malformed_auth), in revoked_keys (revoked_key), or not the node's current
  key (bad_signature).
- internal/mcpserver/authctx.go, internal/policy/roster.go: the key is set from
  the verified request principal and carried through the auth wire encoding;
  it cannot be supplied by the caller.
- internal/notifier/notifier.go, internal/mcpserver/subscriptions.go,
  internal/mcpserver/server.go: the key travels in the subscription binding
  rebuilt on each re-authorization, so the existing level-0 closure path
  (closure notification via the shared _meta notification, account release,
  session close) terminates the subscription.
- Static-token and local backends are unaffected: they carry no node key and
  their re-authorization path is unchanged.

Tests: TestM5RosterSubscriptionClosesOnNodeKeyRotation (mcpserver),
TestRosterReauthorizeNodeKeyRotationAndMissingKey (policy, rotation, missing
key, wrong key, unchanged key), extended roster_e2e_test.go.

## Non-blocking observations

1. Public roster.Verifier used without NewVerifier could panic writing a nil
   map when a roster carries credentials. Fixed: roster/verify.go lazily
   creates the map in accept; TestVerifierWithoutNewVerifierAcceptsCredentialRoster.
2. POST request body had no dedicated read timeout. Fixed: internal/mcpserver/
   server.go Config.RequestBodyReadTimeout (default 10 s, negative disables),
   applied with http.ResponseController.SetReadDeadline around the body read;
   timeout answers 408 request body read timeout and clears the deadline on
   success. TestHTTPRequestBodyReadTimeout.
3. CI did not run the race detector. Fixed: a race job runs go test -race over
   the concurrent core packages (policy, notifier, mcpserver, roster,
   redact, pinning, roster, rosterauth). Packages with subprocess timing tests
   stay in the plain test job: under race-detector slowdown a whole-tree race
   run hit timing-sensitive sidecar tests on shared runners.
4. Roster backend allowed hosts are read once at startup. Documented in
   README.md ("Allowed hosts are read once at endpoint startup ... changing
   allowed_hosts or the node's listen authority requires restarting the
   endpoint").
5. Local status watch carries the level-4 change digest hash, not sensitive
   content. Not changed: the digest is already only in level-4 output (holder
   level) and contains no content; documented behaviour remains.

## Test tolerance changes (test-only)

internal/adapters/hermes/sidecar_test.go: the test sidecar config shim wait
goes from 1 s to 3 s and one canary test's hold window from 350 ms to 1500 ms,
so the sidecar tests do not depend on helper start latency on loaded CI
runners. No production code in that package changed.
