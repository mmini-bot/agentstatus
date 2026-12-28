# Roster test vectors (synthetic)

These vectors implement section 8 of docs/roster-spec.md for AgentStatus.
Every key, nonce and signature is synthetic test data; no real secret is used.
The keys are derived from fixed SHA-256 seeds so the files are reproducible.

Layout:

- keys/: synthetic coordinator and node keys (test-only, mode 0600 for .key)
- anchor.json: canonical anchor for coord-1 and coord-2, threshold 1
- config.json: default verifier config (skew 60, default scopes,
  role baseline operator=3, node-a / agent-build)
- roster/<NNN>-<name>/: case.json, candidate.json, optional prev.json
- request/<NNN>-<name>/: case.json, roster.json, step-<k>.http

Extra vector roster/017-rotation-new-only covers the second assertion of
required vector 014 (a candidate signed by only the new key is refused with
threshold_not_met). The follow-up request for required vector 008-fork is in
roster/008-fork/step-1.http with steps in its case.json.

Run them with:

    agentstatus roster vectors testdata/roster

Or in Go with `GOCACHE=... go test ./internal/vectors`.
