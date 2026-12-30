# ARCH-552-v1.0.2-3fb9696 report

## Context

Two-node pilot (Linux nuc5 + macOS mate, roster backend, TLS pinning, 24h
observation) surfaced two operational gaps; the design note is
docs/design/M7-design.md. Commits from base 4e508f49 to head 3fb96969:

- 8d3a558 m7: elastic static re-attach after wrapper restart, roster policy for
  dynamic registrations (23 files, +6689/-176)
- 3fb9696 notifier test: read closed events under the harness mutex (test-only;
  the new race CI job caught an unlocked read in TestResubscribeDuringClosingGraceRejected)

## Gap 1: static registration could not re-attach after wrapper restart

Design (M7 note):
- Elastic mode: static registration omitting BOTH agent_pid and agent_start
  derives reattach_on_gone (serve JSON reattach_on_gone, CLI --reattach-on-gone;
  supervisor sets it from the static source only). Pinned (explicit identity)
  and dynamic registrations keep lifetime identity pinning.
- A gone elastic endpoint accepts a verified live replacement process during
  retention: Store.TryResetForReattach / ResetForReattach under the store lock,
  checking the current store clock against the real deadline, verifying the new
  process identity (pid + start token) alive, in-place reset clearing progress,
  process-derived runtime/exit metadata, sensitive and withheld state while
  keeping configured harness/host; retention restarts full for the new
  incarnation.
- Expiry is atomic with replacement (ExpireRetention under the same lock); a
  re-attached endpoint is never retired by an old tick.
- Process observations apply only if the sampled (pid, start) still matches the
  store identity (stale observation cannot kill a new incarnation).
- Forced state persistence on first bind, re-attach and gone; fresh endpoint
  generations remove state.json; ordinary supervisor recovery preserves
  compatible persisted state (including retention goneAt) while fresh-generation
  cleanup removes it.
- Static retention expiry respawns a fresh endpoint for a still-registered
  static agent on the same listen/URL; dynamic registrations retire as before.
  Open subscriptions survive in-place re-attach (version update) and close on
  respawn/retirement.
- Four additive whole-hello rejection reasons documented in docs/schema-v1.md
  and the generated adapter tables: "re-attach not allowed for pinned agent
  identity", "cannot confirm monitored process is gone for re-attach", "new
  agent process is not alive for re-attach", "re-attach not allowed after
  retention expired". Existing v1 strings unchanged; the G1-8 test now parses
  internal/adapter source with lexical scoping and compares the runtime
  rejection inventory with the frozen baseline plus exactly the four additions.
- Residual risk stated in the design note: during gone retention any same-UID
  local process may claim an unbound elastic slot; deployments that must prevent
  this set an explicit agent_pid.

## Gap 2: dynamic registration could not use the roster backend

- supervise accepts roster defaults (--roster/--roster-anchor/--node-id,
  --scope, --role-baseline, --roster-skew, --nonce-capacity,
  --nonce-per-node-capacity, --request-body-limit, --suppress-error-codes);
  register accepts the same as per-registration overrides; flags merge with
  documented precedence (per-register non-zero fields override defaults; non-nil
  maps replace default maps; explicit static-token policy suppresses inherited
  roster defaults; roster+token conflicts and unknown backends are rejected).
- Roster ownership check at register: the dynamic agent id must already exist
  in the verified roster and be owned by node_id; otherwise refused with
  roster_unavailable / roster_agent_not_owned (no runtime roster mutation).
- Incomplete roster configuration fails at startup/register and never binds
  plain HTTP; roster fields are persisted in the dynamic registration.json.
- Roster verification history (sequence/fork) is stored outside the disposable
  agent runtime directory so retirement cannot roll it back.
- nil vs empty scope/role maps are preserved through the control request,
  registration.json and config.json (omitzero).

## Deviation / extra

- Test-only race fix 3fb9696 as above.
- No schema v2, no adapter protocol change; additive reasons only.

## Verification limits

Race runs in CI cover the concurrent core; sandboxed reviewers cannot open TCP
sockets, so some integration suites were verified by the maintainer and CI.
