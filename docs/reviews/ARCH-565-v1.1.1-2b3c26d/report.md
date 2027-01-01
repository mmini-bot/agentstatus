# ARCH-565 report: 1.1.1 fixes for the macOS attach pilot defects

Head: 2b3c26d98816431dde3611de971dc2442205572e
Base: bf5b7012ff08bd44c43d6da2910446cce2945b8c (main after 1.1.0 docs)

## Pilot evidence (v1.1.0, real macOS host, roster-backed endpoint)

- The launchd job for the harness service has main pid P = /usr/bin/osascript,
  which starts the harness python process Q (child of P). With required
  corroboration the observer's supervisor-only discovery bound P, then the new
  shim (peer cred Q, same user, valid shim_token; corroboration accepts
  descendants) was rejected with "shim identity conflict rejected". After a
  fresh observer the endpoint rejected its hello with identity_conflict
  because the old identity P verified live. Pilot workaround: --corroborate
  off (shim peer cred binds directly).
- doctor failed endpoint_snapshot on the roster-backed endpoint: the Unix
  status socket returns nothing for roster backends when socket auth is off,
  so doctor saw EOF.
- The generated observer LaunchAgent plist had KeepAlive=true; when a second
  observer instance exited 0 because the lock was held, launchd restarted it
  every 5 s indefinitely.

## Fixes

1. Descendant upgrade (adapter core admission, attach_core.go; parent lookup
   wiring in attach.go):
   - allowed only while the bound identity source is supervisor and no shim
     identity has been accepted yet; Q must be a bounded descendant of P
     (same pid behaves as before);
   - on acceptance the bound identity stays P (pid, start token, started_at),
     the shim attaches, the reported identity source becomes peer_cred,
     observation becomes full, and no new hello is sent and generation does
     not change;
   - the accepted descendant pid+start token is remembered and only that
     exact identity may reconnect as the shim (same-H); a sibling descendant,
     pid reuse with a different start token, or another live identity stays a
     conflict; eligibility is cleared on equal-pid upgrade and the association
     is cleared on binding exit or replacement;
   - both accepted-descendant branches require the bound identity to be live;
     a dead wrapper takes the normal dead-binding replacement path
     (generation +2, exit notice for the old identity).
2. Status socket (internal/serve/status.go): with socket auth disabled on
   Unix, same-user peer credentials may read the non-sensitive snapshot
   (Sensitive cleared) also for roster-backed endpoints; cross-user peers,
   roster watch and the Windows socketauth path remain refused. doctor's
   endpoint_snapshot check passes on a healthy external/full snapshot and
   still fails on unreachable or degraded snapshots.
3. Launchd plist: KeepAlive is a dict {SuccessfulExit: false}; RunAtLoad true
   and ThrottleInterval unchanged.

## Review history of this delta (automated, read-only)

Round 1: descendant admission lifetime (High) and two nits (status refusal
tests accepting timeouts; threat-model wording). Round 2: those fixed, new
High: accepted-descendant reconnect / pid reuse must be gated on the bound
identity liveness. Round 3: fixed; PASS. CHANGELOG, docs/adapters.md,
docs/design/M8-attach-design.md and docs/threat-model.md updated.
