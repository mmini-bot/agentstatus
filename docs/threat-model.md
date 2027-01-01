# agentstatus threat model

Status: published, describes agentstatus 1.0 / status schema version 1.

## 1. Scope

### 1.1 The system in one paragraph

agentstatus is an open-source Go service that exposes the live status of one
agent over MCP as the resource `status://self`. Each agent gets its own
endpoint process. The endpoint offers two transports: a read-only local
socket for stdio attach, and Streamable HTTP. Streamable HTTP may be plain
HTTP only on loopback with the static-token backend; every other setup
requires TLS 1.3. A supervisor starts, restarts and retires endpoints. It
never reads status. Adapters (a generic wrapper, and a reference sidecar with
a thin plugin shim for one open-source harness) send status to the endpoint
over an owner-only Unix socket. The endpoint redacts the data when it
arrives, then serves it at one of five access levels. A pluggable policy
backend picks the level: static tokens, or a roster signed by a coordinator
plus a signed authentication header on each request. Any error gives level 0.
There are no write tools. Callers can observe the agent but never control it.

### 1.2 In scope

- The endpoint process: both transports, policy backends, redaction,
  subscriptions, and level projection of schema v1.
- The supervisor, only as far as it controls endpoint lifecycle.
- The adapter protocol on the local socket, the generic wrapper, the
  reference sidecar and its plugin shim.
- Roster and request authentication as the roster specification defines
  them.
- The example consumer (fleetview), as reference code that people will copy.
- Building and releasing the project's own artefacts.

### 1.3 Out of scope

- A central registry or aggregator. None exists, by design.
- TLS client authentication. Callers authenticate at the application layer
  with the signed header.
- Controlling the agent. No write tools exist. Any future write path needs a
  new threat model (see section 8).
- The security of the agent harness itself and of the operating system it
  runs on.

### 1.4 What readers should assume

- The host OS enforces user separation, file modes/ACLs and peer credentials
  correctly. Root and the agent's own user are trusted on the host where the
  agent runs. On Windows, AF_UNIX sockets expose only a peer PID that cannot
  be bound safely to the connecting process, so local socket servers use a
  per-socket random 256-bit token stored in a sibling `<socket>.token` file,
  presented as the first handshake line and compared in constant time; the
  token rotates when the server restarts and is deleted when it stops. The
  token is a bearer secret and on Windows gets its own protected owner-only
  DACL (granting full access only to the current user SID), applied when the
  file is created and verified before the token is written; failure removes
  the token and fails closed. Temporary adapter-check and Hermes event socket
  directories are created with the same owner-only protection. Because Unix
  file modes are not enforced as ACLs, AF_UNIX sockets and other runtime files
  still rely on the runtime directory NTFS ACL, and same-user processes are
  trusted.
- Clocks on roster nodes stay within the configured skew window (60 seconds
  by default, configurable from 1 to 300 seconds). A clock outside it causes
  denials, not acceptances.
- Ed25519, SHA-256 and TLS 1.3 as provided by the Go standard library are
  sound.
- "Status" means what the adapter reports. agentstatus protects who can see
  status. It cannot prove the status is true.
- Throughout this document, "level N" means:
  0 none, 1 presence, 2 progress, 3 runtime, 4 holder.

### 1.5 How to read the catalogue

Each threat carries an ID (TM-nn). The "Backed by" line names one of two
kinds of check:

- **T-xxx**: an automated test the test suite must contain. The test name
  should include the ID so it can be traced.
- **RV-xxx**: a review checklist item done before each release (section 7.5).

Section 10 maps the T-xxx IDs to the Go tests that currently cover them and
separately lists which release checks run in CI today versus proposed manual
checks.

R-nn items are requirements this model adds on top of the architecture
facts. Each one is checked by the test or review listed next to it. Until
that check passes, treat the item as a residual risk, not a mitigation.

## 2. Assets

| ID  | Asset | Why an attacker wants it |
|-----|-------|--------------------------|
| A1  | Level 1 data (presence: the agent exists and is alive) | Map the fleet. Learn when an agent is idle or offline. |
| A2  | Level 2 data (progress: phase, counters, activity) | Learn what the agent is working on and how fast. Time other attacks. |
| A3  | Level 3 data (runtime details as defined in schema v1) | Fingerprint the software stack. Find vulnerable versions or configuration. |
| A4  | Sensitive block (level 4 only, kept in memory only) | The richest content. Most likely to hold material close to secrets. Must reach only the agent's holder. |
| A5  | Withheld-field information | Even the fact that a field was withheld leaks that something shaped like a secret was there. |
| A6  | Control of endpoints (binary, listener, supervisor lifecycle) | Serve forged status. Collect credentials from callers. Deny service. |
| A7  | Identity keys: node Ed25519 private keys, TLS private keys, static tokens, scoped credentials | Impersonate a caller (read at its level) or an endpoint (collect requests, serve false data). |
| A8  | Coordinator signing key | Rewrite who is who: add nodes, change roles, change pins, issue credentials. |
| A9  | Roster integrity and freshness | A stale or forged roster restores revoked access or moves pins to the attacker. |
| A10 | Revocation list freshness | A stale list keeps revoked credentials working. |
| A11 | Availability of endpoints, supervisor and adapter ingestion | Hide what an agent is doing, or blind operators during an incident. |

Status data (A1 to A4) is nested: each level includes everything below it.
Leaking level N data counts as a level-N incident whatever the cause.

## 3. Actors and trust boundaries

### 3.1 Boundary diagram

    +------------------------------ host running the agent ------------------------------+
    |                                                                                    |
    |  [harness + plugin shim] --(allowlisted event metadata)--> [sidecar / wrapper adapter] |
    |                                                               |                    |
    |                                               B1: adapter socket, mode 0600,       |
    |                                                   peer credentials checked         |
    |                                                               v                    |
    |  [supervisor] --B5: lifecycle only--> [endpoint process: redaction, policy, MCP]   |
    |                                          |                     |                   |
    |                     B2: attach socket (read-only)   B3: loopback HTTP              |
    |                                          |          (static token only)           |
    +------------------------------------------|---------------------|-------------------+
                                               |                     |
                     local same-user / other-user processes          |
                                                                     |
                     B4: network, Streamable HTTP over TLS 1.3, SPKI pinned,
                         signed authentication header on every request
                                                                     |
                       [roster node / consumer, e.g. fleetview] -----+
                                     ^
                     B6: signed roster, credentials, revocation list
                                     |
                               [coordinator]

    B7: supply chain -- source, dependencies, build, release artefacts -- reaches every box.

### 3.2 Actors

| Actor | Trusted for | Not trusted for | Boundaries it touches |
|-------|-------------|-----------------|-----------------------|
| Local same-user (the agent's Unix user) | Everything on the host: may run adapters, read process memory, use attach. Same trust as the agent. | Nothing is withheld from this actor. agentstatus does not defend against it (section 6). | B1, B2, B3 |
| Local other-user | Nothing | Connecting to the adapter socket (rejected by mode and peer-credential check). Reading level data except through policy. Binding ports the endpoint uses (see TM-26). | B2 (if the socket mode allows it), B3 |
| Loopback / LAN peer (unauthenticated network client) | Nothing | Any read above level 0. Any write. Learning why a request failed. | B3, B4 |
| Verified roster node | Its own identity as stated in the roster. Reading at the level its role baseline and valid credentials grant. | Reaching level 4 without a holder credential for this exact agent. Speaking for another node. Changing the roster. | B4 |
| Coordinator | Signing the roster, issuing credentials, publishing revocations. This is the root of trust for the roster backend. | Reading status. It has no level unless it is also a roster node. It is not part of the request path. | B6 |
| Malicious or compromised adapter | Claiming the agent's status (status is only as true as its source) | Bypassing validation. Getting unredacted secrets out to non-holders. Crashing or stalling the endpoint. Reporting signals not declared in hello. | B1 |
| Malicious consumer (holds a valid but limited credential) | Reading at its granted level | Raising its level. Reusing its credential against other agents. Exhausting shared resources. | B4 |
| Supply chain (dependency authors, build environment, release channel) | Nothing beyond what verification establishes | Injecting code into endpoint, supervisor, adapters or consumer | B7 |

The supervisor sits inside the agent host's same-user zone. It can control
endpoints (A6), but by design it never handles status, so compromising it
does not give a direct read path. It does let an attacker replace the
endpoint (TM-46).

## 4. Threat catalogue

Each entry gives: scenario, boundary crossed, effect, mitigation already in
the design, residual risk, and what backs the mitigation.

### 4.1 Access decisions

**TM-01 Unauthenticated read**
- Scenario: A client sends an MCP read of `status://self` with no
  credentials, or with a malformed header or token.
- Boundary: B3, B4.
- Effect: A1 to A4 disclosed.
- Mitigation: Policy fails closed. A missing or invalid credential and any
  policy error all give level 0. Level 0 exposes no status.
- Residual: Level 0 still shows that the endpoint exists and speaks MCP.
- Backed by: T-AUTH-NONE. For every transport and backend, send no header,
  an empty header, a truncated header, and a header with an unknown key.
  Assert level 0 and an empty projection.

**TM-02 Wrong-level read (projection error)**
- Scenario: A caller correctly given level 2 receives a field that belongs
  to level 3 or 4, because projection is incomplete, a new schema field has
  no level, or serialisation includes the whole struct.
- Boundary: B3, B4.
- Effect: A3 or A4 disclosed to a lower-level caller.
- Mitigation: Five fixed levels, and the sensitive block is level 4 only.
- Residual: A schema v1 field with no level assigned. R-01: every field
  carries an explicit minimum level, and projection is allowlist-based (a
  field with no level is never sent).
- Backed by: T-PROJ-MATRIX, a table-driven test over every schema v1 field
  at every level. T-PROJ-UNTAGGED fails the build when a field has no level.
  RV-SCHEMA covers any schema change.

**TM-03 Level escalation through a logic error**
- Scenario: Combining a role baseline with credentials goes wrong. Examples:
  taking the maximum over credentials that failed validation, a cached
  decision outliving its inputs, a parse error mapped to a default role, or a
  zero value read as "allow".
- Boundary: B4.
- Effect: A caller gets a higher level than it should.
- Mitigation: Fail-closed rule: any policy, roster or credential error gives
  level 0, not "baseline only". Decisions expire, and subscriptions are
  re-authorised when they do.
- Residual: Mistakes in code paths that do not raise errors. R-02: a
  credential that fails validation makes the whole request level 0. It is
  not just ignored.
- Backed by: T-POLICY-FAILCLOSED, which injects an error at each policy step
  (roster load, roster signature, node lookup, header parse, signature,
  credential parse, validity window, revocation lookup) and asserts level 0.
  T-POLICY-PROPERTY is a property test: no input raises the level above what
  the roster and credentials allow.

**TM-04 Holder rule bypass**
- Scenario: The caller presents a holder credential that is for agent B
  against agent A, or that names a different node as holder, or that has
  expired. With the static backend, a token whose holder_for covers too much
  is used.
- Boundary: B4 (roster backend), B3 (static backend).
- Effect: A4 (sensitive block) disclosed.
- Mitigation: Level 4 is granted only for a credential that names the
  authenticated caller as holder for this agent. The signed header binds the
  credential to the caller's key and to the audience. Credentials are scoped
  and have validity windows. With static tokens, level 4 comes only through
  holder_for.
- Residual: Static holder_for is written by the operator, so a broad
  mapping is a configuration error. R-03: holder_for lists exact agent
  identifiers and has no wildcards.
- Backed by: T-HOLDER-WRONG-AGENT, T-HOLDER-WRONG-CALLER,
  T-HOLDER-EXPIRED, T-HOLDER-NOTYETVALID, T-HOLDER-REVOKED, each asserting
  level 3 or lower and no sensitive block. T-STATIC-HOLDER-SCOPE.

**TM-05 Role baseline misuse**
- Scenario: The coordinator gives a broadly used role a high baseline, or an
  attacker gets a node enrolled with such a role. Every node with that role
  reads level 3 on every agent.
- Boundary: B6 to B4.
- Effect: A3 disclosed widely.
- Mitigation: Roles come only from the signed roster. A baseline can never
  reach level 4, because level 4 always needs a holder credential.
- Residual: Choosing baselines is a policy decision. A roster that is too
  generous is honoured.
- Backed by: T-ROLE-NO-HOLDER (no role grants level 4 without a credential).
  RV-ROSTER-ROLES: roles and baselines are reviewed whenever the roster
  changes (section 7.3).

**TM-06 Static-token guessing or hash disclosure**
- Scenario: An attacker guesses tokens over loopback, or reads the
  configuration holding the SHA-256 hashes and guesses offline.
- Boundary: B3, and host file permissions.
- Effect: The token's level, up to 4 through holder_for.
- Mitigation: Only hashes are stored. Comparison is constant-time.
- Residual: SHA-256 is fast and unsalted, so offline guessing is only
  infeasible if tokens have high entropy. R-04: generated tokens carry at
  least 128 bits of randomness, and the documentation forbids tokens people
  choose themselves.
- Backed by: T-STATIC-CONSTTIME (the comparison uses the constant-time
  primitive; checked by review of the call site). RV-TOKEN-GEN.

**TM-07 Local attach misuse**
- Scenario: A process attaches through the stdio attach socket and reads
  status without network policy.
- Boundary: B2.
- Effect: Whatever level attach is given.
- Mitigation: Attach is read-only. No write tools exist on any transport.
- Residual: Who can attach depends on the socket's filesystem permissions.
  R-05: the attach socket is created with no access for other users unless
  the operator opts in, and the level it grants is documented. The endpoint's
  local status socket serves only the non-sensitive snapshot (the sensitive
  block is always cleared) on Unix when socket token auth is disabled, and
  only to a same-user peer credential, including on roster-backed endpoints;
  cross-user peers are refused. On roster-backed endpoints the unauthenticated
  local status socket still refuses `watch`, and unauthenticated fixed-level
  stdio/MCP attach remains refused. Same-user processes are already inside
  the trust zone (section 6 item 1); on Windows the socket token credential
  and the roster-backed status snapshot refusal remain unchanged.
- Backed by: T-ATTACH-MODE (checks socket mode after creation).
  T-ATTACH-NOWRITE (the tool list is empty of write tools).

### 4.2 Request authentication (roster backend)

**TM-08 Replay inside the skew window**
- Scenario: An attacker who sees a signed request (for example after TLS is
  intercepted, see TM-21) resends it within the configured skew window.
- Boundary: B4.
- Effect: The response is re-read at the victim's level.
- Mitigation: The signed header covers timestamp and nonce. A bounded nonce
  cache rejects nonces it has seen. Timestamps are accepted only within the
  configured skew of the verifier's clock (60 seconds by default, 1 to 300
  seconds configured; `RosterConfig.Skew`). During the first skew interval
  after a verifier starts, timestamps earlier than its start time are also
  refused by the startup guard.
- Residual: Nonce entries must stay in the cache for the whole acceptance
  window. A timestamp can be up to skew seconds in the future and stays valid
  until skew seconds in the past. R-06: a nonce stays in the cache through
  its own timestamp plus skew plus 1 second
  (`ts + skew + 1s`, implemented in `checkAndInsertNonce`), which can be up
  to `2 * skew + 1s` after the request arrives (121 seconds with the
  60-second default). Live entries are never evicted early.
- Backed by: T-REPLAY-SAME (an immediate replay is rejected).
  T-REPLAY-FUTURE (a request stamped at the future edge of the window and
  replayed after the window is rejected). T-REPLAY-RESTART (see residual in
  TM-10).

**TM-09 Timestamp skew and clock manipulation**
- Scenario: A captured request is reused after the endpoint's clock is
  pushed backwards. Or requests are made with future timestamps so they last
  longer.
- Boundary: B4, and host time sources.
- Effect: The replay window gets longer.
- Mitigation: A configurable skew limit in both directions (60 seconds by
  default, 1 to 300 seconds), together with the nonce cache and the startup
  guard during the first skew interval after process start.
- Residual: Anyone who controls the endpoint's clock can extend validity
  windows and credential lifetimes. Clock integrity is a deployment
  assumption (section 6).
- Backed by: T-SKEW-PAST and T-SKEW-FUTURE (default +61 s and -61 s
  rejected, +/-60 s accepted; configured skew uses the same bounds).

**TM-10 Nonce cache exhaustion and eviction replay**
- Scenario: Many valid-looking requests fill the bounded cache. Either new
  requests are refused (denial of service), or old nonces are evicted early
  and their requests can be replayed.
- Boundary: B4.
- Effect: Denial of service (A11), or replay (see TM-08).
- Mitigation: The cache is bounded and errors fail closed.
- Residual:
  - R-07: when the cache is full and no entry has expired, the endpoint
    rejects the new request. It never evicts an entry that is still inside
    its window.
  - R-08: a nonce enters the cache only after signature, audience, timestamp
    and credential checks pass. Filling the cache then needs a valid node
    key, so the attacker is a known roster node, which can be revoked.
  - An endpoint restart clears the in-memory nonce cache. The startup guard
    in `RosterProvider.Authenticate` refuses requests whose `ts` is earlier
    than the process start time during the first `skew` seconds after start,
    and the normal skew check refuses them afterwards, so a request captured
    before a restart is not replayable. A request timestamped at or after
    process start (including a future-skewed timestamp up to `skew` ahead)
    can still be replayed once across a restart until its timestamp leaves
    the skew window. Accepted: exposure is one read, at a level the attacker
    already observed, within the configured skew window.
- Backed by: T-NONCE-FULL-REJECTS, T-NONCE-UNSIGNED-NOT-CACHED,
  T-NONCE-NO-EARLY-EVICT.

**TM-11 Audience confusion between agents**
- Scenario: A request signed for agent A (perhaps a holder request) is
  presented to agent B, which might share a host, port range or credential
  scope.
- Boundary: B4.
- Effect: Reads at level 4 on another agent.
- Mitigation: Audience is part of the signed header. Holder credentials name
  the agent.
- Residual: R-09: the audience is compared byte-for-byte with the
  endpoint's own identity from the roster. No prefix match, no case folding,
  and no use of the Host header in its place.
- Backed by: T-AUD-OTHER-AGENT, T-AUD-CASE, T-AUD-PREFIX.

**TM-12 Signature canonicalisation pitfalls**
- Scenario: The verifier rebuilds the signed string differently from the
  signer. Ways this happens:
  - path normalisation: percent-encoding, dot segments, trailing slash,
    query string;
  - the body digest is computed over re-serialised JSON instead of the raw
    bytes;
  - the header appears twice, or has whitespace or case variants;
  - a field contains the delimiter, so field boundaries become ambiguous.
  An attacker uses the gap to apply a valid signature to a different
  request.
- Boundary: B4.
- Effect: A signed request is changed after signing. In the worst case, a
  signature is transplanted.
- Mitigation: The signature covers method, path, body digest, timestamp,
  nonce, audience and credential. Ed25519 has no algorithm choice to
  negotiate.
- Residual:
  - R-10: the digest is computed over the exact body bytes received, before
    any parsing.
  - R-11: the path is the raw request target as received, compared exactly.
    No route matching or normalisation happens before verification.
  - R-12: a request carrying more than one authentication header is level 0.
  - R-13: field encoding has unambiguous boundaries (length-prefixed or
    fixed order with a forbidden delimiter), as the roster specification
    defines.
- Backed by: T-CANON-VECTORS (published test vectors that the endpoint and
  fleetview must both pass). T-CANON-DUPHDR, T-CANON-PATH-VARIANTS,
  T-CANON-BODY-REORDER (semantically equal JSON with different bytes is
  rejected). RV-CANON for any change to the header format.

**TM-13 Credential scope and validity abuse**
- Scenario: The caller uses a credential before or after its validity
  window, outside its scope, or after it is revoked. Or a long-lived
  subscription keeps a credential's level after the credential is no longer
  valid.
- Boundary: B4, B6.
- Effect: Access that should have ended continues.
- Mitigation: Validity windows. The revocation list is checked on every
  request. Subscriptions are re-authorised when the decision expires, are
  filtered when the level drops, and are closed at level 0.
- Residual: For subscriptions, revocation can take up to the lifetime of
  the current decision to take effect. How fresh the revocation list is
  depends on distribution (TM-18).
- Backed by: T-CRED-WINDOW, T-CRED-SCOPE, T-CRED-REVOKED-REQ,
  T-SUB-REAUTH-REVOKE (revoke mid-subscription; assert the level drops or
  the subscription closes within one decision lifetime).

**TM-14 Static token replay on loopback**
- Scenario: A static token is a bearer secret. Anyone who obtains it, for
  example from a process listing, shell history or the port squatting in
  TM-24, can use it as often as they like.
- Boundary: B3.
- Effect: The token's level.
- Mitigation: The static backend allows plain HTTP only on loopback, and
  stores hashes.
- Residual: Bearer tokens have no replay protection. This is accepted for
  the static backend, which is meant for single-user hosts (section 7.1).
- Backed by: T-STATIC-NONLOOPBACK-REFUSED (the endpoint refuses to start
  plain HTTP on a non-loopback address).

### 4.3 Roster

**TM-15 Forged roster or forged node key**
- Scenario: An attacker supplies a roster with an added node, a raised
  role, or a replaced SPKI pin or Ed25519 key.
- Boundary: B6.
- Effect: Impersonating a caller (A1 to A4) or an endpoint.
- Mitigation: The roster is signed by the coordinator. The endpoint and
  fleetview both verify it. A verification failure is a roster error, which
  gives level 0.
- Residual: None while the coordinator key is safe.
- Backed by: T-ROSTER-BADSIG, T-ROSTER-TAMPER-EACH-FIELD.

**TM-16 Roster rollback**
- Scenario: An attacker replays an older roster that is still validly
  signed: one where a removed node still exists, an old pin is still there,
  or a lower role has not yet been applied.
- Boundary: B6.
- Effect: Revoked identities work again.
- Mitigation: The signature alone does not stop this.
- Residual: R-14: the verifier keeps the highest roster version it has
  accepted and rejects lower ones. Rosters carry an expiry, and an expired
  roster is a roster error (level 0). This must be checked against the
  roster specification. Until RV-ROSTER-MONO passes, rollback within a
  roster's lifetime is an open risk.
- Backed by: T-ROSTER-ROLLBACK, T-ROSTER-EXPIRED. RV-ROSTER-MONO.

**TM-17 Roster fork (equivocation)**
- Scenario: Different rosters with the same version, each validly signed,
  are shown to different verifiers. This happens if the coordinator is
  compromised or buggy.
- Boundary: B6.
- Effect: Verifiers disagree about who is who. Hard to spot.
- Mitigation: Signature verification on every copy. If a verifier sees two
  different rosters with the same sequence, it refuses the candidate, keeps
  the current roster for chaining, and enters fail-closed fork state for that
  sequence. Every request is then refused with `roster_fork` at level 0. Fork
  state is persisted to the configured fork-state file and restored across
  restarts; malformed or unreadable persisted state fails closed.
- Residual: With no central registry (a non-goal), verifiers cannot detect
  a fork among themselves. R-15: the verifier logs both roster digests when
  it detects a fork. Recovery requires publishing a valid roster whose
  sequence is strictly greater than the forked sequence; accepting it clears
  fork state and removes the persisted marker. Until then the node stays
  fail-closed.
- Backed by: T-ROSTER-SAMEVER-DIFFERENT, T-ROSTER-FORK-PERSIST,
  T-ROSTER-FORK-RECOVERY. Monitoring (section 7.4).

**TM-18 Stale roster or revocation list**
- Scenario: Distribution of the roster or revocation list stops, maybe
  blocked on purpose. Endpoints keep enforcing old data.
- Boundary: B6.
- Effect: Revocations do not reach endpoints.
- Mitigation: The revocation list is checked on every request. Expiry turns
  stale data into level 0 (R-14).
- Residual: Inside the expiry window, endpoints use old data. Expiry times
  should be set by the operator's revocation latency target (section 7.3).
- Backed by: T-ROSTER-EXPIRED, T-REVLIST-EXPIRED (if the revocation list
  carries an expiry), RV-ROSTER-MONO.

**TM-19 Revoked or compromised node key**
- Scenario: A node's Ed25519 key leaks. The attacker signs requests as that
  node.
- Boundary: B4.
- Effect: That node's level on every agent. Level 4 on the agents it holds
  credentials for.
- Mitigation: Revocation list checked on every request. A new roster removes
  the node. Credentials are scoped and limited in time.
- Residual: Exposure lasts until the revocation reaches each endpoint
  (TM-18), plus decision lifetime for open subscriptions (TM-13).
- Backed by: T-CRED-REVOKED-REQ, T-ROSTER-NODE-REMOVED.

**TM-20 Coordinator key compromise and rotation**
- Scenario: The coordinator signing key leaks. Or rotation is done badly,
  so verifiers stop trusting the new key, or keep trusting the old one.
- Boundary: B6.
- Effect: Total for the roster backend: arbitrary nodes, roles, pins and
  credentials.
- Mitigation: None inside the protocol. The coordinator key is the root of
  trust by design.
- Residual: Accepted. Recovery means distributing a new coordinator public
  key to every verifier out of band. R-16: verifiers pin coordinator keys
  from local configuration. They never take a new key from a roster signed
  by the old key alone.
- Backed by: RV-COORD-KEY (custody procedure, section 7.2).
  T-ROSTER-NEWKEY-UNPINNED (a roster signed by an unknown key is rejected).

### 4.4 Transport

**TM-21 TLS interception**
- Scenario: A network attacker terminates TLS with a certificate from a
  trusted or misissued CA.
- Boundary: B4.
- Effect: Responses are read. Captured requests may be replayed (TM-08).
- Mitigation: TLS 1.3 is required off loopback. Consumers pin the
  endpoint's SPKI from the signed roster, so CA trust is not enough. The
  signed header prevents forging requests even if TLS is broken.
- Residual: A consumer that skips pin checking. See TM-42 and
  T-FV-PIN-ENFORCED.
- Backed by: T-TLS-MIN13 (TLS 1.2 handshake refused).
  T-FV-PIN-MISMATCH (fleetview aborts before sending the authentication
  header).

**TM-22 Pin mismatch handling**
- Scenario: The pin does not match, and the consumer falls back to CA
  validation or asks the user.
- Boundary: B4.
- Effect: Same as TM-21.
- Mitigation: Pins come from the verified roster.
- Residual: R-17: a pin mismatch is a hard failure. No fallback, no option
  to override per connection, and the signed request is never sent.
- Backed by: T-FV-PIN-MISMATCH, T-FV-NO-FALLBACK.

**TM-23 Certificate and key rotation**
- Scenario: An endpoint rotates its TLS key before the roster carries the
  new pin, and consumers fail. Operators then turn off pinning to get things
  working again.
- Boundary: B4, B6.
- Effect: Availability loss first. Then security loss if pinning is turned
  off.
- Mitigation: SPKI pinning means renewing a certificate with the same key
  needs no roster change. Roster version 1 explicitly supports up to two
  sorted, unique `tls_spki_sha256` pins per node, validated by the roster
  schema and enforced by the endpoint and consumers.
- Residual: Changing the key needs a signed roster carrying both the old and
  new pins to reach consumers before the endpoint switches certificate. The
  old pin is removed in a later roster after rollover. A consumer that has
  not received the dual-pin roster still fails closed on pin mismatch
  (TM-22). See section 7.2.
- Backed by: T-TLS-RENEW-SAMEKEY (renewal keeps working).
  T-TLS-PIN-ROLLOVER (a connection with two pins accepts either certificate
  and refuses an unknown pin). RV-ROTATION-RUNBOOK.

**TM-24 Downgrade to plain HTTP, port squatting and browser requests**
- Scenario:
  - (a) An endpoint is configured for plain HTTP on a non-loopback address.
  - (b) A consumer follows a redirect, or a roster listen address, to
    `http://`.
  - (c) On loopback, another local user binds the endpoint's port while the
    endpoint is down, and collects static tokens or signed requests.
  - (d) A web page in a local browser sends requests to the loopback
    listener (DNS rebinding).
- Boundary: B3, B4.
- Effect: (a) and (b): data visible on the network. (c): tokens collected
  (TM-14). (d): requests from a browser.
- Mitigation: Plain HTTP is allowed only on loopback with the static
  backend. The roster backend requires TLS 1.3. Browsers cannot attach a
  static token they do not have, so (d) gets level 0.
- Residual:
  - R-18: the roster backend refuses to start without TLS, even on
    loopback. fleetview rejects non-https listen addresses and does not
    follow redirects.
  - R-19: the loopback listener rejects requests whose Host header is not a
    loopback literal.
  - (c) is not mitigated on hosts with several users. Such hosts should use
    the roster backend with TLS (section 7.1).
- Backed by: T-STATIC-NONLOOPBACK-REFUSED, T-ROSTER-REQUIRES-TLS,
  T-FV-NO-HTTP, T-FV-NO-REDIRECT, T-LOOPBACK-HOSTCHECK.

### 4.5 Information leakage

**TM-25 Secrets in status fields**
- Scenario: The harness or adapter puts an API key, token, JWT or URL with
  credentials into a status field, such as a task title or an error message.
- Boundary: B1 to B3/B4.
- Effect: The secret goes to every caller at that field's level.
- Mitigation: Redaction at ingestion rejects any whole field that matches a
  secret detector: keys, tokens, JWTs, credential URLs, high entropy, long
  base64 or hex, emails outside an allowlist, and operator patterns. Such
  fields are withheld, never masked, so no partial secret survives. Sensitive
  content is kept in memory only and is level 4 only.
- Residual: Detectors find patterns, not meaning (TM-26).
- Backed by: T-REDACT-CORPUS, a corpus of real-format positive samples per
  detector, each asserting the field is withheld and the original string
  appears nowhere in any level's output, notification or log.
  T-REDACT-NOMASK (no prefix or suffix of a rejected value survives).

**TM-26 Redaction evasion**
- Scenario: The secret is split across fields or updates, written in an
  encoding no detector covers (base32, separated digits, reversed text), kept
  short enough to fall under the entropy threshold, or is a password made of
  words.
- Boundary: B1.
- Effect: The secret is disclosed at the field's level.
- Mitigation: Whole-field rejection and operator patterns. Withholding
  without masking removes partial-match leaks.
- Residual: Accepted. Redaction is a safety net against accidents, not a
  defence against an adapter that is trying to leak data. A shim restricted to
  the schema allowlist still exposes tool names, model identifiers, versions
  and pseudonymous session identifiers (TM-35).
- Backed by: T-REDACT-EVASION. This is a known-limitations corpus: the
  tests record which evasions pass, so a regression or an improvement shows
  up. RV-REDACT for each detector change.

**TM-27 Withheld paths as an oracle**
- Scenario: The response lists withheld field paths. A path whose name is
  data (for example a map key built from content) leaks that content, or the
  list shows when a secret appeared.
- Boundary: B3, B4.
- Effect: A small disclosure about A5.
- Mitigation: Values are withheld whole, never masked.
- Residual: R-20: withheld paths are schema paths only. Keys inside a map
  that come from content are never echoed. A withheld path is listed only to
  callers whose level could see that field.
- Backed by: T-WITHHELD-LEVEL, T-WITHHELD-NO-DYNAMIC-KEYS.

**TM-28 Error strings as an oracle**
- Scenario: Error responses differ by cause: unknown node, bad signature,
  revoked credential, skew, nonce seen. An attacker learns which credentials
  are revoked, which nodes exist, or how far the endpoint's clock is off.
- Boundary: B3, B4.
- Effect: Reconnaissance. Faster attacks on TM-08 to TM-19.
- Mitigation: Every failure leads to the same outcome, level 0.
- Residual: R-21: the response seen by the caller is identical for every
  failure cause. The cause is recorded only in the local log, without the
  credential's value.
- Backed by: T-ERR-UNIFORM (compares response bytes across all failure
  causes).

**TM-29 Logs**
- Scenario: Logs record raw adapter messages, rejected field values,
  authentication headers, static tokens or sensitive-block content. Logs are
  often shipped off the host.
- Boundary: The local log store, then wherever logs are shipped.
- Effect: A4, A7 or secrets leave the protected zone.
- Mitigation: Rejected fields are withheld, never masked. Sensitive content
  is kept in memory only.
- Residual: R-22: logs never contain rejected values, sensitive-block
  content, authentication headers or tokens. Logs may contain field paths,
  detector names, node identifiers, nonce hashes and failure causes.
- Backed by: T-LOG-SCRUB: run the redaction corpus and authentication tests
  with logging at its most verbose, and assert that no secret or header bytes
  appear in the captured logs.

**TM-30 Notifications**
- Scenario: Subscription notifications carry changed values, or are sent to
  low-level subscribers when only higher-level data changed. Either way,
  data or activity leaks.
- Boundary: B3, B4.
- Effect: A2 to A4, or activity timing.
- Mitigation: Notifications are coalesced hints with no content. Callers
  must re-read at their current level. Level-drop filtering applies, and a
  subscription is closed at level 0.
- Residual: R-23: a hint goes to a subscriber only when the projection at
  that subscriber's level changed. Without this, a level 1 subscriber sees
  how often runtime data changes.
- Backed by: T-SUB-HINT-EMPTY, T-SUB-LEVEL-FILTER (a change visible only at
  level 3 sends no hint to a level 1 subscriber), T-SUB-CLOSE-L0.

**TM-31 Timing and size side channels**
- Scenario:
  - The time to answer depends on how far token or signature checks get.
  - Response size shows how many fields were withheld or how big the
    sensitive block is.
  - Notification timing shows the agent's activity.
- Boundary: B3, B4.
- Effect: Small disclosure, mostly about A2 and A5.
- Mitigation: Token comparison is constant-time. Hints carry no content.
- Residual: Response size and the rhythm of notifications are not hidden.
  This is accepted (section 6). Ed25519 verification time does not depend on
  secret data.
- Backed by: RV-CONSTTIME (review of comparison call sites).

**TM-32 Sensitive block persisting**
- Scenario: Sensitive content survives in swap, core dumps, crash reports or
  restart state after the agent is gone.
- Boundary: Process memory to disk.
- Effect: A4 can be recovered by local readers later.
- Mitigation: Kept in memory only, and dropped when the agent is gone.
- Residual: The OS may still write process memory to swap or core dumps.
  Guidance: disable core dumps for endpoint processes and use encrypted swap
  (section 7.1). Same-user and root can read memory directly (out of scope).
- Backed by: T-SENSITIVE-DROP (after the agent is gone, no level returns the
  sensitive block and the object is released). RV-NO-PERSIST (no code path
  writes the sensitive block to disk).

### 4.6 Adapters

**TM-33 Adapter spoofing on the local socket**
- Scenario: A process run by another user connects to the adapter socket
  and injects false status or secrets.
- Boundary: B1.
- Effect: Forged status (A11 in effect), or data planted for collection.
- Mitigation: Socket mode 0600 and a peer-credential check on Unix. On
  Windows, AF_UNIX exposes only a peer PID, and reopening that numeric PID
  cannot be bound to the connecting process without a PID-reuse race, so
  `PeerCredentials` fails closed and socket servers use a connection-bound
  credential instead: a fresh random 256-bit token written atomically to a
  sibling `<socket>.token` file, which gets a protected DACL granting full
  access only to the current user SID (applied at file creation and verified
  before the token is written, failing closed by removing the token otherwise),
  deleted on stop only if it still carries that server's token, and rotated on
  restart under a per-path lock. Clients present the token as the first
  newline-terminated line; the server compares it in constant time and rejects
  missing or wrong tokens before any handler runs.
- Residual: Any same-user process can read the token file (or otherwise act
  as the adapter). This is accepted; same-user is trusted. R-24: a second
  hello while a session is active is rejected, or replaces the old session
  explicitly; it never merges with it.
- Backed by: T-ADAPTER-OTHERUID (connection refused). T-ADAPTER-MODE.
  T-ADAPTER-DOUBLE-HELLO.

**TM-34 Malformed or flooding events**
- Scenario: An adapter sends invalid JSON, oversized lines, deep nesting,
  undeclared signals, or a high rate of messages.
- Boundary: B1.
- Effect: Endpoint crash or memory exhaustion (A11). Parser bugs.
- Mitigation: Hello declares signals. Every message is validated and gets a
  reply, so adapters cannot run unboundedly ahead of the endpoint. Messages
  are line-delimited.
- Residual: R-25: a maximum line length and a maximum nesting depth. A line
  over the limit closes the session. It is never buffered whole.
- Backed by: T-ADAPTER-FUZZ (a Go fuzz target on the message decoder and
  validator). T-ADAPTER-UNDECLARED. T-ADAPTER-LONGLINE.

**TM-35 Shim privacy leak**
- Scenario: The plugin shim in the harness forwards prompt text, file paths
  or tool arguments, or other free text, to the sidecar.
- Boundary: Harness to sidecar.
- Effect: User content enters status. Redaction might not catch it (TM-26).
- Mitigation: The shim emits only the frozen version-1 event allowlist:
  `v`, `ts`, `ev`, `session`, `tool`, `model`, `harness_version`,
  `shim_version`, `mode`, `ok` and `blocked`. It derives those values from
  observer-hook metadata, never from prompts, messages, tool arguments or
  results, and hashes the raw session id to a 16-character lowercase hex
  SHA-256 prefix. The sidecar validates every line before retaining it:
  unknown event names are dropped and counted separately from malformed
  lines; unknown extra members are ignored and never retained or forwarded;
  known strings are capped at 64 bytes and must match their identifier
  grammars (16 hex characters for `session`, restricted tool/model/version
  alphabets, and `cli` or `gateway` for `mode`); `ts` must be RFC 3339 with a
  literal `Z` suffix; and `blocked` must be a JSON boolean, not `null`.
  Malformed lines are dropped and counted.
- Residual: R-26: the shim and sidecar still forward operational metadata
  beyond event names. Tool names appear as `progress.phase`
  `tool:<name>` at level 2 (subject to ingestion redaction), model
  identifiers and harness version appear at level 3 as `runtime.model` and
  `runtime.harness_version` (also subject to redaction), and hashed session
  identifiers, mode and shim version cross the harness-to-sidecar boundary.
  Tool and model names can reveal internal capabilities or infrastructure;
  session prefixes are stable and linkable across events, and guessable if
  the raw session id has low entropy. Prompts, paths, arguments and results
  are outside the allowlist.
- Backed by: T-SHIM-ALLOWLIST (unknown event names are rejected, unknown
  members are dropped, and malformed identifiers/timestamps/booleans are
  rejected). T-SHIM-CANARY (canaries in prompts, paths, arguments, results
  and raw session ids never reach endpoint messages or logs).
  RV-SHIM (review of the shim on each harness version).

**TM-36 Compromised harness**
- Scenario: The harness or its plugins are compromised. They lie about
  status, or try to leak data through status fields.
- Boundary: B1.
- Effect: Status cannot be trusted. Leaks through redaction evasion (TM-26).
- Mitigation: There are no write tools, so a compromised harness gains no
  control path through agentstatus. Redaction limits accidental leaks.
  Validation limits parser attacks.
- Residual: Accepted. agentstatus reports; it does not attest (section 6).
- Backed by: T-ADAPTER-FUZZ, T-REDACT-CORPUS.

### 4.7 Denial of service

**TM-37 Subscription floods**
- Scenario: An authenticated caller opens many subscriptions, or opens and
  closes them repeatedly.
- Boundary: B3, B4.
- Effect: Memory and file-descriptor exhaustion. Other consumers lose
  access.
- Mitigation: Coalescing limits outbound hints to at most one pending per
  subscription. Level 0 closes subscriptions, so unauthenticated callers
  cannot hold them.
- Residual: R-27: limits on subscriptions per caller identity and per
  endpoint. When the limit is reached, new subscriptions are refused.
  Existing ones are not evicted.
- Backed by: T-SUB-LIMIT, T-SUB-L0-NOHOLD.

**TM-38 Slow consumers**
- Scenario: A subscriber stops reading its stream.
- Boundary: B3, B4.
- Effect: Buffers grow without limit. The endpoint blocks.
- Mitigation: Coalescing: hints carry no content, so the number pending per
  subscription is bounded no matter how fast status changes.
- Residual: R-28: a write deadline on each stream. A subscriber that misses
  it is closed. Status changes never wait on a consumer.
- Backed by: T-SUB-SLOW (a stalled reader does not delay ingestion or other
  subscribers).

**TM-39 Nonce cache pressure**
- See TM-10. When the cache is full, requests are rejected. Authenticated
  nodes can cause this. It is mitigated by revoking the node and is
  monitored (section 7.4).

**TM-40 Large bodies and order of checks**
- Scenario: An unauthenticated caller sends large bodies. The body must be
  read to compute its digest before the signature can be checked.
- Boundary: B3, B4.
- Effect: Memory and CPU exhaustion before authentication.
- Mitigation: The design does not state a body limit.
- Residual: R-29: a request body limit sized for MCP status reads, enforced
  while reading. R-30: cheap checks (header present, timestamp skew,
  audience, known node) run before the body is read and before signature
  verification.
- Backed by: T-BODY-LIMIT, T-CHECK-ORDER (a request with a bad timestamp is
  rejected without reading the body).

**TM-41 Endpoint or supervisor exhaustion**
- Scenario: An adapter or input that causes a crash makes the endpoint
  restart in a loop. Or many agents exhaust host limits. Or the supervisor
  is made to spawn endpoints without limit.
- Boundary: B1, B5.
- Effect: The supervisor consumes the host. Status is lost for all agents.
- Mitigation: One endpoint per agent isolates failures. The supervisor does
  not read status, so input from adapters and callers never reaches it.
- Residual: R-31: restarts back off, and the supervisor has a configured
  maximum number of endpoints.
- Backed by: T-SUP-BACKOFF, T-SUP-MAXENDPOINTS.

### 4.8 Consumer, endpoint control and supply chain

**TM-42 The example consumer as an attack surface**
- Scenario:
  - fleetview's node signing key is stolen from disk.
  - fleetview skips roster verification or pin checks in some code path.
  - A malicious endpoint returns status crafted to attack the operator's
    terminal or display (control characters, very large values).
  - People copy fleetview into production without its checks.
- Boundary: B4 (in the direction from endpoint to consumer), and consumer
  host.
- Effect: Requests signed in the consumer's name. Spoofed display. Terminal
  attacks.
- Mitigation: fleetview verifies the roster, signs requests and pins TLS. It
  uses only the public MCP interface.
- Residual:
  - R-32: fleetview treats every response as untrusted. It removes control
    characters and limits display length.
  - R-33: fleetview has no option to skip verification or pinning.
  - Key custody is the operator's job (section 7.2).
- Backed by: T-FV-PIN-ENFORCED, T-FV-ROSTER-REQUIRED, T-FV-SANITISE.
  RV-FV-FLAGS.

**TM-43 Malicious consumer probing**
- Scenario: A consumer with valid level 1 or 2 access probes for
  escalation: different paths, methods, batched JSON-RPC calls, resource
  URIs other than `status://self`.
- Boundary: B4.
- Effect: An attempt at TM-02 or TM-03.
- Mitigation: Only one resource exists. There are no write tools. Projection
  happens per level.
- Residual: R-34: unknown methods and URIs get the same level-0-style
  response. Batched calls are authorised per call, at the level of the
  request.
- Backed by: T-MCP-UNKNOWN-URI, T-MCP-BATCH-LEVEL, T-ATTACH-NOWRITE.

**TM-44 Dependency compromise**
- Scenario: A malicious or vulnerable Go module is included in the
  endpoint, adapters or fleetview.
- Boundary: B7.
- Effect: Any outcome, up to full compromise of the host user.
- Mitigation: The design's small surface limits the impact: no write tools,
  no central component, one process per agent.
- Residual: R-35: module checksums are pinned and verified. Dependencies
  outside the Go standard library are kept to a minimum. Each new dependency
  is reviewed. A vulnerability scanner is a proposed release check and is not
  yet configured in CI.
- Backed by: RV-DEPS (each release lists direct dependencies and reasons).
  Proposed: a CI vulnerability scan.

**TM-45 Build and release artefact tampering**
- Scenario: The build environment or release channel is compromised.
  Binaries do not match the source.
- Boundary: B7.
- Effect: Malicious endpoints, supervisors or adapters.
- Mitigation: None in the runtime design.
- Residual: R-36: builds are reproducible. Release artefacts come with
  signed checksums. Release notes give the source revision. These are
  release-process requirements, not runtime mitigations.
- Backed by: RV-RELEASE: an independent rebuild matches the checksums
  before the release is announced.

**TM-46 Endpoint replacement through the supervisor**
- Scenario: The supervisor's configuration or binary path is changed so it
  starts an attacker's endpoint for an agent.
- Boundary: B5.
- Effect: Forged status. Static tokens collected. If TLS keys are reachable,
  callers are impersonated.
- Mitigation: The supervisor runs in the same-user zone. Roster callers pin
  SPKI, so an impostor without the TLS key fails the pin.
- Residual: For the static backend, an impostor on loopback receives tokens
  (as in TM-24 (c)). Supervisor configuration must be protected like
  credentials.
- Backed by: RV-DEPLOY-PERMS (section 7.1).

## 5. Implemented mitigations summary

"Levels" lists the status data each mechanism protects. "Boundary" refers
to section 3.1.

| Mechanism (from the design) | Levels / assets | Boundary | Threats |
|-----------------------------|-----------------|----------|---------|
| Fail-closed policy (any error gives level 0) | All levels | B3, B4, B6 | TM-01, TM-03, TM-15, TM-28 |
| Five fixed access levels, projection per level | 1 to 4 | B3, B4 | TM-02, TM-43 |
| Level 4 only for a credential naming the caller as holder for this agent | 4 (A4) | B4 | TM-04, TM-05, TM-11 |
| Static backend: SHA-256 hashes, constant-time compare, holder_for | All, A7 | B3 | TM-06, TM-04 |
| Plain HTTP only on loopback with the static backend; TLS 1.3 otherwise | All, A7 | B3, B4 | TM-21, TM-24 |
| Signed header (method, path, body digest, timestamp, nonce, audience, credential) | All, A7 | B4 | TM-08, TM-11, TM-12 |
| Configurable skew limit (default 60 s, 1 to 300 s) and startup guard | All | B4 | TM-08, TM-09, TM-10 |
| Bounded nonce cache (entries held through `ts + skew + 1s`) | All, A11 | B4 | TM-08, TM-10 |
| Scoped credentials with validity windows | 3 to 4 | B4, B6 | TM-04, TM-13, TM-19 |
| Revocation list checked on every request | All, A10 | B4, B6 | TM-13, TM-19 |
| Coordinator-signed roster (Ed25519 node keys, roles, listen addresses, SPKI pins) | All, A8, A9 | B6 | TM-05, TM-15, TM-21 |
| TLS SPKI pinning by consumers | All, A7 | B4 | TM-21, TM-22, TM-23, TM-46 |
| Redaction at ingestion, whole-field withholding, never masking | 1 to 3, A5 | B1 | TM-25, TM-26, TM-29 |
| Sensitive block kept in memory only, dropped when the agent is gone, level 4 only | 4 | B1 to B4 | TM-32 |
| Hints with no content, coalesced | 1 to 4, A11 | B3, B4 | TM-30, TM-37, TM-38 |
| Re-authorisation when a decision expires, level-drop filtering, closure at level 0 | All | B3, B4 | TM-13, TM-30, TM-37 |
| Adapter socket mode 0600 and peer-credential check | A11, data integrity | B1 | TM-33 |
| Signals declared in hello, every message validated, a reply for every message | A11 | B1 | TM-34 |
| Shim emits only the version-1 event allowlist; sidecar validates and drops unknown members | Harness content; operational metadata | Harness to sidecar | TM-35 |
| No write tools on any transport | Agent control | B2, B3, B4 | TM-07, TM-36, TM-43 |
| One endpoint per agent; supervisor never reads status | A6, A11 | B5 | TM-41, TM-46 |
| fleetview verifies roster, signs requests, pins TLS | A7 for consumers | B4 | TM-21, TM-42 |

R-01 to R-36 (section 4) complete this table. Until its test or review
passes, each one is a residual risk.

## 6. Residual risks and non-goals for 1.0

These are deliberate. Each states the deployment assumption that makes it
acceptable.

1. **Same-user and root on the agent host.** They can read endpoint memory,
   pose as the adapter, replace the endpoint, read keys and read the local
   non-sensitive status snapshot over the Unix status socket (including on
   roster-backed endpoints). Why accepted: the agent itself runs as this
   user, so anyone who has that user already has the agent. Separate agents
   by Unix user, not by agentstatus.
2. **The truth of status.** A compromised harness or adapter can report
   anything. Why accepted: agentstatus shows what an agent says about
   itself. Attestation would need a different trust root.
3. **A redaction bypass on purpose.** Detectors stop accidents, not
   determined exfiltration (TM-26). Why accepted: an adapter that wants to
   leak data has other channels anyway. The shim's version-1 event allowlist
   and sidecar validation restrict it to tool/model/version identifiers,
   mode, booleans and hashed session prefixes; it is not content-free
   (TM-35).
4. **Coordinator key compromise.** It is total for the roster backend, and
   recovery is out of band (TM-20). Why accepted: a single root of trust is
   the price of having no central registry. The key is kept offline (section
   7.2).
5. **Roster forks cannot be detected** across verifiers without a shared
   log (TM-17). Why accepted: a central registry or transparency log is a
   non-goal for 1.0.
6. **Revocation delay** up to the roster or revocation list expiry, plus
   decision lifetime for open subscriptions (TM-13, TM-18). Why accepted:
   operators choose expiry times to fit their revocation target.
7. **Static-token backend on hosts with several users.** Bearer tokens over
   plain HTTP on loopback can be collected through port squatting (TM-24 (c),
   TM-46). Why accepted: the static backend is for single-user hosts and
   development. Anywhere else, use the roster backend.
8. **Traffic analysis and side channels**: response size, the rhythm of
   notifications, and connection patterns (TM-31). Why accepted: padding and
   cover traffic cost more than they are worth for this data.
9. **Replay once after a restart** for a request timestamped at or after
   process start, within the configured skew window (TM-10). The startup
   guard refuses timestamps earlier than process start, and normal skew
   checks refuse them afterwards. Why accepted: a single read, at a level
   the attacker already observed.
10. **Clock integrity.** Whoever controls the endpoint's clock controls
    validity windows (TM-09). Why accepted: synced time is a basic host
    requirement.
11. **Denial of service by authenticated nodes** at volume. Bounded by
    R-07, R-27 and R-29, and stopped by revocation, not by rate fairness.
12. **Not provided by design:** a central registry or aggregator; TLS client
    authentication (callers authenticate with the signed header);
    controlling the agent; protecting status from the host's
    administrators.

## 7. Deployment guidance

### 7.1 Listener and host hygiene

- Use the static-token backend only on a single-user host, or for local
  development. Anywhere a network or other local users are present, use the
  roster backend with TLS 1.3.
- Bind plain HTTP only to a loopback literal. Do not put a TLS-terminating
  proxy in front of the endpoint: that breaks SPKI pinning and moves the
  trust boundary.
- Run each agent's endpoint as that agent's Unix user. Do not share a user
  between agents whose holders differ.
- Leave the adapter socket and the attach socket in a directory only the
  agent user can access. Grant attach to other users only on purpose, and
  write down the level it gives.
- Disable core dumps for endpoint processes. Use encrypted swap or no swap.
- Protect supervisor configuration and endpoint binaries like credentials
  (TM-46).

### 7.2 Key custody

- **Coordinator key:** keep it offline or in hardware. Use it only to sign
  rosters, credentials and revocation lists. Install its public key on
  verifiers from local configuration (R-16). Write down a recovery
  procedure for compromise before deployment.
- **Node Ed25519 keys:** one per node, generated on the node, readable only
  by the consumer's user, and never shared between nodes.
- **TLS keys:** one per endpoint. Rotate the key by publishing the new SPKI
  pin next to the old one in a signed roster (the schema allows up to two
  pins per node), waiting for it to propagate, deploying the new
  certificate, then removing the old pin in the next roster. Renewing a
  certificate with the same key needs no roster change.
- **Static tokens:** generate at least 128 random bits. Store only the
  hashes on the endpoint. Map holder_for to exact agent identifiers.
- **Credentials:** issue the shortest validity window that works.
  Holder credentials name exactly one agent and one caller.

### 7.3 Roster handling

- Increase the roster version on every change, and set an expiry no longer
  than the longest revocation delay you will accept.
- Review roles and baselines on every roster change. Watch any role whose
  baseline is level 3 (TM-05).
- Distribute the roster and revocation list on a schedule well inside the
  expiry, so a missed delivery is noticed before it fails closed.
- Keep every published roster and its digest, so a fork can be shown
  afterwards (TM-17).
- Keep the fork-state file on durable storage. A detected fork persists
  fail-closed state across restarts; recover by publishing a valid roster
  whose sequence is strictly greater than the forked sequence. A higher
  sequence clears the fork state and removes the marker.

### 7.4 What to monitor

| Signal | Possible meaning |
|--------|------------------|
| Level 0 decisions per failure cause (from the local log) | Probing, a stale roster, clock drift |
| Skew rejections from one node | That node's clock, or replay attempts |
| Nonce cache occupancy and full-cache rejections | TM-10 pressure; find the node responsible |
| Two different rosters with the same version (R-15) | Equivocation or coordinator compromise |
| Roster or revocation list age against its expiry | Distribution failure (TM-18) |
| Count of redaction withholds per detector | A harness change that leaks secrets |
| Adapter sessions rejected (peer credentials or socket token, validation, long lines) | Spoofing or adapter bugs |
| Subscription count and slow-consumer closures | TM-37, TM-38 |
| Supervisor restarts per endpoint | A crash loop or exhaustion (TM-41) |
| Pin mismatches reported by consumers | Interception, or a rotation done out of order |

### 7.5 Release review checklist

Before each release, the RV items in section 4 are checked and recorded:
RV-SCHEMA, RV-ROSTER-ROLES, RV-TOKEN-GEN, RV-CANON, RV-ROSTER-MONO,
RV-COORD-KEY, RV-ROTATION-RUNBOOK, RV-REDACT, RV-CONSTTIME, RV-NO-PERSIST,
RV-SHIM, RV-FV-FLAGS, RV-DEPS, RV-RELEASE, RV-DEPLOY-PERMS.

What CI enforces today (`.github/workflows/ci.yml`) is limited to:

- the `test` job: `gofmt -l .`, `go vet ./...`, `CGO_ENABLED=0 go build ./...`
  and `go test ./...`;
- the `shim-python` job: the Python shim unit tests;
- the `fuzz` job: seed-only execution of the five native fuzz targets with
  `go test -run='^Fuzz'`.

Active mutation fuzzing is the separate manual `workflow_dispatch` job
`fuzz-mutation`; it is not part of push/pull-request CI. The RV-xxx items
above are manual release reviews, not separate CI jobs. Some are partly
backed by Go tests that run in CI (RV-SCHEMA, RV-CANON, RV-REDACT, RV-SHIM,
RV-NO-PERSIST), while RV-ROSTER-ROLES, RV-TOKEN-GEN, RV-ROSTER-MONO,
RV-COORD-KEY, RV-ROTATION-RUNBOOK, RV-CONSTTIME, RV-FV-FLAGS, RV-DEPS,
RV-RELEASE and RV-DEPLOY-PERMS remain proposed/manual checks. In particular,
the TM-44 vulnerability scan and TM-45 reproducible-build/checksum
verification are proposed release checks, not current CI jobs.

## 8. Versioning

- This model describes agentstatus 1.0 and status schema version 1. The
  model's revision appears at the top of this file.
- The model is revised, in the same change, whenever any of these changes:
  the access levels or the level of any field; the authentication header or
  its canonical form; roster or credential formats; the revocation rules;
  transports or TLS policy; redaction rules or the withholding behaviour;
  subscription semantics; the adapter protocol or the shim's forwarded
  fields. A change in any of these areas that does not update this file is
  incomplete.
- Schema version 2, or any write tool, needs a new threat model. Neither
  can ship under this one.
- How changes are communicated:
  - The changelog for each release has a "Security model" section listing
    new and closed threats (TM IDs) and requirements (R IDs).
  - Vulnerabilities are reported and announced through the project's
    published security policy.
  - Fixed vulnerabilities get an advisory that names the TM ID it relates
    to.
- TM and R IDs are never reused. Retired items stay listed as "retired"
  with a reason.

## 9. Decisions taken in this document

1. **Same-user and root are inside the trust zone** of the agent host. The
   model does not try to defend against them.
2. **Status integrity is a non-goal.** The model protects confidentiality
   and availability of status, not whether it is true.
3. **Redaction is classed as a safety net against accidents.** The shim's
   version-1 event allowlist and sidecar identifier validation are the main
   control against prompt, path, argument and result content leaking; tool
   names, model names, versions, mode and pseudonymous session identifiers
   remain disclosed metadata (TM-35).
4. **Requirements are kept apart from mitigations.** Behaviour the
   architecture does not state (R-01 to R-36) is written as a requirement
   with a test or review. It is not claimed as implemented until that check
   passes.
5. **Signed checks run before stateful ones.** The nonce cache may only
   record requests that pass the signature check, and a full cache rejects
   requests rather than evicting entries early (R-07, R-08). This trades
   availability for replay safety.
6. **One uniform response for every failure cause**, with causes logged
   only locally (R-21).
7. **Roster rollback and fork defences depend on version and expiry
   handling.** These must be checked against the roster specification
   (RV-ROSTER-MONO). Until then, rollback is listed as an open risk, not a
   mitigated one.
8. **The static-token backend is for single-user hosts only.** Use on a
   host with several users is a documented residual risk, not a supported
   setup.
9. **The coordinator key is the single root of trust.** Its recovery is out
   of band and must be planned before deployment.
10. **fleetview is in scope.** It is reference code, so it is held to the
    same verification and pinning rules as any consumer. It has no options
    to skip them.

## 10. Test traceability

The table maps each T-xxx ID from the catalogue to existing Go tests in this
repository or records it as proposed (no dedicated Go test yet). Proposed
items are not claimed as verified. A test name including the T-ID itself is
still preferred for new tests.

| Check IDs | Go test(s) / status |
|---|---|
| T-ADAPTER-DOUBLE-HELLO | Proposed (same-connection second hello); cross-connection replacement is covered by `internal/adapter/protocol_test.go` TestAdapterConnectionGenerationReplacementAndShutdown. |
| T-ADAPTER-FUZZ | `internal/adapter/fuzz_test.go` FuzzAdapterMessageDecodeAndIngest (seed corpus run in CI). |
| T-ADAPTER-LONGLINE | `internal/adapter/protocol_test.go` TestAdapterOversizedLineRejectedAndBounded. |
| T-ADAPTER-MODE | `internal/adapter/protocol_test.go` TestAdapterProtocolHelloFirstUndeclaredAndLengthLimits. |
| T-ADAPTER-OTHERUID | Proposed (no cross-UID peer-credential test). |
| T-ADAPTER-UNDECLARED | `internal/adapter/protocol_test.go` TestAdapterProtocolHelloFirstUndeclaredAndLengthLimits. |
| T-ATTACH-MODE | Proposed (attach is exercised by `internal/mcpserver/m2_e2e_test.go` TestE2EServeAdapterProtocolLevel3AndStdioAttach, without a mode assertion). |
| T-ATTACH-NOWRITE | Proposed (no write tools exist; no dedicated tool-list assertion). |
| T-AUD-CASE, T-AUD-PREFIX | Proposed (exact audience rejection is covered by TestRosterProviderAuthHeaderSignatureAndNonce; no dedicated case/prefix vectors). |
| T-AUD-OTHER-AGENT | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce, TestRosterProviderAudienceCheckedBeforeNonce; `internal/mcpserver/roster_e2e_test.go` TestRosterBackendHTTPRefusals. |
| T-AUTH-NONE | `internal/mcpserver/server_test.go` TestHTTPNoTokenFileIsLevelZero, TestStdioLevelZeroRoundTrip; `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce; `internal/mcpserver/roster_e2e_test.go` TestRosterBackendHTTPRefusals. |
| T-BODY-LIMIT | `internal/policy/roster_test.go` TestRosterProviderStartupGuardAndBodyLimit. |
| T-CANON-BODY-REORDER, T-CANON-PATH-VARIANTS | `internal/vectors/vectors_test.go` TestAllRequiredVectorsPass; `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce. |
| T-CANON-DUPHDR | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce. |
| T-CANON-VECTORS | `internal/vectors/vectors_test.go` TestAllRequiredVectorsPass; `rosterauth/request_test.go` TestRequestSigningBytesExactTenLines, TestSignerMatchesM4VectorsByteForByte; `roster/public_test.go` TestPublicRosterVectors. |
| T-CHECK-ORDER | `internal/policy/roster_test.go` TestRosterProviderAudienceCheckedBeforeNonce, TestRosterProviderStartupGuardAndBodyLimit. |
| T-CRED-REVOKED-REQ | `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder; `internal/policy/reauthorize_test.go` TestF8F9F10RosterInstallReloadScopeAndFork. |
| T-CRED-SCOPE | `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder, TestRosterProviderAdditionalFailClosedCases; `internal/policy/reauthorize_test.go` TestF7RosterDeadlineBoundaryAgreementAndReauthorizeChecks, TestF8F9F10RosterInstallReloadScopeAndFork. |
| T-CRED-WINDOW | `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder; `internal/policy/static_test.go` TestStaticTokensAcceptWrongExpiredRevoked; `internal/policy/reauthorize_test.go` TestF7RosterDeadlineBoundaryAgreementAndReauthorizeChecks. |
| T-ERR-UNIFORM | Proposed (empty refusal bodies are checked in TestRosterBackendHTTPRefusals, but no byte-for-byte comparison across all failure causes). |
| T-FV-NO-FALLBACK | `internal/pinning/pinning_test.go` TestPinnedDialMatchingMismatchAndRotation; `internal/serve/tls_test.go` TestServeRosterTLSRefusesUnauthorizedSelfSignedCert. |
| T-FV-NO-HTTP, T-FV-NO-REDIRECT | `internal/pinning/pinning_test.go` TestRosterClientRefusesNonHTTPSRequestsAndRedirects. |
| T-FV-PIN-ENFORCED | `internal/pinning/pinning_test.go` TestPinnedDialMatchingMismatchAndRotation, TestPinnedDialSecondConnectionReverifies, TestRosterClientInvalidatesCachedTransportOnBindingAndExpiry; `internal/serve/tls_test.go` TestServeRosterTLSEndToEndWithPin. |
| T-FV-PIN-MISMATCH | `internal/pinning/pinning_test.go` TestPinnedDialMatchingMismatchAndRotation; `internal/serve/tls_test.go` TestServeRosterTLSRefusesUnauthorizedSelfSignedCert. |
| T-FV-ROSTER-REQUIRED | `internal/pinning/pinning_test.go` TestResolveAgentNodeRejectsUnusableSnapshots; `examples/fleetview/review_test.go` TestReviewRosterValidityEnforcedAtBoundariesAndRetries. |
| T-FV-SANITISE | `examples/fleetview/review_test.go` TestReviewRefusalHeaderCodeIsSanitized, TestReviewPrepareStatusRejectsInvalidSnapshots; `examples/fleetview/unit_test.go` TestPrepareStatusSensitiveStripping. |
| T-HOLDER-EXPIRED | `internal/policy/m3_test.go` TestStaticHolderForIsExactAndNeverDefault; `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder. |
| T-HOLDER-NOTYETVALID | `internal/policy/static_test.go` TestStaticTokensAcceptWrongExpiredRevoked (not-yet-valid token), TestStaticTokensLevel4HolderCap. |
| T-HOLDER-REVOKED | `internal/policy/m3_test.go` TestStaticHolderForIsExactAndNeverDefault; `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder; `internal/policy/reauthorize_test.go` TestF8F9F10RosterInstallReloadScopeAndFork. |
| T-HOLDER-WRONG-AGENT | `internal/policy/m3_test.go` TestStaticHolderForIsExactAndNeverDefault; `internal/policy/static_test.go` TestStaticTokensLevel4HolderCap, TestStaticHolderAudienceSeparationAndExactAuthorizeMatch; `internal/mcpserver/m3_test.go` TestHolderLevel4VisibleOnlyToNamedHolder. |
| T-HOLDER-WRONG-CALLER | `internal/policy/m3_test.go` TestStaticHolderForIsExactAndNeverDefault; `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder. |
| T-LOG-SCRUB | `internal/serve/m3_test.go` TestServeSensitiveIngestionRedactionPersistenceAndLogs; `internal/adapters/hermes/sidecar_test.go` TestSidecarCanaryLeakAndProtocolMessages; `internal/policy/static_test.go` TestStaticTokensAcceptWrongExpiredRevoked. |
| T-LOOPBACK-HOSTCHECK | `internal/mcpserver/server_test.go` TestHTTPHardeningAndBearerAuth; `internal/serve/tls_test.go` TestTLSTransportHostAndOriginRestrictions; `internal/mcpserver/authority_test.go` TestHandlerEnforcesAuthorityPortsAndOriginSchemes. |
| T-MCP-BATCH-LEVEL | Proposed (no dedicated batch JSON-RPC authorization test). |
| T-MCP-UNKNOWN-URI | `internal/mcpserver/server_test.go` TestHTTPHardeningAndBearerAuth; `internal/mcpserver/m5_integration_test.go` TestM5F23SubscribeOtherURINotFound. |
| T-NONCE-FULL-REJECTS | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce. |
| T-NONCE-NO-EARLY-EVICT | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce, TestRosterProviderTimestampSkewBoundariesAndOverflow, TestRosterProviderConfigurableSkewAndNonceRetention. |
| T-NONCE-UNSIGNED-NOT-CACHED | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce. |
| T-POLICY-FAILCLOSED | `internal/policy/policy_test.go` TestEnforceInvariantsInvalidLevelFailsClosed; `internal/mcpserver/server_test.go` TestHTTPSameSessionPolicyFailureRefused; `internal/policy/roster_test.go` TestRosterProviderAdditionalFailClosedCases, TestRosterProviderBindsAuthenticatedSnapshot. |
| T-POLICY-PROPERTY | Proposed (no dedicated policy property test). |
| T-PROJ-MATRIX | `internal/endpoint/snapshot_test.go` TestFilterPerLevel; `internal/endpoint/fields_test.go` TestFieldLevelsAssignedAsDesigned; `internal/endpoint/schema_freeze_test.go` TestSchemaV1GoldenSnapshots, TestSchemaV1ExitMetadataVisibility. |
| T-PROJ-UNTAGGED | `internal/endpoint/fields_test.go` TestFieldLevelsCoverEverySchemaField. |
| T-REDACT-CORPUS | `internal/redact/redact_test.go` TestKnownBadCorpusRejected, TestKnownGoodCorpusBaseline, TestDetectorCoveragePerFormat; `internal/endpoint/m3_test.go` TestStoreRedactionRejectsWholeFieldAndRecordsWithheld; `internal/mcpserver/m3_e2e_test.go` TestE2EServeHolderHTTPAndAdapterRedaction. |
| T-REDACT-EVASION | Proposed (known-bad and known-good corpora exist, but no separate recorded evasion-limitations corpus). |
| T-REDACT-NOMASK | `internal/redact/redact_test.go` TestBase64DecodedDetectionDoesNotMask; `internal/endpoint/m3_test.go` TestStoreRedactionRejectsWholeFieldAndRecordsWithheld, TestRuntimeRejectionClearsPreviousAndRestartGoneDoNotReveal. |
| T-REPLAY-FUTURE | `internal/policy/roster_test.go` TestRosterProviderTimestampSkewBoundariesAndOverflow, TestRosterProviderConfigurableSkewAndNonceRetention. |
| T-REPLAY-RESTART | `internal/policy/roster_test.go` TestRosterProviderStartupGuardAndBodyLimit (startup guard; no full process-restart replay test). |
| T-REPLAY-SAME | `internal/policy/roster_test.go` TestRosterProviderAuthHeaderSignatureAndNonce; `internal/mcpserver/roster_e2e_test.go` TestRosterBackendHTTPRefusals. |
| T-REVLIST-EXPIRED | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork; `internal/policy/roster_test.go` TestRosterProviderReloadForkPersistenceAndStateErrors. |
| T-ROLE-NO-HOLDER | `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder; `internal/policy/policy_test.go` TestEnforceInvariantsInvalidLevelFailsClosed. |
| T-ROSTER-BADSIG, T-ROSTER-TAMPER-EACH-FIELD | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork, TestStrictParsingRefusals; `roster/public_test.go` TestPublicRosterVectors. |
| T-ROSTER-EXPIRED | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork, TestExpiredCurrentRosterStillChains; `internal/policy/roster_test.go` TestRosterProviderReloadForkPersistenceAndStateErrors, TestRosterProviderRetriesNotYetValidRoster. |
| T-ROSTER-FORK-PERSIST, T-ROSTER-FORK-RECOVERY | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork; `internal/policy/roster_test.go` TestRosterProviderReloadForkPersistenceAndStateErrors; `internal/policy/reauthorize_test.go` TestF8F9F10RosterInstallReloadScopeAndFork. |
| T-ROSTER-NEWKEY-UNPINNED | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork, TestStrictParsingRefusals. |
| T-ROSTER-NODE-REMOVED | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork; `internal/policy/roster_test.go` TestRosterProviderCredentialRolesRevocationHolder. |
| T-ROSTER-REQUIRES-TLS | `internal/serve/tls_test.go` TestServeTransportStartupMatrix; `internal/serve/roster_test.go` TestServeRosterBackendRefusesNonLoopbackAndBadConfig. |
| T-ROSTER-ROLLBACK | `internal/policy/roster_test.go` TestRosterProviderPersistsAcceptedStateAcrossRestart, TestRosterProviderReloadForkPersistenceAndStateErrors; `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork. |
| T-ROSTER-SAMEVER-DIFFERENT | `internal/roster/roster_test.go` TestVerifierSignatureValiditySequenceFork, TestForkLogsBothRosters; `internal/policy/roster_test.go` TestRosterProviderReloadForkPersistenceAndStateErrors. |
| T-SENSITIVE-DROP | `internal/endpoint/m3_test.go` TestStoreSensitiveDroppedOnGoneAndNeverPersisted; `internal/serve/m3_test.go` TestServeSensitiveDroppedWhenAgentGone; `internal/mcpserver/m3_test.go` TestHolderLevel4VisibleOnlyToNamedHolder. |
| T-SHIM-ALLOWLIST | `internal/adapters/hermes/events_test.go` TestDecodeEventLineValidation, TestDecodeEventLineCapsStringsAndDropsUnknownFields; `internal/adapters/hermes/fuzz_test.go` FuzzDecodeEventLine. |
| T-SHIM-CANARY | `internal/adapters/hermes/sidecar_test.go` TestSidecarCanaryLeakAndProtocolMessages; `internal/adapters/hermes/shim_python_test.go` TestPythonShimUnitTests. |
| T-SKEW-FUTURE, T-SKEW-PAST | `internal/policy/roster_test.go` TestRosterProviderTimestampSkewBoundariesAndOverflow, TestRosterProviderConfigurableSkewAndNonceRetention. |
| T-STATIC-CONSTTIME | `internal/policy/static_test.go` TestStaticTokensExactTokenMatchBehavior (behaviour; constant-time call-site review is RV-TOKEN-GEN). |
| T-STATIC-HOLDER-SCOPE | `internal/policy/static_test.go` TestStaticTokensLevel4HolderCap, TestStaticHolderForIsExactAndNeverDefault, TestStaticHolderAudienceSeparationAndExactAuthorizeMatch. |
| T-STATIC-NONLOOPBACK-REFUSED | `internal/serve/tls_test.go` TestServeTransportStartupMatrix; `internal/mcpserver/server_test.go` TestValidateLoopbackListenAddr. |
| T-SUB-CLOSE-L0 | `internal/notifier/auth_test.go` TestReauthorizationErrorClosesFailClosed, TestAuthDeadlineClosesWithMarkerLogAndGrace; `internal/mcpserver/server_test.go` TestHTTPSameSessionDowngradeTakesEffect. |
| T-SUB-HINT-EMPTY | `internal/mcpserver/m5_integration_test.go` TestM5SubscribeNotifyUnsubscribeAndVolatile. |
| T-SUB-L0-NOHOLD | `internal/mcpserver/m5_integration_test.go` TestM5F15LevelZeroRefusalMatchesRead; `internal/notifier/auth_test.go` TestAuthDeadlineClosesWithMarkerLogAndGrace. |
| T-SUB-LEVEL-FILTER | `internal/endpoint/m5_test.go` TestF5HeartbeatBandNotifiesOnlyLevel2AndAbove, TestF6RuntimeOnlyChangeNotifiesLevel3And4Only; `internal/notifier/auth_test.go` TestPolicyChangeLevelDropFiltersLaterChanges. |
| T-SUB-LIMIT | `internal/mcpserver/m5_integration_test.go` TestM5F16LimitsPerPrincipalAndEndpoint, TestM5F16SessionCapRefusesInitializeWith503; `internal/notifier/notifier_test.go` TestLimitsPerPrincipalAndEndpoint. |
| T-SUB-REAUTH-REVOKE | `internal/notifier/auth_test.go` TestAuthDeadlineClosesWithMarkerLogAndGrace, TestReauthorizationErrorClosesFailClosed, TestPolicyChangeLevelDropFiltersLaterChanges; `internal/mcpserver/m5_integration_test.go` TestM5F21HolderNotifiedWhenAgentGone. |
| T-SUB-SLOW | `internal/mcpserver/m5_integration_test.go` TestM5SlowConsumerClosedAndHealthyUnaffected; `internal/notifier/notifier_test.go` TestSpacingInvariantRandomisedSchedules. |
| T-SUP-BACKOFF | `internal/supervisor/supervisor_test.go` TestSupervisorRestartBackoffAndFailureMark. |
| T-SUP-MAXENDPOINTS | Proposed (no configured maximum-endpoint enforcement or test found). |
| T-TLS-MIN13 | `internal/serve/tls_test.go` TestServeTransportStartupMatrix; `internal/pinning/pinning_test.go` TestPinnedDialMatchingMismatchAndRotation. |
| T-TLS-PIN-ROLLOVER | `internal/serve/tls_test.go` TestServeRosterTLSCertRolloverWithPublishedPins; `internal/pinning/pinning_test.go` TestPinnedDialMatchingMismatchAndRotation; `roster/public_test.go` TestSnapshotLookupsIncludePins. |
| T-TLS-RENEW-SAMEKEY | `internal/serve/tls_test.go` TestServeRosterTLSCertRolloverWithPublishedPins (rollover; same-key renewal is covered by the pin match path). |
| T-WITHHELD-LEVEL | `internal/endpoint/m3_test.go` TestStoreRedactionRejectsWholeFieldAndRecordsWithheld, TestRuntimeRejectionClearsPreviousAndRestartGoneDoNotReveal; `internal/mcpserver/m3_test.go` TestHolderLevel4VisibleOnlyToNamedHolder, TestM5F21HolderNotifiedWhenAgentGone. |
| T-WITHHELD-NO-DYNAMIC-KEYS | Proposed (version 1 has no content-derived map keys; no dedicated test). |
