# agentstatus M5: Subscriptions and Ecosystem - Implementation Design

Status: approved design for milestone M5
Inputs: approved design (Revision 2, sections 3.3, 4, 4.1, 5.2-5.5, 6, 7, 10),
roster and request-authentication specification v1 (sections 4, 5, 6).

## 0. Basis and limitations of this document

- The approved design and the roster specification were read in full. Where
  this document refers to "the design" or "the spec", it means those two.
- The repository source and the vendored MCP SDK were not available while this
  document was written. Every statement about the SDK's behaviour is
  therefore written as an assumption with a named verification gate (slice
  S0). No part of the design depends on an SDK feature without a stated
  fallback.
- Facts about third-party agent harnesses (licence, plugin surface) come from
  the author's knowledge and could not be checked against current upstream
  sources while writing. Section 3.1 marks them as such, and slice S8 begins
  by verifying them. If verification overturns the recommendation, the
  implementer stops and escalates. The implementer must not switch targets
  on their own.
- The design's decision record already names the first reference adapter
  (Hermes Agent) and the second (DeepSeek Harness). Section 3.1 evaluates
  candidates as requested. Its job is to confirm or challenge that decision,
  not to reopen it.

## 1. Scope

### 1.1 In scope

1. **Resource subscriptions** on `status://self`:
   - `resources/subscribe` and `resources/unsubscribe`;
   - `notifications/resources/updated`, at most once per second per
     subscriber;
   - change detection per permission level;
   - re-authorization over the life of the subscription;
   - closure when the level drops to 0;
   - resource limits.
   - Both transports: Streamable HTTP and stdio attach.
2. **Re-authorization support in the policy layer:**
   - an optional `Reauthorizer` interface;
   - a policy-change signal;
   - binding of an MCP session to the principal that created it;
   - implementations for the roster backend and the static-token backend.
3. **Adapter ecosystem:**
   - `docs/adapters.md`, a step-by-step guide;
   - `agentstatus adapter-check`, a contract checker that acts as a fake
     endpoint for any adapter;
   - the reference adapter for Hermes Agent: a Go sidecar plus a thin
     in-harness plugin shim;
   - a simulator and contract tests, none of which need the harness.
4. **Fleet-view example consumer** `examples/fleetview`:
   - a separate binary;
   - one-shot table and JSON output;
   - an optional `--watch` mode that uses subscriptions.
5. **Public client-side packages**, extracted from the M4 client code so that
   the example does not import `internal/`:
   - roster parsing and verification for clients;
   - the request signer;
   - the pinned TLS transport.

### 1.2 Out of scope

- The second reference adapter (DeepSeek Harness). It stays on the roadmap.
- Any registry, directory resource or aggregation service. Design question
  Q1 stays "off by default", and M5 does not implement the optional per-host
  directory.
- Resumable SSE streams (an MCP event store). Notifications are
  content-free hints, so a missed one is repaired by re-reading. See 2.5.
- Changes to the status schema, other than the internal "volatile"
  classification in `fields.go` (2.1.4). The snapshot JSON is unchanged.
- Roster v2 or any change to the roster wire format.
- Schema and protocol freeze, fuzzing and threat model. These belong to M6.
- Windows.

## 2. Subscriptions

### 2.1 Protocol surface

#### 2.1.1 Capability advertisement

The endpoint's `initialize` result advertises:

```json
"capabilities": {
  "resources": { "subscribe": true, "listChanged": false },
  "tools": {}
}
```

Rules:

- The capability is advertised only when subscriptions are enabled.
  `subscriptions.enabled` defaults to true. Setting it to false removes the
  capability, and subscribe requests then fail with "method not found".
- The capability is a static property of the server, not of the caller. It
  reveals nothing about the agent, so it does not conflict with the rule
  that level 0 sees server info only.

Assumption to verify in S0: the SDK advertises `resources.subscribe` when
`ServerOptions` carries both a subscribe handler and an unsubscribe handler.
It keeps its own map from URI to subscribed sessions, which it updates after
the handler returns nil and cleans up when a session closes. It also provides
`Server.ResourceUpdated(ctx, params)`, which sends to every session
subscribed to a URI.

#### 2.1.2 Requests

```json
{"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"status://self"}}
{"jsonrpc":"2.0","id":7,"result":{}}

{"jsonrpc":"2.0","id":9,"method":"resources/unsubscribe","params":{"uri":"status://self"}}
{"jsonrpc":"2.0","id":9,"result":{}}
```

Rules:

- **Only `status://self` can be subscribed.** Any other URI gets the MCP
  "resource not found" error (-32002). No state is created.
- **Required level is 1.** That is the same level as reading the resource.
  A subscribe at level 0 is refused exactly as a level-0 `resources/read` is
  refused in M4. With the roster backend, the HTTP middleware refuses it
  before the SDK runs (spec 4.8 step 13). With the static-token backend, it
  gets the same JSON-RPC error that M4 returns for a level-0 read. A test
  asserts that the two responses are identical, so a subscribe cannot serve
  as an existence oracle.
- **Subscribe is idempotent per session.** A second subscribe on the same
  session keeps the existing subscription and does not reset its coalescing
  state.
- **Unsubscribe is idempotent.** Unsubscribing when not subscribed succeeds.
- **The subscription's principal is the principal that authenticated the
  subscribe request.** The handler obtains it through the same mechanism M4
  uses to give `whoami` the caller's principal. M5 does not add a second
  mechanism.

#### 2.1.3 Notification payload

```json
{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"status://self"}}
```

- **The payload carries no snapshot data.** That is the MCP-defined shape,
  and the endpoint keeps to it. The client calls `resources/read` to get the
  content. That read is an ordinary authenticated request: it is signed
  under the roster backend, it is evaluated at the caller's level at that
  moment, and per spec 5.5 no decision is cached. As a result, a
  notification can never carry data above the caller's level.
- **Timing is the only thing a notification reveals.** Change detection is
  therefore computed per level (2.1.4). A level-1 subscriber is notified
  only when something a level-1 caller can read has changed. Otherwise its
  notification timing would leak higher-level activity, for example progress
  steps.
- **Closing notification** (2.3.5) is the same message with a `_meta` marker:

  ```json
  {"jsonrpc":"2.0","method":"notifications/resources/updated",
   "params":{"uri":"status://self","_meta":{"agentstatus/subscription":"closed"}}}
  ```

  The marker carries no reason. `Decision.Reason` is never returned to
  callers.

#### 2.1.4 What "snapshot changed" means

For each level L from 1 to 4, the endpoint computes a change key:

```
key_L = SHA-256( canonical JSON of stable_L(snapshot) )
```

`stable_L` is defined as follows:

1. **Start from the level filter.** Take exactly the projection that the read
   path serves at level L, produced by the same function. This includes the
   `level` member and the `withheld` array as served at level L. Change keys
   and reads must never disagree about what a level can see, and calling one
   function guarantees that.
2. **Remove volatile fields.** These are fields that tick without any
   meaningful change:
   - `availability.heartbeat_age_ms`
   - `progress.last_progress_age_ms`
   - `runtime.rss_bytes`
3. **Add derived bands for L >= 2.** Add the internal member
   `heartbeat_band`, valued `fresh`, `stale` or `lost`, computed from
   `heartbeat_age_ms` and the harness thresholds. It is never served. It
   exists so that crossing the `stale` threshold, which design 7.2 says keeps
   the reported state and only changes the age, still counts as a change for
   callers who can see the age.
4. **Serialise canonically.** Use sorted member names and no whitespace.
   `encoding/json` on maps gives sorted keys. Structs are converted to maps
   first.

Consequences:

- `availability.since` changes only when `effective` changes. A busy to
  stalled to busy flap inside one second therefore still produces a
  notification, because `since` differs.
- A level change for a subscriber always changes its key, because `level`
  is in the projection.
- A holder whose agent goes away sees `sensitive` disappear and `withheld`
  gain `"sensitive"` (design 7.3). That is a change at level 4.

**Volatility is declared in `fields.go`.** The field table gains one column,
`volatile bool`. The existing completeness test is extended: every schema
field must have an explicit volatility, so adding a field forces a decision.

**Cost:**

- At most 4 keys are computed per snapshot version, not one per subscriber.
- Keys are recomputed only when the state store publishes a new version. That
  happens on adapter ingestion and on each evaluator tick: the 2 s process
  check and the threshold timers.
- The notifier wakes only if some `key_L` changed.

**Latency:** a visible change is notified within 1 s after the evaluator
observes it. Detection latency itself is bounded by the evaluator tick and
is not changed by M5.

### 2.2 Coalescing and the once-per-second rule

#### 2.2.1 State

Each subscription keeps:

| Field | Meaning |
|---|---|
| `level` | Level from the last re-authorization. |
| `lastKey` | The key at this level when the last notification was sent. At subscribe time it is set to the current key. |
| `lastSentAt` | Monotonic time of the last send. Zero means never. |
| `pending` | A trailing send is scheduled. |
| `authDeadline` | Wall-clock deadline for re-authorization (2.3.2). |
| `inFlight` | A send has started and has not completed (2.4.4). |

#### 2.2.2 Algorithm

The algorithm is a leading edge with a single trailing edge. `MinInterval`
is 1 s, configurable from 1 s to 60 s; it cannot go below 1 s.

- **On wake** (`key_level` changed, or the level changed):
  - If `currentKey == lastKey`, do nothing.
  - Otherwise, if `now - lastSentAt >= MinInterval`, send now (leading edge).
  - Otherwise, set `pending` and schedule a send for
    `lastSentAt + MinInterval`.
- **On the trailing timer:**
  - Re-authorize (2.3).
  - Recompute `currentKey` at the possibly new level.
  - If it differs from `lastKey`, send. Otherwise clear `pending`.
- **On send:** re-authorize first. Then set `lastSentAt = now` and
  `lastKey = currentKey`, and hand the delivery to the session's sender
  (2.4.4).

Properties:

- **Bursts are merged.** Any number of changes inside one window produce at
  most one trailing notification. It reflects the net visible change at
  the moment it is sent. A burst that returns exactly to the last-notified
  key produces nothing.
- **Bounded latency.** A change visible at time t is notified at
  `max(t, lastSentAt + MinInterval)`, which is at most t + 1 s.
- **Spacing invariant.** For any two notifications to the same
  subscription, `t2 - t1 >= MinInterval` on the monotonic clock. The
  interval is measured from the start of a send, not from its completion.
- **Exact boundary.** The test is `>=`, so a change arriving exactly at
  `lastSentAt + MinInterval` is sent at once on the leading edge. A trailing
  timer due at the same instant may run first, because all events are
  serialised. Either way only one notification goes out: whichever handler
  runs second sees `currentKey == lastKey` and does nothing, or sees the
  interval not yet elapsed and re-arms. A test drives both orderings with a
  fake clock.
- **No notification at subscribe time.** The client is expected to read
  after subscribing. The baseline key is taken when the subscribe is
  processed, so any change after that point produces a notification.

#### 2.2.3 Concurrency model

Each endpoint has one notifier goroutine, an event loop. Its inputs are:

- snapshot-version events;
- policy-change events;
- subscribe, unsubscribe and session-closed events;
- timer wake-ups, kept in one min-heap of `(deadline, subscription)`.

Rules:

- The loop owns all subscription state. There are no locks on subscription
  state.
- The clock is injected. Monotonic time is used for intervals and wall time
  for authorization deadlines (2.3.2).
- The loop never blocks on the network. Sends are handed off (2.4.4).

### 2.3 Authorization over the life of a subscription

#### 2.3.1 Principle and the "no cached decisions" rule

- **Spec 5.5 says verifiers MUST NOT cache authorization decisions across
  requests.** A notification is not a request, but the same intent applies.
  The endpoint therefore re-evaluates authorization before every
  notification send, not only on timers.
- **The stored `Decision` is used only to schedule wake-ups.** It is never
  used to grant anything.
- **Re-evaluation is cheap.** It is in-memory lookups against the current
  roster snapshot or token table. The cost is bounded by the send rate:
  subscribers x 1 per second.

#### 2.3.2 Re-authorization interface

Re-authorization re-runs every check that does not depend on the bytes of
one particular request. The per-request freshness checks are not re-run:
signature, timestamp, nonce and body digest. They proved identity when the
subscription was created and have no meaning later.

```go
// Binding: non-secret facts captured when the subscribing request was authenticated.
type Binding struct {
    Backend   string // "roster" | "static" | "local"
    Principal string // node id or token name
    Cred      string // roster credential id, "" if none
    TokenHash [32]byte // static backend only; already stored in the token file
}

type Reauthorizer interface {
    Reauthorize(ctx context.Context, b Binding, agentID string, now time.Time) (Principal, Decision, error)
}

type PolicyChanges interface {
    // Generation increases on every roster install, fork-state entry,
    // token-file reload, or anything else that can change a decision.
    Changes() (gen uint64, wait <-chan struct{})
}
```

Rules:

- **A backend that does not implement `Reauthorizer` cannot be used with
  subscriptions.** Subscribe on such an endpoint is refused, and the
  endpoint logs a configuration warning. Both shipped backends implement it.
- **Roster backend.** `Reauthorize` evaluates spec 4.8 steps 4 (roster
  state), 5 (audience), 7 (node known and key not revoked), 11 (the
  credential, with every sub-step including revocation and window) and 12
  (effective level). It uses the current roster snapshot and `now`, and it
  reuses the same functions as the request path, so the two cannot drift
  apart. A failed credential never falls back to the role baseline. The
  spec says this in step 11 for requests, and subscriptions follow the same
  rule.
- **Static-token backend.** `Reauthorize` looks the entry up by
  `TokenHash` in the current table. It applies `not_before`, `not_after`,
  `agents` and `holder_for`. An entry that has been deleted gives level 0.
- **Local (stdio attach).** Returns the fixed local decision configured in
  M1/M2, with no deadline.
- **Invariants.** The endpoint applies all design 5.2 invariants to the
  result:
  - any error gives level 0;
  - level 4 requires `Holder`;
  - `Until` is capped at `NotAfter`.

**The deadline must be exact.** `authDeadline` is the earliest wall-clock
instant at which `Reauthorize` could give a different answer without a
policy change. For the roster backend that is the minimum of:

- the credential's effective end (`not_after` + skew, spec 4.8 step 11.4 and
  3.8 step 5);
- the roster's effective end (`not_after` + skew);
- `Decision.Until` from the backend.

Two requirements follow:

- **One function, shared with the request path.** Both backends compute the
  deadline with the same function the request path uses. A boundary test
  checks that, at deadline - 1 s and at deadline, a fresh signed read and
  the subscription agree on the level.
- **Static entries with no expiry.** A static entry with no `not_after`
  gives no deadline. Such a subscription is re-evaluated only on policy
  changes, on sends and on the periodic sweep.

#### 2.3.3 Triggers for re-evaluation

1. **Every send.** This covers leading and trailing edges (2.3.1).
2. **`authDeadline` reached.** A heap entry fires the re-evaluation.
3. **Policy change.** When the generation increments, every subscription is
   re-evaluated in one pass of the loop. This happens on:
   - roster install (new `seq`);
   - fork state;
   - token-file reload (SIGHUP or modification time);
   - anchor reload, if M4 supports it.
4. **Periodic sweep**, every 15 s, comparing against wall-clock time. Timers
   run on the monotonic clock, so a forward jump of the wall clock would not
   fire an `authDeadline` timer early. The sweep bounds the delay to 15 s
   after such a jump. A backward jump is caught by the roster
   `roster_not_yet_valid` rule at the next evaluation.

#### 2.3.4 Outcomes

| Result of re-evaluation | Action |
|---|---|
| Same level | Update `authDeadline` and carry on. |
| Level changed, new level >= 1 | Store the new level. The current key at the new level differs, because the `level` member changed, so the normal wake path runs and the subscriber gets one notification within 1 s. Its next read is served at the new level by the request path. Later change detection uses the new level's key, so the subscriber is no longer notified about changes it can no longer see. This is what "the next notification is filtered at the new level" means here. |
| Level 0, or any error | Close (2.3.5). |

#### 2.3.5 Closure and how the client learns about it

On level 0:

1. **Remove the subscription from the notifier at once.** No further
   notifications are sent, whatever the SDK's own subscription map says.
2. **Send a best-effort closing notification** (2.1.3, `_meta` marker). Two
   kinds of client handle it:
   - A client that understands the marker stops.
   - A generic client treats it as an ordinary update. It re-reads, and the
     read fails with the backend's normal refusal: 401 with an
     `AgentStatus-Error` code under the roster backend, or the level-0
     error under the static backend. That failure is how a generic client
     learns about the closure.
3. **Close the MCP session after a 2 s grace period.** The grace period
   lets the notification flush. Under Streamable HTTP, later requests with
   that session id get HTTP 404, and per MCP the client must start a new
   session. Its new `initialize` is authenticated afresh and fails while the
   level is 0.

   At level 0 an authenticated principal can do nothing at all: spec 4.8
   step 13 refuses every operation. Closing the whole session therefore
   takes nothing away that the client still had.

The closure reason (`credential_expired`, `revoked_credential`,
`roster_expired`, `bad_audience`, `roster_fork`, and so on) is logged with
the principal and subscription id. It is never sent.

#### 2.3.6 Interaction with credential NotAfter

- **The deadline includes the credential end.** `authDeadline` is never
  later than the credential's effective end. When the credential lapses,
  the subscription closes, even if the node has a role baseline that would
  allow level >= 1 without a credential (spec 4.8 step 11).
- **To continue, the client starts a new session.** It can use a newer
  credential issued under a new id (spec 7.4 step 5), or no credential and
  rely on its role baseline.
- **Fleetview's watch mode does exactly this.** It uses the client-side
  credential selection rule (4.4).
- **An early notice would be optional.** Clients that want to avoid a gap
  can call `whoami` to learn the expiry in advance (design 4). No
  "expiring soon" notification is added.

#### 2.3.7 Session-to-principal binding (prerequisite)

Notifications travel on the session's stream, and the MCP session id
(`Mcp-Session-Id`) is not covered by the request signature (spec 4.3). The
endpoint must therefore bind each session to the principal that initialized
it:

- **Record the principal at initialize.** Store `Binding.Principal` and the
  backend.
- **Refuse requests from any other principal.** Every later request on the
  session, including the GET that opens the SSE stream, must authenticate as
  the same principal. A mismatch gets HTTP 404, the same response as an
  unknown session, so the server reveals nothing.
- **A different credential is allowed.** The same node may present a
  different `cred` on later requests. The subscription keeps the credential
  it was created with. Reads use whatever credential they carry.

If M4 already enforces this, S3 adds tests only. If it does not, S3
implements it. This is required before subscriptions ship.

#### 2.3.8 Static-token backend behaviour

- **No `Until`.** A token with `not_after` uses that as its deadline. A
  token without one has no deadline.
- **Revocation by deletion.** Deleting a token from the file triggers a
  reload, which raises the policy generation. The re-evaluation then finds
  no entry for the `TokenHash` and closes the subscription. The latency is
  the reload detection latency (SIGHUP, or the modification-time poll
  interval from M1) plus one pass of the loop.
- **Level changes take effect on reload.** Changing an entry's `level` or
  `holder_for` is applied at the next reload, as in 2.3.4.

### 2.4 Resource accounting

#### 2.4.1 Limits

| Limit | Default | Range | On exceed |
|---|---|---|---|
| Subscriptions per session | 1 (one URI exists) | fixed | Idempotent; a second subscribe is a no-op. |
| Subscribed sessions per principal | 4 | 1-64 | JSON-RPC error -32000, message `subscription limit reached`. Nothing is created. The refusal is logged. |
| Subscriptions per endpoint | 256 | 1-4096 | Same error. |
| MCP sessions per endpoint (all, subscribed or not) | 512 | 1-8192 | New `initialize` refused with HTTP 503 and `Retry-After: 5`. Added in S4 if M4 has no cap. |
| Idle session timeout | 10 min | 1 min-24 h | The session is closed. "Idle" means no request and no open stream. An open SSE stream counts as activity. |
| Maximum time a send may block (2.4.4) | 10 s | 1-60 s | The session is closed as a slow consumer and the event is logged. |

Notes:

- The limit errors are returned only to callers already authenticated at
  level >= 1, so they reveal nothing to anyone at level 0.
- Polling `resources/read` is always available as a fallback.

#### 2.4.2 Memory bounds

- **Per subscription, in the notifier:** a fixed-size record of about 200
  bytes (ids, a 32-byte key, times, flags), plus one heap entry. There are
  no per-subscription queues. Coalescing means at most one pending
  notification exists per subscription at any time.
- **Per snapshot version:** 4 keys.
- **SDK side:** each session holds transport buffers. With no event store
  configured, the expectation is that nothing accumulates for a session
  that has no open stream. To verify in S0: whether the vendored SDK's
  Streamable HTTP server buffers outgoing notifications when no GET stream
  is open, and whether that buffer is bounded. If it is unbounded, the
  sender checks whether the session has an open stream and skips the send
  if it does not. The client re-reads when it reconnects, so nothing is
  lost.
- **Target:** heap growth below 16 KiB per subscribed session, including SDK
  state. This is measured by a benchmark in the S4 gate. At the default cap,
  256 subscriptions come to less than 4 MiB.

#### 2.4.3 Cleanup on disconnect

- **When a session ends,** the notifier receives a session-closed event and
  drops the subscription. A session can end by DELETE, idle timeout, slow
  consumer, level-0 closure or a stdio EOF.
- **Mechanism:** assumed to be `ServerSession.Wait()` in a goroutine per
  subscribed session; the number of such goroutines is bounded by the
  subscription cap. If the SDK has a close hook instead, use that.
- **A dropped SSE stream does not end the session.** MCP allows the client to
  reopen the stream. The subscription survives. Notifications while no
  stream is open are skipped (2.4.2), and the idle timeout reclaims sessions
  whose client never comes back.
- **On endpoint shutdown or retirement:**
  - all sessions are closed;
  - peers then get connection refused, which they must read as `unknown`
    (design 7.3);
  - subscriptions are never persisted, so after an endpoint restart clients
    get 404 for their old session and must re-initialize and re-subscribe.

#### 2.4.4 Delivery and many subscribers

- **Each subscribed session has a sender with one slot.**
  - The loop puts a delivery into the slot without blocking.
  - If the slot is already occupied (`inFlight`), the new delivery replaces
    the old one. Deliveries carry no content, so nothing is lost.
- **Sender goroutines are bounded.** A small worker pool (default 8) drains
  the slots, so a few slow clients cannot stall delivery to the rest.
- **Slow consumers are closed.** A send blocked for longer than the maximum
  (2.4.1) closes the session.
- **Per-session send primitive, preferred path.** If the vendored SDK
  exposes a per-session way to send `notifications/resources/updated`, the
  sender uses it.
- **Fallback.** If the SDK offers only the broadcast `Server.ResourceUpdated`:
  1. the notifier installs an SDK sending middleware, assumed to be
     `AddSendingMiddleware`;
  2. the notifier writes the set of session ids due in this round;
  3. it calls the broadcast once per round;
  4. the middleware lets the notification through only for sessions in the
     set, and removes each session from the set as it does so.

  Rounds are serialised. S0 decides which path is used and records why.
- **Isolation.** Both paths live in `internal/mcpserver`, behind one
  function, `NotifyUpdated(session, meta)`. No other package touches the
  SDK.
- **Fan-out cost.** A snapshot change costs O(4) hashes plus
  O(subscribers) key comparisons. A policy change costs O(subscribers)
  re-evaluations. At the 256 default and the 4096 maximum, both are
  negligible next to the I/O.

### 2.5 Transports

- **Streamable HTTP.**
  - Notifications that are not tied to a request go on the session's
    standalone GET SSE stream.
  - No event store is configured, so `Last-Event-ID` resumption is not
    offered. A client that reconnects should re-read.
  - Under the roster backend, the GET that opens the stream is a signed
    request like any other.
- **stdio (`serve --stdio --attach`).**
  - There is a single session with the local principal. The notifier is the
    same.
  - The attach process needs snapshot-version events from the endpoint over
    the local socket. If the M2 attach protocol streams changes, use them.
    If it does not, S4 adds a small `watch` request to the local attach
    protocol. Polling is not an acceptable substitute, because it would add
    up to one poll interval of latency.
  - EOF on stdin ends the session.

### 2.6 Failure modes and tests

All tests use the injected clock and need no network.

| # | Failure mode | Expected behaviour | Test |
|---|---|---|---|
| F1 | Burst of 50 visible changes in 300 ms | One leading and at most one trailing notification. | Fake clock; count deliveries; assert the spacing invariant. |
| F2 | Change exactly at `lastSentAt + 1s`, in both event orderings | Exactly one notification at that instant. | Two runs with the timer and change events in opposite orders. |
| F3 | Burst returns to the last-notified state | No trailing notification. | Toggle a field and restore it inside the window. |
| F4 | Only volatile fields tick (heartbeat age, progress age, RSS) | No notification. | 10 minutes of fake heartbeats with a constant state. |
| F5 | Heartbeat crosses `stale` | A level-2 subscriber is notified. A level-1 subscriber is not. | Band test with two subscribers. |
| F6 | Change visible only at level 3 (runtime model) | Only level >= 3 subscribers are notified. | Four subscribers, one per level. |
| F7 | Credential reaches `not_after + skew` | Closing notification, session closed after the grace period, reason logged as `credential_expired`, no reason on the wire. | Fake clock at the deadline - 1 s and at the deadline; compare with a signed read at the same instants. |
| F8 | Roster with a higher `seq` revokes the credential | Closed within one pass of the loop after install. | Install the roster through the backend's loader in-process. |
| F9 | New roster lowers the scope from `operate` to `read` | Level changes 3 -> 2, one notification, later level-3-only changes are not notified. | As F8. |
| F10 | Roster expires, or fork state | All subscriptions closed. | Advance the clock past the roster end; inject a fork candidate. |
| F11 | Wall clock jumps forward past the deadline | Closed by the sweep within 15 s. | The fake clock separates wall time from monotonic time. |
| F12 | Static token deleted from the file | Closed after the reload. | Rewrite the file in a temporary directory and send SIGHUP to the in-process reload handler. |
| F13 | Static token with no `not_after` | No deadline timer; survives 24 fake hours; closed on deletion. | |
| F14 | Session id replayed by a different principal (GET stream) | 404. No notifications reach the second principal. | Two signers, one session id. |
| F15 | Subscriber at level 0 | Same refusal as a level-0 read, byte for byte. | Compare the responses. |
| F16 | Per-principal and per-endpoint caps | Error -32000 and no state; others unaffected. | Fill the caps, then attempt one more. |
| F17 | Client never reads its SSE stream | Session closed after the send-block maximum; other subscribers' latency unaffected. | One stalled client plus 50 healthy ones; assert the healthy ones are notified within 1 s. |
| F18 | Client drops the stream and reconnects | Subscription persists; notifications resume; no buffer growth while the stream is closed. | Heap and buffer assertion around a 5-minute fake gap. |
| F19 | Client disconnects without DELETE | Reclaimed at the idle timeout. | |
| F20 | Endpoint restart | Old session gets 404; re-subscribe works. | Restart the in-process endpoint. |
| F21 | Agent goes away while a holder is subscribed | Holder notified; read shows `withheld:["sensitive"]`. | |
| F22 | Backend returns an error during re-evaluation | Closed (fail closed). | Fault-injecting backend. |
| F23 | Subscribe to another URI | -32002, no state. | |
| F24 | SDK behaviour changes on a vendor update | S0 pinning tests fail. | `internal/mcpserver` tests that assert the assumed SDK behaviour. |
| F25 | Race between unsubscribe and an in-flight send | No send after unsubscribe returns, except one that had already started. | Run under `-race`, 1000 iterations. |
| F26 | 4096 subscriptions with a roster change | One pass takes less than 50 ms on the CI runner, as a sanity bound. | Benchmark, not a hard gate. |

## 3. Adapter guide and reference adapter

### 3.1 Choosing the harness for the reference adapter

#### 3.1.1 Criteria

- **Licence.** It must be compatible with Apache-2.0, because the plugin
  shim ships in this repository.
- **Hook surface.** Can progress be reported without editing the harness, by
  a plugin, hook or event surface that the harness supports?
- **Installation weight.** What does a user need to install to run the
  harness?
- **Offline testability.** Can the adapter be tested on a machine without
  the harness and without network or model access? This is mostly a
  property of the adapter's own design (3.2.7). What differs between
  harnesses is how small and stable the event surface is, because that
  determines how faithful a simulator can be.

Scores: ++ strong, + adequate, - weak, ? unverified. As section 0 says, these
reflect the author's knowledge and must be confirmed in step S8.0.

#### 3.1.2 Scores

| Harness | Licence | Hook surface without editing | Install weight | Offline testability | Notes |
|---|---|---|---|---|---|
| Hermes Agent | ++ MIT | + Python plugin and lifecycle hooks (session start and end, LLM call, tool call before and after); a gateway hook mechanism as well | + Python environment; moderate | ++ small event set, easy to simulate | Named first in the decision record. Has a CLI mode and a long-running gateway mode serving many chats. |
| DeepSeek Harness | ? | ? | ? | ? | Named second in the decision record. The author has no reliable information about its licence or extension surface, so it is not scored here. It is evaluated when its adapter is planned. |
| OpenCode | ++ MIT | ++ JS/TS plugin with an event bus (session idle, tool before and after) | + single runtime install | + simulator feasible; the shim would be TypeScript, which adds a second scripting toolchain | Strongest alternative on the criteria. |
| Codex CLI | ++ Apache-2.0 | - a `notify` program on turn completion; no turn-start or tool events in the stable surface known to the author | ++ single binary | + | Busy versus idle cannot be derived reliably from turn-end events alone. |
| Aider | ++ Apache-2.0 | - no plugin or hook API; scripting only | + pip | + | Effectively the generic wrapper; no gain over M1. |
| OpenHands | ++ MIT (core) | + rich event stream | - container runtime, heavy | - | Too heavy for a reference adapter. |

#### 3.1.3 Recommendation

**Hermes Agent.** The reasons:

1. **The decision record already chose it.** The evaluation finds no reason
   to depart from that.
2. **The licence is permissive and compatible.**
3. **Its plugin hooks cover exactly the signals the protocol has.** Turn
   boundaries give busy and idle. LLM and tool boundaries give phase and
   step. Session metadata gives the model and version.
4. **The shim can be a few dozen lines of Python.** The mapping logic then
   lives in Go and is fully testable without Python or the harness (3.2).
5. **The gateway mode exercises the "many conversations, one agent" case.**
   The guide has to address that case anyway.

**Runner-up on the criteria: OpenCode.** It has the best event surface, but it
would bring a TypeScript shim and a JavaScript test toolchain into a Go
repository.

The roadmap's second adapter stays DeepSeek Harness. This document cannot
score it, so the maintainer should confirm that order when M6 planning
starts (open question 7.1.6).

**Condition.** If S8.0 finds that Hermes Agent's plugin surface cannot
report turn start and end without patching the harness, the implementer
stops and escalates. The implementer does not switch targets.

### 3.2 Reference adapter: `agentstatus adapter hermes`

#### 3.2.1 Shape: thick Go sidecar, thin shim

```
+-------------------- hermes process --------------------+
|  plugin shim (Python, ~60 lines, stdlib only)           |
|  hook -> {"v":1,"ev":"tool_start","tool":"terminal"}    |
+-------------------|-------------------------------------+
                    | private Unix socket, 0600, line JSON
                    v
     agentstatus adapter hermes   (Go, parent of hermes)
       - process tracking (as the generic wrapper)
       - event -> adapter-protocol mapping, rate limiting
                    | endpoint adapter socket (design 6)
                    v
            agentstatus serve (endpoint)
```

The sidecar starts the harness as its child:

```
agentstatus adapter hermes --agent-id agent-build [--register | --adapter-socket PATH] \
    [--operator NAME] [--tool-hang-after 30m] [--shim-wait 10s] -- hermes [args...]
```

- **Parent of the harness.** As the parent, the sidecar knows the harness PID
  and start time for `hello`, and it observes the exit status. It reuses the
  generic wrapper's process tracking.
- **Socket for the shim.** It creates a private event socket and exports its
  path to the child as `AGENTSTATUS_HERMES_EVENTS`.
- **`--register`** performs dynamic registration with the supervisor,
  exactly as the generic wrapper does in M2. **`--adapter-socket`** connects
  to an endpoint the user has already configured.
- **Why the shim is thin.** It forwards names and boundaries only. All
  mapping, sanitising, rate limiting and protocol handling is Go, so the
  repository's test suite covers the logic without Python or the harness.

#### 3.2.2 Shim event schema (shim to sidecar, version 1)

Each event is one JSON object per line. Every event carries `v` (1) and `ts`
(RFC 3339 UTC).

| `ev` | Extra members | Source hook (to verify in S8.0) |
|---|---|---|
| `shim_hello` | `harness_version`, `shim_version`, `mode` (`cli` or `gateway`) | plugin load |
| `session_start` | `session` (opaque id, hashed by the shim to 16 hex characters) | session start |
| `turn_start` | `session` | before the first LLM call of a turn, or the user-message hook |
| `llm_start` / `llm_end` | `session`, `model` | LLM call before and after |
| `tool_start` / `tool_end` | `session`, `tool` (tool name only), `ok` (on end), optional `blocked` (`true` on a blocked finish that never started) | tool call before and after |
| `turn_end` | `session` | quiet-period turn completion after model/stream/tool observers with no active or proposed tool |
| `session_end` | `session` | session end |

The optional `blocked` member on `tool_end` distinguishes a blocked proposal
that never started from a running tool finishing. The sidecar keeps the
version-1 schema: a blocked `tool_end` never consumes a running invocation,
including a parallel invocation with the same tool name.

**Privacy rule.** The shim never forwards:

- message text;
- tool arguments;
- tool results;
- file paths;
- prompts;
- any other free text.

The only strings it forwards are the tool name, the model name, the harness
version and hashed session ids. The sidecar re-validates every event. It
drops unknown `ev` values, and it caps string lengths at 64. The shim
catches every exception, never blocks (non-blocking send, events dropped
when the socket buffer is full), and never raises into the harness.

#### 3.2.3 What the sidecar sends (adapter protocol)

| Message | When | Content |
|---|---|---|
| `hello` | Once the shim has connected, or after `--shim-wait` (default 10 s) without it | Shim connected: `signals: ["heartbeat","process","progress","runtime","operator"*]`. No shim: `["heartbeat","process","runtime"]`, which degrades to generic-wrapper behaviour. `agent_pid` and `agent_start` are those of the child. `adapter: "hermes-agent"`, plus the adapter version. |
| `heartbeat` | Every 5 s while the child is alive | `state` is `busy` while any session has an open turn, otherwise `idle`. Without the shim, the state comes from the generic wrapper's output and CPU heuristics. |
| `progress` | On a phase change, at most 1 per second | `phase` is `thinking` (inside an LLM call), `tool:<name>` (inside a tool call; the name is sanitised to `[a-z0-9_.-]{1,48}`, otherwise just `tool`), or `idle`. `step` is the number of tool calls completed in the current turn. `steps_total` is omitted, because it is unknowable. While a tool runs, the per-phase hang threshold is `--tool-hang-after` (default 30 m, capped at 2 h by design Q7). |
| `runtime` | After `hello`, and whenever the model or version changes | `harness: "hermes-agent"`, `harness_version` from `shim_hello`, `model` from `llm_start`. |
| `summary` | Never in M5 | The harness offers no summary that is not conversation content. Sending raw messages would breach design non-goal 3. The guide explains how a harness with a real task-summary field would map it. |
| `work_items` | Never in M5 | No structured source exists. |
| `operator` | Once, if `--operator` is given | A static string from the command line. It goes through redaction like any other field. |

`*` `operator` is declared only when the flag is set.

**Gateway mode.**

- The state is `busy` if any turn is open.
- `progress` describes the most recently started open turn.
- `step` counts that turn's tool calls.
- The guide documents this as a limitation of a one-agent-many-chats
  harness.

**Late shim.** If the shim connects after the fallback `hello` has been
sent, the sidecar closes the endpoint connection and reconnects with the
fuller `hello`. Design 7.3 allows a fresh `hello`. The result is one brief
`unobserved` blip, which is logged at info level.

#### 3.2.4 Handling endpoint replies

- **`{"ok":false, "rejected":[...]}`**:
  - The sidecar logs the field paths once per (path, reason) per minute.
    It never logs the rejected content.
  - It does not resend the same value.
  - For `progress.phase` it falls back to the generic phase `tool`.
- **Schema or undeclared-signal rejections** indicate a bug. The sidecar
  logs them at error level and keeps running.

#### 3.2.5 Failure behaviour

| Event | Behaviour |
|---|---|
| Harness exits | The sidecar stops heartbeats. It sends a final `runtime` with the exit code or signal, if the M2 schema carries those at level 3, as the generic wrapper does. It closes the endpoint socket and exits with the child's exit status, or 128+signal. The endpoint's own process check marks the agent `gone`. |
| Endpoint socket closes, or the endpoint is restarting | Reconnect with backoff from 1 s doubling to 30 s, with a fresh `hello` each time. Shim events are folded into current state and not queued, so memory stays bounded. The harness is never blocked or signalled. Meanwhile the endpoint shows `unobserved`. |
| Shim disconnects (plugin crash) | Keep reporting process-level signals. Progress stops. The hang rule applies only if the state was `busy`, so to avoid a false `stalled` the sidecar moves the state to `idle` after 30 s without a shim connection. This is logged. |
| Malformed or flooding shim events | Invalid lines are dropped and counted. More than 200 events per second is throttled by sampling. State reflects the latest event. |
| Sidecar dies | The harness keeps running, as with the generic wrapper. No parent-death signal is set, because control is out of scope. The endpoint shows `unobserved`, and `gone` later if the harness exits. |

#### 3.2.6 Installation and configuration

1. Install Hermes Agent normally.
2. Run `agentstatus adapter hermes install-shim --dir DIR` to write the
   verified plugin layout (`plugin.yaml` plus `__init__.py`), or print the
   module source with `print-shim` and place it as `__init__.py` next to
   `plugin.yaml`. The helper refuses to overwrite an existing file and never
   edits Hermes configuration files. Enable it following the plugin mechanism
   confirmed in S8.0.
3. Start the harness through the sidecar, as in 3.2.1, or register it in the
   supervisor's static configuration with harness kind `hermes-agent`.
4. Optionally set per-harness thresholds in the registration:
   `stale`, `lost`, `hang_after` and `tool_hang_after`.

The shim source lives at `adapters/hermes/shim/agentstatus_shim.py` and is
installed as the plugin module `__init__.py` beside `plugin.yaml`. It is
embedded into the binary with `embed`. It uses only the Python standard
library.

#### 3.2.7 Testing without the harness

- **Simulator** (`internal/adapters/hermes/hermessim`):
  - plays the shim's side, by writing recorded event sequences from
    `testdata/hermes/*.jsonl` to the sidecar's event socket;
  - stands in for the child harness with the test binary re-executed as a
    helper process. The helper can sleep, write output, exit with a given
    code or die by signal on command.
  - Scenarios:
    - CLI session;
    - gateway session with two concurrent chats;
    - long tool;
    - tool error;
    - harness crash in the middle of a tool;
    - shim never connects;
    - shim connects late;
    - shim crash;
    - event flood;
    - malformed lines;
    - endpoint restart in the middle of a session.
- **Contract test.** The sidecar runs against the fake endpoint from
  `adapter-check` (3.3.2) in strict mode. The test asserts:
  - `hello` comes first;
  - only declared signals are sent;
  - the heartbeat cadence;
  - `progress` is sent at most once per second;
  - no free text reaches the endpoint socket.

  For the last point, the simulator plants canary strings in fields the shim
  must not forward. These are fields that a careless shim would forward,
  replayed through a deliberately leaky fixture shim. The test asserts that
  the sidecar's validation drops them.
- **Shim unit test (Python).** Runs with `python3 -I -m unittest` against
  stub hook objects. The Go suite skips it if `python3` is absent. CI runs it
  in a separate job. It needs neither Hermes Agent nor network access.
- **Real-harness smoke test.** Gated behind the build tag `harness_hermes`
  and run only if `hermes` is on PATH. It is not part of the default suite
  and is not a release gate. It needs a model backend, so it is a manual or
  optional step.
- **Surface pin.** `adapters/hermes/SURFACE.md` records the Hermes Agent
  version and the exact hook names and arguments the shim relies on, as
  verified in S8.0. A change to the shim must update it.

### 3.3 The adapter guide and the contract checker

#### 3.3.1 Outline of `docs/adapters.md`

1. **What an adapter is.**
   - It is the endpoint's only source of agent state.
   - There are three deployment shapes: built into the harness, a sidecar,
     or the generic wrapper.
   - How to choose between them. Prefer a sidecar plus a thin shim when the
     harness is not written in Go.
2. **Before you start.**
   - Socket discovery: from the supervisor registration or a flag.
   - Same-user requirement: the socket is 0600 and peer credentials are
     checked.
   - Which signals your harness can really provide.
   - Rule: declare only what you can sustain. A declared signal that goes
     quiet produces `stalled` or `unresponsive`.
3. **Step by step.**
   1. Connect to the Unix socket.
   2. Send `hello`: `adapter`, `version`, `signals`, `agent_pid`,
      `agent_start`. Explain how to obtain the agent's start time.
   3. Read the reply. Every message gets exactly one reply line.
   4. Send heartbeats. The interval must be at most `stale`/3, which with
      defaults means at most 5 s. Cover the `idle` and `busy` semantics.
   5. Send the optional signals you declared: `progress`, `runtime`,
      `summary`, `work_items`, `operator`.
   6. Handle rejections (part 5).
   7. Reconnect: send a fresh `hello` and back off.
   8. Exit: what the endpoint infers when you go silent, compared with when
      the agent itself exits.
4. **Message reference.** One table per message type, giving:
   - each member, its type, whether it is required, its length limit, and
     the snapshot field and level it feeds;
   - the 2 KiB cap on `summary`.

   The tables are generated from `fields.go` and the M2 message schema by
   `go generate`. A test fails if the committed tables differ from the
   generated ones, so the documentation cannot drift.
5. **Rejection behaviour.**
   - The reply shapes: `{"ok":true}` and
     `{"ok":false,"rejected":[paths],"reason":...}`.
   - The reasons: `redaction`, `schema`, `too_long`, `unknown_field`,
     `undeclared_signal`.
   - Whole-field rejection: the field is not stored, and its path appears
     in `withheld` at the levels that can see that field. The rule for when
     a path leaves `withheld` is taken from M3; currently, a later accepted
     value for the same field clears it.
   - What a good adapter does: log the path, not the content; do not retry
     the same value; send a coarser value; never try to get past the
     detectors. Rejection is the safety net, not an obstacle.
   - The detector categories, at the level of design section 8, with a
     pointer to the corpus.
6. **How declared signals affect availability.** A condensed version of
   design 7.2 from the adapter's point of view, including per-phase hang
   thresholds (capped at 2 h).
7. **Privacy checklist.**
   - Never forward prompts, messages, tool arguments or results, or file
     paths.
   - Treat `summary` as holder-only and optional.
   - Hash session ids.
8. **Testing your adapter with `agentstatus adapter-check`.** Usage,
   strict mode, fault injection, and how to read its report.
9. **Minimal example.** A complete session transcript (below) and a short
   shell recipe that drives the socket by hand.
10. **Worked example.** A walk-through of the Hermes Agent sidecar and its
    shim.
11. **Compatibility.** The protocol is pre-1.0 until M6 freezes it. The
    section explains how version changes will be announced.

Minimal example for part 9:

```
> {"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"],"agent_pid":41822,"agent_start":"2026-12-27T09:00:11Z"}
< {"ok":true}
> {"type":"heartbeat","seq":1,"state":"busy"}
< {"ok":true}
> {"type":"progress","phase":"testing","step":3,"steps_total":20}
< {"ok":true}
> {"type":"progress","phase":"deploy with token ghp_example0000000000000000000000000000"}
< {"ok":false,"rejected":["progress.phase"],"reason":"redaction"}
```

The `agent_start` format and member names in this transcript are
illustrative. The generated reference in part 4 is authoritative.

#### 3.3.2 `agentstatus adapter-check`

```
agentstatus adapter-check [--strict] [--duration 30s] [--reject PATH]... \
    [--drop-after N] [--json] -- <adapter command> [args...]
```

- **Fake endpoint.** It creates a temporary 0600 socket and passes it to the
  adapter the same way the supervisor does. It then runs the adapter and acts
  as the endpoint.
- **What it validates:**
  - `hello` comes first;
  - every message against the schema;
  - declared signals;
  - the heartbeat interval against the default thresholds;
  - in strict mode, that no field is sent faster than the endpoint
    coalesces.
- **Fault injection:**
  - `--reject` answers `ok:false` for a path, to check that the adapter does
    not hot-loop on a rejection;
  - `--drop-after` closes the socket after N messages, to check reconnect
    and fresh-`hello` behaviour.
- **Result.** It prints PASS/FAIL per check, or `--json`, and exits 0 only
  if every check passes.

It shares its validator with the real ingestion path: it is the same
package, not a copy. Third-party adapter authors get the same verdict the
endpoint would give.

## 4. Fleet-view example consumer

### 4.1 Placement and import rules

`examples/fleetview/` is `package main` in the same Go module. It is built
with `go build ./examples/fleetview` and is never linked into `agentstatus`.

**May it import `internal/` packages? No.**

- Go's visibility rules would allow it, because `examples/` sits under the
  module root. A test enforces the rule instead. It runs `go list -deps` on
  the example, with no network access, and fails if any dependency path
  contains `/internal/`.
- **Reason 1.** The milestone requires "only the public MCP interface". The
  example is meant to be the model a third party copies. Code that reaches
  into `internal/` cannot be copied outside the module, and it would hide
  any gap in what is publicly available.
- **Reason 2.** It keeps the example honest about the no-aggregation rule.
  The example cannot use endpoint-side shortcuts such as the supervisor's
  local index file or the attach socket.

**Allowed imports:**

- the Go standard library;
- the vendored MCP SDK's public client packages, used directly. The
  server-side isolation rule (`internal/mcpserver`) concerns the core, not
  consumers;
- this module's new public, stdlib-only packages (S5):
  - `roster`: client-side parsing and acceptance of rosters per spec 3.8,
    plus lookup of nodes, agents, credentials and pins;
  - `rosterauth`: the request signer that builds the `AgentStatus-Auth`
    header (spec 4), and an `http.RoundTripper` that signs every request and
    applies spec 6 pinning.

**Why extract public packages rather than reimplement in the example.**
Roster verification (JCS byte check, thresholds, chaining) is
security-critical. A second copy would be a second place for bugs to hide.
The M4 code moves into these packages unchanged. The M4 verifier and client
then import them. Behaviour does not change, and the spec vectors guard the
move. Both packages are documented as "unstable until 1.0 (M6)".

### 4.2 Command line

```
fleetview --roster FILE (--anchor FILE | --prev FILE...) --key FILE --node ID
          [--agent ID]... [--owner NODE]... [--state LIST] [--min-level N]
          [--addr AGENT=HOST:PORT]... [--addr-file FILE] [--path /mcp]
          [--cred auto|none|ID] [--scope-table FILE] [--skew 60s]
          [--timeout 5s] [--parallel 8] [--json] [--include-sensitive]
          [--watch]
```

| Input | Meaning |
|---|---|
| `--roster` | The roster file. It is verified locally before any use, against `--anchor`, or chained from `--prev` rosters oldest first, exactly as `agentstatus roster verify` does. A refused roster stops the run with exit 3 and the spec's error code on stderr. The roster is never fetched over the network. |
| `--key`, `--node` | The node's private key file (`ed25519-seed:` format). The file is refused, with exit 3, if it is group- or world-readable (spec 7.1). `--node` must name a node whose roster key matches the key file; on a mismatch the run stops with exit 3 before any request is sent. |
| `--agent`, `--owner` | Filters by agent id, or by owning node. Both are repeatable. The default is every agent in the roster. |
| `--state`, `--min-level` | Output filters, applied after querying: show only these effective states, or only agents reached at least at this level. They never change what is sent. |
| `--addr`, `--addr-file` | Agent address overrides (open question 7.1.1). The default address is the owning node's `listen`. |
| `--path` | The MCP path on the endpoint. The default is the path M4 serves. |
| `--cred` | Credential selection (4.4). |
| `--scope-table` | The local copy of the verifier's scope-to-level table, used only to rank credentials. The default is spec 5.2. |
| `--json`, `--include-sensitive` | Output format (4.6). |
| `--watch` | Subscription mode (4.7). |

### 4.3 Discovery

1. Verify the roster (4.2).
2. Take `agents[]`, apply the `--agent` and `--owner` filters, and look up
   each agent's owning node.
3. For each agent, derive:
   - the address: an override, or the node's `listen`;
   - the audience `<agent_id>@<host of node listen>`. This is always the
     roster host, even when the address is overridden, because the audience
     must match what the verifier builds (spec 4.6);
   - the pins: the node's `tls_spki_sha256`.
4. Fleetview discovers nothing beyond the roster and explicit overrides:
   - no scanning;
   - no directory resource;
   - no use of the local supervisor index.

### 4.4 Authentication

- **Every HTTP request is signed** by the signing round-tripper, per spec 4.
  That includes `initialize`, every POST and the GET that opens the SSE
  stream. Each signature covers:
  - the method;
  - the raw path and query;
  - the audience;
  - the node;
  - the credential;
  - the timestamp;
  - a fresh 16-byte nonce from `crypto/rand`;
  - the body digest.
- **Body buffering.** The round-tripper buffers the body up to 1 MiB to
  compute the digest. Fleetview's own requests are small.
- **Credential selection with `--cred auto`**, which is the default. For each
  agent:
  1. Consider credentials where:
     - `node` is our node;
     - the agent is in `agents`;
     - the credential is inside its window with skew applied;
     - it is not revoked.
  2. Rank them by level from `--scope-table`. Prefer a holder-capable
     credential only if `holder_for` contains the agent **and** the agent's
     `holders` contains our node. That avoids a guaranteed `holder_required`
     refusal (spec 5.4).
  3. Break ties by the later `not_after`, then by the lexically smaller id.
  4. If no credential qualifies, send no `cred` and rely on the role
     baseline.
- **Other `--cred` values.** `none` never sends a credential. An explicit id
  is used for every agent it covers.
- **`--include-sensitive` and credentials.** If `--include-sensitive` is not
  set, fleetview does not prefer a level-4 credential. It ranks
  level-4-capable credentials as level 3. This reduces how often sensitive
  data is fetched at all, which is a privacy default.
- **Refusals.** A refusal (401, 403, 413 or 503) is recorded per agent with
  its `AgentStatus-Error` code. `nonce_cache_full` (503) with `Retry-After`
  is retried once, after the stated delay. Nothing else is retried.

### 4.5 Transport security

- **TLS settings:** TLS 1.3 minimum, `SessionTicketsDisabled`, no client
  session cache. Spec 6.5 forbids resumption to pinned endpoints.
- **Pins listed.** The SPKI SHA-256 of the presented leaf certificate is
  checked on every connection. It replaces chain, name and date validation
  (spec 6.5). Nothing is trusted on first use.
- **No pins listed.** Standard validation against the system roots, with the
  server name set to the node's `listen` host (spec 6.6).
- **Plain HTTP is never used.** The roster backend requires TLS on every
  listener (spec 6.2).
- **Error mapping:**
  - a pin mismatch is `tls_pin_mismatch`;
  - other TLS failures are `tls_error`;
  - connection refused is `unreachable`;
  - a timeout is `timeout`.

### 4.6 Per-agent procedure and output

**Procedure for each agent.** Queries run concurrently, bounded by
`--parallel`, with a per-agent timeout. For each agent fleetview:

1. initializes a session;
2. calls `whoami` for the level and credential expiry;
3. reads `status://self`. If the client lacks resource support, it falls
   back to `get_status`;
4. deletes the session.

**Text table.** Columns depend on the level reached. Missing data is shown
as `-`. The table never shows the `sensitive` block.

```
AGENT        NODE    LVL  STATE        SINCE                 HB_AGE  PHASE    STEP   HANG  NOTE
agent-build  node-a  2    busy         2026-12-27T10:02:03Z  1.8s    testing  14/20  no    -
agent-docs   node-a  1    available    2026-12-27T08:15:40Z  -       -        -      -     -
agent-ci     node-c  0    unknown      -                     -       -        -      -     auth:credential_expired
agent-old    node-d  -    unknown      -                     -       -        -      -     unreachable
```

**`--json`.** An array sorted by agent id:

```json
[{"agent_id":"agent-build","node":"node-a","address":"node-a.example.net:8443",
  "audience":"agent-build@node-a.example.net","reachable":true,"error":null,
  "level":2,"credential":"cred-read-1","credential_not_after":"2027-01-24T09:00:00Z",
  "status":{ "...snapshot exactly as returned, minus 'sensitive' unless --include-sensitive..." : 0 }}]
```

- `status` is the snapshot exactly as returned.
- `sensitive` is removed unless `--include-sensitive` is given.
- `withheld` is always kept, because it names fields and carries no content.

**Rule for unknown agents.** Any agent that cannot be read, for any reason,
is reported as state `unknown` with an error. This follows the design rule
that an unreachable endpoint is never `available` (design 7.3, 12).

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Every selected agent was read at level >= 1. An empty selection also gives 0, with a note on stderr. |
| 1 | At least one selected agent is `unknown`: unreachable, refused or timed out. Output is still complete. |
| 2 | Usage error. |
| 3 | Local input error: unreadable roster or anchor, refused roster (the code is printed), unsafe key-file mode, or a node and key mismatch. |

### 4.7 `--watch` (demonstrates M5 subscriptions)

- Fleetview keeps one session per selected agent and subscribes to
  `status://self`. On each `notifications/resources/updated` it re-reads
  that agent and redraws. With `--json` it emits one JSON object per change
  (NDJSON).
- **Closure.** A closing marker, or a session 404, triggers one re-session
  attempt using fresh credential selection. If that attempt fails, the
  agent is shown as `unknown` with the error, and fleetview retries every 60
  s.
- **Connection loss.** The agent is shown as `unknown` until it reconnects.
  Reconnects back off from 1 s doubling to 60 s.
- **Bound.** Watch mode is capped at 64 agents. It stops with exit 2 if the
  selection is larger, which avoids accidental load and respects per-endpoint
  caps.
- **Exit.** Ctrl-C deletes every session and exits 0.

### 4.8 What fleetview must not do

- **No calls beyond these MCP methods:**
  - `initialize`;
  - `resources/read`, `resources/subscribe` and `resources/unsubscribe`;
  - `tools/call` for `get_status` and `whoami`;
  - session DELETE.

  The endpoint has no write tools, and fleetview must not probe for any.
- **It is not a service.**
  - It opens no listening socket.
  - It has no HTTP server.
  - It writes no cache or database.
  - It never re-serves or merges results for other callers.
  - Its output goes to stdout only.
- **No stored credentials.**
  - It reads the key file at start and holds the key only in memory.
  - It never writes keys, signatures, tokens or session ids to disk.
  - It keeps no TLS session tickets.
  - It does not read tokens from the environment.
- **No widening.** It never sends `fields` that try to widen a response.
  It shows only what each endpoint returned at that caller's level.
- **No discovery beyond the roster.** No network scanning, and no
  fetching of rosters.

## 5. Implementation order and slicing

Each slice merges on its own with all tests green. A slice's gate must pass
before the next slice that depends on it starts.

| Slice | Content | Gate |
|---|---|---|
| S0 | SDK capability check in `internal/mcpserver`. Pinning tests cover the subscribe and unsubscribe handlers and capability advertisement, `ResourceUpdated` fan-out, any per-session send or sending middleware, the session-close signal, buffering when no GET stream is open, behaviour toward a slow consumer, and `_meta` on notification params. | `docs/design/M5-sdk-notes.md` records each finding and the chosen delivery path (2.4.4). The pinning tests pass against the vendored SDK. |
| S1 | `fields.go` volatile column; `stable_L` and `key_L` built on the read-path filter; heartbeat band. | Completeness test extended. Property test: for random snapshots, `key_L` is equal exactly when the served bytes minus volatile fields are equal. F4, F5, F6 at the unit level. |
| S2 | Notifier core (event loop, heap, coalescing) with a fake clock and a fake sender. No MCP and no policy. | F1, F2, F3, the spacing invariant under randomised event schedules (10k runs), and F25 under `-race`. |
| S3 | `Binding`, `Reauthorizer` and `PolicyChanges` for the roster, static and local backends. The deadline function is shared with the request path. Session-to-principal binding. | All M4 vectors still pass unchanged. Boundary agreement tests (F7). F8-F14 and F22 at the unit level. |
| S4 | Wire it up: capability, handlers, delivery path from S0, closure, limits, cleanup, idle timeout, session cap, stdio attach watch. | F15-F21, F23, F24 as integration tests over loopback TLS and stdio. Memory benchmark below 16 KiB per subscription. Documentation of the subscription behaviour in the user documentation. |
| S5 | Extract `roster` and `rosterauth` as public packages. The M4 code imports them. | No behaviour change. M4 vectors and the M4 client tests pass. `go doc` coverage for every exported identifier. The packages contain only stdlib imports, checked by a test. |
| S6 | `examples/fleetview` one-shot mode (4.1-4.6, 4.8). | Two-endpoint fleet test (6.4). Import-rule test. Golden tests for text and JSON output. Exit-code tests. |
| S7 | `adapter-check` (sharing the ingestion validator) and `docs/adapters.md` with generated tables. | The generic wrapper passes `adapter-check --strict`. Fault-injection self-tests. The documentation-drift test passes. |
| S8.0 | Verify Hermes Agent's licence, plugin mechanism and hook names against a pinned release. Write `adapters/hermes/SURFACE.md`. | The maintainer acknowledges the findings. If the hook surface is insufficient, stop and escalate (3.1.3). |
| S8 | Hermes sidecar, shim, simulator, fixtures, contract test, Python shim test, optional smoke test. | All simulator scenarios pass. The contract test passes in strict mode. The canary leak test passes. The Python test passes in its CI job. The guide's worked example matches the code. |
| S9 | Fleetview `--watch`. | Watch tests in the two-endpoint fleet (6.4 W1-W4). |
| S10 | Final pass: README pointers, CHANGELOG, configuration reference for the new limits, removal of anything S0 marked as a temporary workaround. | Full suite, `go vet`, `-race`, and a build with networking disabled (`GOFLAGS=-mod=vendor`, `GOPROXY=off`). |

Dependencies:

- S1 and S2 can run in parallel.
- S3 depends on nothing in M5.
- S4 needs S0 through S3.
- S5 is independent and can start at once.
- S6 needs S5.
- S7 is independent.
- S8 needs S7 and S8.0.
- S9 needs S4 and S6.

## 6. Test plan

The rules for the whole plan:

- Everything runs with `go test ./...` with no network access, using
  `GOPROXY=off` and vendored dependencies.
- No third-party harness is needed.
- Python is optional, and only for the shim test job.
- Certificates, keys and rosters are generated at test time under
  `t.TempDir()`, or taken from the existing vectors.

### 6.1 Unit tests

- **Change keys (S1):**
  - level filter parity;
  - volatility completeness;
  - heartbeat band edges at exactly `stale` and `lost`;
  - `since` behaviour on a flap.
- **Notifier (S2):**
  - coalescing;
  - the boundary in both event orderings;
  - burst merge;
  - no send at subscribe time;
  - the spacing invariant under randomised schedules;
  - heap ordering with equal deadlines.
- **Re-authorization (S3):**
  - every roster sub-check of spec 4.8 steps 4, 5, 7, 11 and 12 reached
    through `Reauthorize`;
  - deadline computation including skew;
  - the static backend by hash, deletion and `not_after`;
  - the design 5.2 invariants (cap at 3 without `Holder`, cap `Until` at
    `NotAfter`, fail closed on error);
  - policy generation increments.
- **Session binding:** a mismatched principal gets 404 on POST and on GET.
- **Public packages (S5):** all spec section 8 vectors through the new
  packages. Signer output for fixed inputs matches the vector requests
  byte for byte.
- **Fleetview:**
  - credential selection ranking, including the holder rule and tie-breaks;
  - audience derivation with address overrides;
  - key-file mode refusal;
  - node and key mismatch;
  - exit-code mapping;
  - table and JSON goldens;
  - `sensitive` stripped by default.
- **Adapter-check:** each validation rule triggered by a crafted adapter
  script, written as a Go helper process.
- **Hermes mapping:**
  - event-to-message table;
  - phase sanitising;
  - progress rate limit;
  - idle fallback after a shim loss;
  - gateway multi-turn state;
  - `hello` signal sets with and without the shim.

### 6.2 Integration tests (one endpoint, in-process, loopback)

- Streamable HTTP over TLS with a generated certificate and roster. Covers
  subscribe, notify, read and unsubscribe end to end with a real SDK client.
  Covers F7-F23.
- The same with the static-token backend over plain loopback HTTP, as
  permitted by spec 6.4.
- stdio attach: subscribe and notify through the attach watch.
- Many subscribers: 256 sessions, one stalled (F17), and the memory
  benchmark.
- Endpoint restart (F20) and retirement (connection refused).

### 6.3 Simulated harness

- Run `hermessim` against the sidecar and a real in-process endpoint. Assert
  the snapshots at each step: state, phase, step, model, and `unobserved` or
  `gone` transitions.
- Contract test against the `adapter-check` fake endpoint in strict mode.
- Canary leak test (3.2.7).
- Optional real-harness smoke test behind its build tag. It is excluded by
  default.

### 6.4 Two-endpoint fleet

One test process sets up:

- one coordinator key;
- three node keys: A and B serve, C is the fleetview identity;
- two endpoints, each with its own self-signed certificate pinned in the
  roster:
  - E1 for agent `a1` on node A;
  - E2 for agent `b1` on node B;
- credentials for C: `read` on `a1`, `operate` on `b1`;
- a second roster, with a higher `seq`, that revokes the `b1` credential.

The fleetview binary is built with `go build` into a temporary directory,
with no network, and run as a subprocess.

| Case | Setup | Assertion |
|---|---|---|
| T1 | Both endpoints up | Exit 0. `a1` at level 2, `b1` at level 3. Columns match the levels. |
| T2 | E2's certificate swapped for an unpinned one | `b1` is `unknown` with `tls_pin_mismatch`. Exit 1. `a1` is unaffected. |
| T3 | E2 has the revoking roster installed | `b1` is `unknown` with `auth:revoked_credential`. |
| T4 | E1 stopped | `a1` is `unknown` with `unreachable`. Exit 1. |
| T5 | Roster tampered by one byte | Exit 3 with `bad_signature`. No request is sent: the endpoints' request counters stay at zero. |
| T6 | Key file mode 0644 | Exit 3. |
| T7 | `--json` | Matches the golden output. No `sensitive` member. `withheld` is present. |
| T8 | C is a holder of `a1` with `hold`, with and without `--include-sensitive` | Without the flag: a level-3 credential is chosen and no `sensitive` is shown. With the flag: level 4, and `sensitive` is shown. |
| W1 | `--watch`, the adapter changes `a1`'s phase | One NDJSON line within 1 s on the fake clock. Under real time a looser bound applies (less than 3 s). |
| W2 | `--watch`, `b1` credential revoked on E2 | Closing marker received; one re-session attempt with no credential (role baseline 0) is refused; `b1` is shown as `unknown`. |
| W3 | `--watch`, E1 restarted | 404, then re-session, re-subscribe and updates resume. |
| W4 | `--watch` over the 64-agent cap | Exit 2. |

## 7. Open questions and decisions

### 7.1 Open questions (each with a recommended answer)

1. **How does a client find an agent's port, given one process per agent?**
   - The spec gives each node a single `listen` (`host:port`) and derives
     the audience host from it.
   - The design gives each agent its own endpoint process, on a port that
     the supervisor allocates.
   - The roster v1 schema is closed and cannot carry per-agent ports.

   *Recommended:*
   - Treat the node `listen` as the audience host plus a default port.
   - Treat per-agent addresses as published out of band. Spec 7.4 step 8
     already says addresses are "published alongside" the agent.
   - Fleetview therefore accepts `--addr` and `--addr-file`.
   - The maintainer should confirm what M4 actually does, and the
     documentation should state it. If M4 put all agents of a node behind
     one listener, the override is simply unused.
2. **The spec's preamble and the design disagree in places.**
   - The roster specification file begins with a note saying it was written
     without reading the design, and asks for two checks: the default scope
     labels and the role-baseline rule.
   - The design's 5.4 example uses the scope `status.read.progress`, where
     the spec defaults to `observe`, `read`, `operate` and `hold`.
   - The design says the canonical string is "exactly the sibling
     project's", while the spec defines `AGENTSTATUS-REQUEST-V1`.

   *Recommended:* M5 follows the spec as M4 implemented it. The maintainer
   resolves the two checks and removes the preamble before the spec is
   published. This is not blocking for M5, except that fleetview's default
   `--scope-table` follows whatever is resolved.
3. **Public `roster` and `rosterauth` packages, or reimplementation inside
   the example?** *Recommended:* public packages, marked unstable until M6
   (4.1). The alternative duplicates security-critical code.
4. **Should SSE streams have a maximum lifetime that forces a freshly signed
   GET?** *Recommended:* yes, 1 hour by default, configurable. This is
   defence in depth: proof of key possession is renewed at least hourly,
   even for static tokens without expiry. Clients reconnect transparently
   and the subscription survives, because it belongs to the session. The
   cost is one signed GET per hour per watcher.
5. **Should `runtime.rss_bytes` trigger notifications?** *Recommended:* no
   (volatile, 2.1.4). It changes constantly and would defeat coalescing.
   Readers still see the current value on every read.
6. **Adapter order after M5.** *Recommended:* keep DeepSeek Harness second,
   as recorded, after its licence and extension surface have been verified
   the way S8.0 verifies Hermes. If it has no hook surface, OpenCode is the
   fallback for the second adapter.
7. **Should the Hermes adapter offer an opt-in `summary` source?**
   *Recommended:* not in M5. No harness-provided summary exists that is not
   conversation content. Revisit if Hermes Agent gains a task or plan
   summary field.
8. **Should subscription closure carry a machine-readable reason?**
   *Recommended:* no. The reason stays in logs (design 5.2). Clients find the
   reason with a fresh request, which returns the normal refusal code in
   `AgentStatus-Error`. Under the roster backend that code is already
   exposed, or suppressed, according to operator configuration.
9. **Are the default limits right (256 per endpoint, 4 per principal)?**
   *Recommended:* yes for 1.0. At "tens of agents per host and a handful of
   peers per agent" they leave a wide margin. They are configurable, and the
   memory cost at the maximum is measured in S4.

### 7.2 Decisions taken in this document

1. **Notifications carry no content.** All data flows through authenticated
   reads. Reason: it keeps a single authorization path and follows the MCP
   shape.
2. **Change detection is per level, using the read path's own filter.**
   Reason: notification timing must not leak information above the caller's
   level, and reads and keys must never disagree.
3. **Volatile fields (`heartbeat_age_ms`, `last_progress_age_ms`,
   `rss_bytes`) are excluded from the key, and a hidden heartbeat band is
   included.** Reason: it ignores ticking ages but still reports a
   threshold crossing that level 2 can see.
4. **Leading edge plus a single trailing edge, 1 s minimum interval measured
   from the start of a send, `>=` at the boundary, no send at subscribe
   time.** Reason: the lowest latency that keeps a provable spacing
   invariant.
5. **Authorization is re-evaluated on every send, at the deadline, on every
   policy change, and in a 15 s wall-clock sweep. The stored decision is
   used only for scheduling.** Reason: it keeps to the spirit of spec 5.5
   and survives clock jumps.
6. **Re-authorization re-runs everything except the per-request freshness
   checks, using the request path's own functions.** Reason: there is no
   second implementation to drift apart from the first.
7. **A failed credential at re-evaluation closes the subscription. It never
   falls back to the role baseline.** Reason: this matches spec 4.8 step 11.
8. **Level 0 means: stop at once, send a best-effort closing notification
   with a `_meta` marker, then close the session after 2 s.** Reason: it
   works with both marker-aware and generic clients, and level 0 allows
   nothing anyway.
9. **Sessions are bound to their initializing principal, and a mismatch is
   answered with 404.** Reason: the session id is not signed.
10. **No event store and no resumable streams; skip sends when no stream is
    open.** Reason: bounded memory, and hints can be repaired by re-reading.
11. **Limits are 1 subscription per session, 4 subscribed sessions per
    principal, 256 per endpoint, 512 sessions, a 10 min idle timeout and a
    10 s send-block maximum.** Reason: bounded memory and isolation from
    slow consumers at the expected scale.
12. **One notifier event loop per endpoint, single-slot senders and a
    bounded worker pool.** Reason: no locks on subscription state, and no
    queue growth.
13. **All SDK coupling goes behind `internal/mcpserver.NotifyUpdated`, with
    a broadcast-plus-middleware fallback.** Reason: the design 9.2 isolation
    rule.
14. **The Hermes Agent reference adapter is a thick Go sidecar with a thin
    stdlib-only Python shim that forwards names and boundaries, never
    content.** Reason: the logic stays testable in Go, the harness
    footprint is minimal, and privacy is preserved by construction.
15. **The sidecar is the harness's parent and falls back to wrapper
    signals if the shim is absent.** Reason: it gets a correct PID and start
    time, and it degrades gracefully.
16. **The Hermes adapter sends no `summary` or `work_items` in M5.**
    Reason: no non-conversational source exists.
17. **`agentstatus adapter-check` ships and shares the ingestion
    validator.** Reason: third-party adapters get the endpoint's own
    verdict.
18. **Adapter reference tables are generated from `fields.go` and the
    schema, with a drift test.** Reason: the documentation cannot go stale.
19. **Fleetview does not import `internal/`, and a test enforces this.
    Roster verification and signing move to public packages.** Reason: the
    example must be reproducible outside the module without duplicating
    security code.
20. **Fleetview verifies the roster locally before any request. It avoids
    level-4 credentials unless `--include-sensitive` is given, and it never
    prints `sensitive` by default.** Reason: fail closed and minimise
    sensitive data.
21. **Fleetview exit codes: 0 all read, 1 some unknown, 2 usage, 3 local
    input.** Reason: scriptable, and close to the roster CLI conventions.
22. **Watch mode is capped at 64 agents and uses one session per agent.**
    Reason: it avoids accidental load on endpoints and stays within
    per-principal caps.
