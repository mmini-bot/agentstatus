# AgentStatus schema and adapter protocol, version 1

Status: frozen contract, version 1 (M6 part 1)

This document is the frozen version-1 contract for three surfaces:

1. the status snapshot JSON served by `/status` resources and `get_status`
   (section 1);
2. the adapter Unix-socket protocol between adapters and endpoints
   (section 2);
3. the version-1 shim event schema written by the Hermes reference shim to
   its sidecar (section 3).

The roster and request authentication wire formats are specified separately in
[`roster-spec.md`](roster-spec.md), version 1. The adapter guide in
[`adapters.md`](adapters.md) explains how to implement an adapter; its part 4
tables are generated from the same protocol definitions.

## 0. Versioning and compatibility rule

The schema version constants are:

| Surface | Constant | Wire member | Value |
|---|---|---|---|
| Status snapshot | `internal/endpoint/SchemaVersion` | `schema` | `1` |
| Shim event line | `internal/adapters/hermes/EventSchemaVersion` | `v` | `1` |
| Adapter socket protocol | this document, version 1 | none | `1` |

The adapter socket protocol has no version member on individual messages;
version 1 is this frozen contract. The `hello.adapter` and `hello.version`
members identify the adapter software and its version, not the protocol
version.

**Compatibility rule.** Within version 1, the only permitted schema change is
the addition of an optional member (or an optional object member) whose
absence preserves the previous meaning. Status snapshot consumers and the
shim event decoder must ignore members they do not know; the shim decoder
also never retains or forwards unknown members. The adapter socket decoder
is deliberately strict and rejects unknown members as `unknown_field`
(section 2.5), so the snapshot and shim extensibility rule does not apply to
it. Producers must not rely on a new optional member until every receiver
they talk to understands it; on the adapter socket that means updating
endpoints before adapters start sending a new optional member. Anything else
- removing or renaming a member, changing its type, range, format, level, or
meaning, or adding a required member - is a semantic change and requires a
new schema version. Unknown or missing schema versions are handled
fail-closed as described in sections 1.6 and 3.4.

## 1. Status snapshot JSON (version 1)

### 1.1 Shape and common rules

A served status snapshot is a JSON object. Object member order is not
significant; the examples below are the exact bytes of the golden fixtures in
`testdata/schema-v1/`, which are enforced by `TestSchemaV1GoldenSnapshots`.

- `schema` is always the integer `1` in a served snapshot (levels 1 through
  4). It is written from `endpoint.SchemaVersion`.
- `level` is the name of the caller's effective permission level:
  `presence`, `progress`, `runtime` or `holder`.
- Fields at lower levels are never present at higher levels' expense: each
  level includes every field of the levels below it.
- Optional object fields are omitted when they have no value unless noted
  below. `withheld` is always an array, never `null`. `withheld_reason` is
  omitted unless it has a value.
- `progress` is present at level 2 and above, and `runtime` is present at
  level 3 and above, even when their only members are omitted (`progress` may
  be `{}`); `runtime` always contains `rss_bytes`, which is `0` when unknown.
  `sensitive` is present at level 4 only when at least one sensitive field has
  a value.
- Timestamps are RFC 3339 UTC strings with second precision.
- Level 0 (`none`) receives no status snapshot at all: `status://self`,
  `resources/read`, resource subscriptions and `get_status` are refused.
  Projecting the stored snapshot directly at level 0 yields the empty object
  `{}`; no status, metadata or `schema` member is exposed.

### 1.2 Field table

`Level` is the minimum permission level at which the field is served:
`presence (1)`, `progress (2)`, `runtime (3)`, `holder (4)`. `Volatile` marks
fields excluded from notification change keys.

| Path | Type | Level | Volatile | Presence and meaning |
|---|---|---|---|---|
| `schema` | integer | presence (1) | no | Always `1`. |
| `level` | string | presence (1) | no | Caller level name: `presence`, `progress`, `runtime`, `holder`. |
| `withheld` | array of strings | presence (1) | no | Rejected field paths visible at this level; `[]` when none. |
| `withheld_reason` | string | holder (4) | no | Present only when a reason applies; currently `agent_gone`. |
| `agent_id` | string | presence (1) | no | The agent's endpoint id. |
| `availability` | object | presence (1) | no | Object block; at level 1 only `effective` and `since` appear. |
| `availability.effective` | string | presence (1) | no | `unknown`, `available`, `busy`, `stalled`, `unresponsive`, `unobserved` or `gone`. |
| `availability.since` | string | presence (1) | no | RFC 3339 time the current effective state began. |
| `availability.heartbeat_age_ms` | integer | progress (2) | yes | Milliseconds since the last accepted heartbeat. |
| `availability.process` | string | progress (2) | no | `running`, `gone` or `unknown`. |
| `availability.hang_suspected` | boolean | progress (2) | no | True when the hang rule fired during a busy interval. |
| `progress` | object | progress (2) | no | Object block. |
| `progress.phase` | string | progress (2) | no | Optional short phase; omitted when empty or redaction-rejected. |
| `progress.step` | integer | progress (2) | no | Optional non-negative step counter. |
| `progress.steps_total` | integer | progress (2) | no | Optional non-negative total step count. |
| `progress.last_progress_age_ms` | integer | progress (2) | yes | Milliseconds since the last progress field change. |
| `runtime` | object | runtime (3) | no | Object block. |
| `runtime.harness` | string | runtime (3) | no | Optional harness name. |
| `runtime.harness_version` | string | runtime (3) | no | Optional harness version. |
| `runtime.model` | string | runtime (3) | no | Optional model name. |
| `runtime.host` | string | runtime (3) | no | Optional host name. |
| `runtime.pid` | integer | runtime (3) | no | Optional verified agent process id. |
| `runtime.started_at` | string | runtime (3) | no | Optional RFC 3339 process start time. |
| `runtime.rss_bytes` | integer | runtime (3) | yes | Resident set size; always present in `runtime`, `0` when unknown. |
| `runtime.exit_code` | integer | runtime (3) | no | Optional exit code, omitted unless known; may be `0`. |
| `runtime.signal` | integer | runtime (3) | no | Optional terminating signal number, omitted unless known. |
| `sensitive` | object | holder (4) | no | Present only when at least one sensitive field has a value. |
| `sensitive.conversation_summary` | string | holder (4) | no | Optional holder-only task summary; omitted when empty or rejected. |
| `sensitive.work_items` | array of strings | holder (4) | no | Optional holder-only work item references; omitted when empty. |
| `sensitive.operator` | string | holder (4) | no | Optional holder-only operator name; omitted when empty or rejected. |

### 1.3 Which level exposes which field

| Level | Name | Members exposed |
|---|---|---|
| 0 | `none` | No snapshot; status resource and tool are refused. Direct projection is `{}`. |
| 1 | `presence` | `schema`, `level`, `withheld`, `agent_id`, `availability.effective`, `availability.since`. |
| 2 | `progress` | Level 1 plus `availability.heartbeat_age_ms`, `availability.process`, `availability.hang_suspected`, and the `progress` block (`phase`, `step`, `steps_total`, `last_progress_age_ms`). |
| 3 | `runtime` | Level 2 plus the `runtime` block (`harness`, `harness_version`, `model`, `host`, `pid`, `started_at`, `rss_bytes`, `exit_code`, `signal`). |
| 4 | `holder` | Level 3 plus the `sensitive` block (`conversation_summary`, `work_items`, `operator`), `withheld_reason`, and holder-level paths in `withheld` (including `sensitive`). |

### 1.4 `withheld` and `withheld_reason`

`withheld` is an array of dotted schema field paths whose incoming value was
rejected by ingestion-time redaction (or, for a gone agent, the parent path
`sensitive`). It names paths only and never contains rejected content.

- The array is sorted in ascending byte order and is `[]` when nothing has been
  withheld. It is never `null`.
- A rejected field is removed from the snapshot and its previous value is
  cleared. A later accepted value for the same field clears its `withheld`
  entry.
- Entries whose schema field is above the caller's level are hidden. For
  example, `progress.phase` is visible in `withheld` at levels 2 to 4,
  `runtime.model` at levels 3 to 4, and sensitive paths only at level 4. A
  level-1 caller sees `withheld: []` even when higher-level fields were
  rejected.
- When the agent is observed `gone`, the `sensitive` block is dropped from
  memory and left out of the snapshot. At level 4, `withheld` contains
  `"sensitive"` and `withheld_reason` is `"agent_gone"`. At levels 1 to 3 the
  `sensitive` path is hidden, `withheld` is `[]`, and `withheld_reason` is
  omitted.
- `withheld_reason` is a string at level 4 only. Its only defined value in
  version 1 is `"agent_gone"`. It is omitted when empty.

Example at level 4 with redacted fields (golden
`testdata/schema-v1/snapshot-redacted-level-4.json`):

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "busy",
    "hang_suspected": false,
    "heartbeat_age_ms": 1840,
    "process": "running",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "holder",
  "progress": {
    "last_progress_age_ms": 9200,
    "step": 14,
    "steps_total": 20
  },
  "runtime": {
    "harness": "generic-wrapper",
    "harness_version": "0.1.0",
    "host": "build-node-2",
    "pid": 41822,
    "rss_bytes": 512000000,
    "started_at": "2026-12-27T09:02:11Z"
  },
  "schema": 1,
  "sensitive": {
    "operator": "on-call operator name",
    "work_items": ["issue#123"]
  },
  "withheld": [
    "progress.phase",
    "runtime.model",
    "sensitive.conversation_summary"
  ]
}
```

Example at level 4 after the agent is gone (golden
`testdata/schema-v1/snapshot-gone-level-4.json`):

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "gone",
    "hang_suspected": false,
    "heartbeat_age_ms": 1840,
    "process": "gone",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "holder",
  "progress": {
    "last_progress_age_ms": 9200,
    "phase": "testing",
    "step": 14,
    "steps_total": 20
  },
  "runtime": {
    "harness": "generic-wrapper",
    "harness_version": "0.1.0",
    "host": "build-node-2",
    "model": "example-model",
    "pid": 41822,
    "rss_bytes": 512000000,
    "started_at": "2026-12-27T09:02:11Z"
  },
  "schema": 1,
  "withheld": ["sensitive"],
  "withheld_reason": "agent_gone"
}
```

### 1.5 Example per level

Level 0 (`none`) has no served snapshot. Its direct projection is:

```json
{}
```

Level 1 (`presence`), golden
`testdata/schema-v1/snapshot-level-1.json`:

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "busy",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "presence",
  "schema": 1,
  "withheld": []
}
```

Level 2 (`progress`), golden `testdata/schema-v1/snapshot-level-2.json`:

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "busy",
    "hang_suspected": false,
    "heartbeat_age_ms": 1840,
    "process": "running",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "progress",
  "progress": {
    "last_progress_age_ms": 9200,
    "phase": "testing",
    "step": 14,
    "steps_total": 20
  },
  "schema": 1,
  "withheld": []
}
```

Level 3 (`runtime`), golden `testdata/schema-v1/snapshot-level-3.json`:

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "busy",
    "hang_suspected": false,
    "heartbeat_age_ms": 1840,
    "process": "running",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "runtime",
  "progress": {
    "last_progress_age_ms": 9200,
    "phase": "testing",
    "step": 14,
    "steps_total": 20
  },
  "runtime": {
    "harness": "generic-wrapper",
    "harness_version": "0.1.0",
    "host": "build-node-2",
    "model": "example-model",
    "pid": 41822,
    "rss_bytes": 512000000,
    "started_at": "2026-12-27T09:02:11Z"
  },
  "schema": 1,
  "withheld": []
}
```

Level 4 (`holder`), golden `testdata/schema-v1/snapshot-level-4.json`:

```json
{
  "agent_id": "agent-7f3a",
  "availability": {
    "effective": "busy",
    "hang_suspected": false,
    "heartbeat_age_ms": 1840,
    "process": "running",
    "since": "2026-12-27T10:14:03Z"
  },
  "level": "holder",
  "progress": {
    "last_progress_age_ms": 9200,
    "phase": "testing",
    "step": 14,
    "steps_total": 20
  },
  "runtime": {
    "harness": "generic-wrapper",
    "harness_version": "0.1.0",
    "host": "build-node-2",
    "model": "example-model",
    "pid": 41822,
    "rss_bytes": 512000000,
    "started_at": "2026-12-27T09:02:11Z"
  },
  "schema": 1,
  "sensitive": {
    "conversation_summary": "Refactoring the parser module; tests 14 of 20 pass.",
    "operator": "on-call operator name",
    "work_items": ["issue#123"]
  },
  "withheld": []
}
```

### 1.6 Unknown and missing schema handling

- A served snapshot must include `schema` with the integer value `1`. A
  consumer must reject a snapshot whose `schema` member is missing, is not an
  integer, or has any value other than `1`; it must not guess the shape or
  assume version 1 semantics. The fleet-view example consumer treats it as an
  invalid status snapshot (and therefore as `unknown`, never as healthy).
- A consumer must ignore unknown optional object members in a version-1
  snapshot and must tolerate missing optional members. The golden tests in
  `internal/endpoint` fail if a member, type, level visibility, or the
  `withheld`/`withheld_reason` shape changes; the consumer test in
  `examples/fleetview` verifies that a consumer sees and accepts schema `1`.
- The persisted non-sensitive endpoint state carries the same
  `SchemaVersion`; restore refuses state whose schema version does not match.
- A new schema version requires a new contract document, a new constant value,
  and updated consumers. There is no silent fallback from an unknown schema
  version to version 1.

## 2. Adapter socket protocol (version 1)

### 2.1 Transport and framing

- Transport: Unix domain stream socket (`AF_UNIX`, `SOCK_STREAM`), mode 0600
  inside an owner-only runtime directory. The endpoint verifies the peer user
  id with kernel peer credentials on Unix; there is no remote transport. On
  Windows, where kernel peer credentials fail closed, the endpoint writes a
  random 256-bit token to the sibling `<socket>.token` file (created with and
  verified to have a protected owner-only Windows DACL, with the runtime
  directory ACL as the remaining boundary for sockets and other files), and
  the adapter must present that token as the first
  newline-terminated line of the connection before the first version-1 JSON
  message. Missing or wrong tokens are rejected before any handler runs; the
  token rotates when the endpoint restarts.
- Each message is one JSON object on one line terminated by `\n`. A line is
  limited to 65536 bytes (64 KiB) including its terminator. The endpoint
  strips a trailing LF and optional CR. Empty lines are ignored without a
  reply.
- An oversized line is answered with
  `{"ok":false,"rejected":["message"],"reason":"message exceeds line limit"}`
  and the connection is closed.
- Every non-empty message line receives exactly one reply line. The adapter
  must read the reply before sending the next message.
- `hello` must be the first message on every connection. It declares the
  signals the adapter will send. A second `hello` on one connection is
  rejected; after a reconnect the adapter must send a fresh `hello`.
- On Unix the endpoint records the adapter's own PID from peer credentials
  separately from the agent PID reported in `hello`; on Windows the token
  credential authenticates the connection and no adapter PID is derived from
  peer credentials.

### 2.2 Signals and message types

Allowed signal names are `heartbeat`, `process`, `progress`, `runtime`,
`summary`, `work_items`, `operator`, and `activity`. `heartbeat` is required
in `hello`; each signal may appear at most once. `process` and `activity` are
availability evidence and have no message type of their own.

| Message `type` | Required declared signal | Meaning |
|---|---|---|
| `hello` | none (must be first; declares signals) | Adapter identity and declared signal list. |
| `heartbeat` | `heartbeat` | Reported agent state (`busy` or `idle`) and activity timestamps. |
| `progress` | `progress` | Current phase and progress counters. |
| `runtime` | `runtime` | Runtime metadata and optional exit status. |
| `summary` | `summary` | Holder-only conversation summary (2 KiB cap). |
| `work_items` | `work_items` | Holder-only work item references. |
| `operator` | `operator` | Holder-only static operator name. |

A message whose type belongs to a signal not declared in `hello` is rejected
with `rejected:["<signal>"]` and reason `undeclared signal`.

### 2.3 Message reference

Every message is a flat JSON object with a required string `type`. Unknown
members are rejected. Unless stated otherwise, string limits are in bytes and
an absent or `null` optional member is treated as absent. Strict integers are
plain JSON integers (fractions and exponents are rejected).

#### `hello`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `hello` | - | - |
| `adapter` | string | yes | 128 bytes, non-empty | - | - |
| `version` | string | no | 64 bytes | - | - |
| `signals` | array of strings | yes | 1 to 8 strings, each at most 32 bytes; `heartbeat` required; unique, known signals only | - | - |
| `agent_pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) |
| `agent_start` | string | no | 128 bytes | `availability.process` | progress (2) |
| `agent_started_at` | string | no | 64 bytes; RFC 3339 timestamp | `runtime.started_at` | runtime (3) |

`agent_start` is an opaque process start-time token and must not contain
secrets or control characters. Other `hello` members are rejected.

#### `heartbeat`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `heartbeat` | - | - |
| `seq` | integer | no | integer >= 0 | - | - |
| `state` | string | yes | 16 bytes; `busy` or `idle` | `availability.effective` | presence (1) |
| `last_output_at` | string | no | 64 bytes; RFC 3339 timestamp | `availability.hang_suspected` | progress (2) |
| `last_cpu_change_at` | string | no | 64 bytes; RFC 3339 timestamp | `availability.hang_suspected` | progress (2) |

#### `progress`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `progress` | - | - |
| `phase` | string | no | 256 bytes; redacted free text | `progress.phase` | progress (2) |
| `step` | integer | no | integer >= 0 | `progress.step` | progress (2) |
| `steps_total` | integer | no | integer >= 0 | `progress.steps_total` | progress (2) |

#### `runtime`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `runtime` | - | - |
| `harness` | string | no | 128 bytes; redacted free text | `runtime.harness` | runtime (3) |
| `harness_version` | string | no | 64 bytes; redacted free text | `runtime.harness_version` | runtime (3) |
| `model` | string | no | 128 bytes; redacted free text | `runtime.model` | runtime (3) |
| `host` | string | no | 255 bytes; redacted free text | `runtime.host` | runtime (3) |
| `pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) |
| `started_at` | string | no | 64 bytes; RFC 3339 timestamp | `runtime.started_at` | runtime (3) |
| `rss_bytes` | integer | no | unsigned 64-bit integer | `runtime.rss_bytes` | runtime (3) |
| `exit_code` | integer | no | signed 32-bit integer | `runtime.exit_code` | runtime (3) |
| `signal` | integer | no | integer 0..2147483647 | `runtime.signal` | runtime (3) |

#### `summary`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `summary` | - | - |
| `text` | string | yes | 2048 bytes (2 KiB); redacted free text | `sensitive.conversation_summary` | holder (4) |

#### `work_items`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `work_items` | - | - |
| `items` | array of strings, or `null` | yes | at most 100 strings, each at most 256 bytes; `null` means empty; no `null` elements | `sensitive.work_items` | holder (4) |

The member `items` may be spelled `work_items`. Supplying both forms in one
message is rejected.

#### `operator`

| Member | Type | Required | Limit | Snapshot field | Level |
|---|---|---|---|---|---|
| `type` | string | yes | must be `operator` | - | - |
| `operator` | string | yes | 256 bytes; redacted free text | `sensitive.operator` | holder (4) |

The member `operator` may be spelled `name`. Supplying both forms in one
message is rejected.

### 2.4 Reply shapes

The endpoint answers each non-empty message line with exactly one compact JSON
line:

- Acceptance: `{"ok":true}`.
- Rejection: `{"ok":false,"rejected":["path"],"reason":"..."}`. `rejected` is
  always an array (empty when there is no field path) and `reason` is a
  human-readable string intended for logs, not program logic. A rejection with
  no field path serializes `rejected:[]`.

A schema or protocol rejection rejects the whole message before ingestion:
none of its members are applied or stored and `withheld` is not modified.
Ingestion-time redaction is field-level: a rejected free-text field is cleared
and marked withheld while other valid fields in the same message can still
apply. Identity mismatches during ingestion reject the message as a whole.

### 2.5 Rejection reasons

The wire text below is the exact version-1 reason string. Class names group
reasons for adapters and `adapter-check`.

#### Protocol and framing rejections

| Class | Wire `reason` | Rejected path | Trigger |
|---|---|---|---|
| framing | `message exceeds line limit` | `["message"]` | Line exceeds 65536 bytes including terminator; connection closes. |
| framing | `empty message` | `[]` | Decoder given only whitespace (the socket server skips empty lines). |
| schema | `invalid JSON` | `[]` | Line is not valid JSON. |
| schema | `message must be a JSON object` | `[]` | Top-level value is not a JSON object (including `null`). |
| schema | `missing message type` | `["type"]` | `type` is absent or the empty string. |
| schema | `type must be a string` | `["type"]` | `type` is not a JSON string. |
| unknown_field | `unknown message type` | `["type"]` | `type` is not one of the seven message types. |
| protocol | `hello must be the first message` | `[]` | Any non-`hello` message before the connection's `hello`. |
| protocol | `hello already received` | `[]` | A second `hello` on the same connection. |
| undeclared_signal | `undeclared signal` | `["<signal>"]` | Message type's signal was not declared in `hello`. |

#### Member schema and length rejections

| Class | Wire `reason` | Rejected path | Trigger |
|---|---|---|---|
| schema | `duplicate field` | `["<member>"]` | A member name repeats within one message (names equal after JSON escape decoding count as the same name); checked before schema validation for every message type. |
| unknown_field | `unknown field` | `["<member>"]` | Member is not in that message's schema (the lexicographically first unknown member is reported). |
| schema | `field is required` | member path | Required string member is absent or `null` (`adapter`, `state`). |
| schema | `must be a string` | member path | Member is not a JSON string (`adapter`, `state`, or any optional string member). |
| schema | `must not be empty` | member path | Required string member (`adapter`, `state`) is empty. |
| schema | `must be an integer` | member path | Integer member is invalid, fractional, exponential, out of range, or `exit_code` is outside signed 32-bit range. |
| schema | `must be a non-negative integer` | member path | Negative integer, or non-integer, for `progress.step`, `progress.steps_total`, `runtime.rss_bytes`, `runtime.signal`. |
| schema | `must not be negative` | member path | Negative integer for `hello.agent_pid`, `runtime.pid`, `heartbeat.seq`. |
| schema | `must be an RFC3339 timestamp` | member path | Timestamp member does not parse as RFC 3339. |
| schema | `state must be busy or idle` | `["state"]` | Heartbeat `state` is neither `busy` nor `idle`. |
| schema | `signals are required` | `["signals"]` | `hello.signals` is absent. |
| schema | `signals must be an array of strings` | `["signals"]` | `signals` is not an array of strings (or is `null`). |
| schema | `signals must not be empty` | `["signals"]` | `signals` is an empty array. |
| schema | `too many signals` | `["signals"]` | More than 8 signals. |
| schema | `signal name length limit` | `["signals"]` | A signal name is empty or longer than 32 bytes. |
| schema | `unknown signal` | `["signals"]` | A signal name is not one of the eight allowed signals. |
| schema | `duplicate signal` | `["signals"]` | A signal appears twice. |
| schema | `heartbeat signal is required` | `["signals"]` | `heartbeat` was not declared. |
| too_long | `exceeds length limit` | member path | String member exceeds its byte limit (adapter 128, version 64, agent_start 128, timestamp 64, phase 256, runtime fields 128/64/128/255, operator 256). |
| too_long | `exceeds 2 KiB length limit` | `["sensitive.conversation_summary"]` | `summary.text` is longer than 2048 bytes. |
| schema | `text is required` | `["sensitive.conversation_summary"]` | `summary.text` is absent. |
| schema | `text must be a string` | `["sensitive.conversation_summary"]` | `summary.text` is `null` or not a JSON string. |
| schema | `items are required` | `["sensitive.work_items"]` | Neither `items` nor `work_items` is present. |
| schema | `items must be an array of strings` | `["sensitive.work_items"]` | Work items value is not an array of strings (`null` is accepted as empty). |
| too_long | `too many work items` | `["sensitive.work_items"]` | More than 100 work item strings. |
| schema | `items must not contain null` | `["sensitive.work_items"]` | A work item element is `null`. |
| too_long | `work item exceeds length limit` | `["sensitive.work_items"]` | A work item string is longer than 256 bytes. |
| schema | `conflicting alias fields items and work_items` | `["sensitive.work_items"]` | Both alias forms supplied. |
| schema | `operator is required` | `["sensitive.operator"]` | `operator`/`name` is absent or `null`. |
| schema | `operator must be a string` | `["sensitive.operator"]` | Operator value is not a string. |
| too_long | `operator exceeds length limit` | `["sensitive.operator"]` | Operator string is longer than 256 bytes. |
| schema | `conflicting alias fields operator and name` | `["sensitive.operator"]` | Both alias forms supplied. |

Rejected paths are exact: top-level required string failures use the bare
member name (`adapter`, `state`), `hello` fields use `hello.<member>`,
`heartbeat` fields use `heartbeat.<member>`, `progress` fields use
`progress.<member>`, `runtime` fields use `runtime.<member>`, unknown members
use the member name itself, and holder-only fields use their snapshot paths
(`sensitive.conversation_summary`, `sensitive.work_items`,
`sensitive.operator`).

#### Ingestion rejections

These happen in the shared ingestion validator after schema decoding.

| Wire `reason` | Rejected path(s) | Scope | Trigger |
|---|---|---|---|
| `redaction` | one or more free-text snapshot paths (`progress.phase`, `runtime.harness`, `runtime.harness_version`, `runtime.model`, `runtime.host`, `sensitive.conversation_summary`, `sensitive.work_items`, `sensitive.operator`) | field-level | A secret detector matched normalized text; the rejected field is cleared and recorded in `withheld`, while valid fields in the same message may still apply. |
| `redaction` | `["adapter","hello.version","hello.agent_start","hello.agent_started_at","signals"]` | whole `hello` | A secret detector matched one or more hello identity fields (`adapter`, `hello.version`, `hello.agent_start`, `hello.agent_started_at`, or `signals`); the rejected paths are recorded in `withheld`, the value is not retained, and the whole message is refused. |
| `redaction` | one or more of `state`, `heartbeat.last_output_at`, `heartbeat.last_cpu_change_at` | whole `heartbeat` | A secret detector matched a heartbeat field; the rejected paths are recorded in `withheld` and the whole message is refused. |
| `redaction` | `["runtime.started_at"]` | whole `runtime` | The start-time identity field matched a redaction detector; the path is recorded in `withheld` and the whole message is refused. |
| `invalid start token` | `["hello.agent_start"]` | whole `hello` | The start token contains forbidden bytes or format. |
| `must be an RFC3339 timestamp` | `["hello.agent_started_at"]` | whole `hello` | `agent_started_at` did not parse. |
| `agent_pid does not match registration` | `["hello.agent_pid"]` | whole `hello` | Declared PID differs from the endpoint's configured agent PID. |
| `agent_pid does not match monitored process` | `["hello.agent_pid"]` | whole `hello` | Declared PID differs from the verified monitored PID. |
| `must not be negative` | `["hello.agent_pid"]` | whole `hello` | Negative agent PID. |
| `no monitored process identity for terminal hello` | `["hello.agent_pid"]` | whole `hello` | Late hello after gone, with no monitored identity. |
| `agent_pid is required after the agent is gone` | `["hello.agent_pid"]` | whole `hello` | Late hello after gone omits `agent_pid`. |
| `agent_start is required after the agent is gone` | `["hello.agent_start"]` | whole `hello` | Late hello after gone omits `agent_start`. |
| `agent_start does not match monitored process` | `["hello.agent_start"]` | whole `hello` | Start token differs from the monitored/verified process token. |
| `agent_start does not match process` | `["hello.agent_start"]` | whole `hello` | Start token differs from the observed process token. |
| `agent_started_at does not match monitored process` | `["hello.agent_started_at"]` | whole `hello` | Start time differs from the persisted verified start time. |
| `cannot verify agent process identity` | `["hello.agent_pid"]` | whole `hello` | Process identity cannot be verified as alive or gone. |
| `re-attach not allowed for pinned agent identity` | `["hello.agent_pid"]` | whole `hello` | A new PID or start token arrives after gone on a pinned endpoint (fixed-config or dynamic registration, or standalone `serve` without elastic opt-in). |
| `cannot confirm monitored process is gone for re-attach` | `["hello.agent_pid"]` | whole `hello` | An elastic re-attach candidate is presented while the old identity observation is unknown or unverifiable. |
| `new agent process is not alive for re-attach` | `["hello.agent_pid"]` | whole `hello` | Elastic re-attach names a PID or token confirmed gone. |
| `re-attach not allowed after retention expired` | `["hello.agent_pid"]` | whole `hello` | Hello races shutdown after the retention marker is written (or the retention period has elapsed). |
| `identity_conflict` | `["hello.agent_pid"]` | whole `hello` | An external-supervision hello presents a different harness identity while the current identity still verifies live. |
| `duplicate hello` | `["hello"]` | whole `hello` | An external-supervision hello arrives for an already-active healthy adapter connection. |
| `observer_pid does not match peer` | `["hello.observer_pid"]` | whole `hello` | An external-supervision hello declares `observer_pid` that differs from the adapter connection's OS peer pid. |
| `cannot verify observer process identity` | `["hello.observer_start_token"]` | whole `hello` | An external-supervision hello's `observer_pid` and `observer_start_token` do not verify as a live process. |
| `does not match verified process identity` | `["runtime.pid"]` or `["runtime.started_at"]` | whole `runtime` | Runtime identity fields disagree with the verified process identity. |
| `does not match recorded exit metadata` | exit metadata path | whole `runtime` | Conflicting exit code or signal was already recorded. |
| adapter connection error text | `[]` (or `["hello"]` for a hello sink error) | whole message | The connection is superseded or stale; reason is the server error string. |

`adapter-check` additionally uses `injected rejection` with the requested
`--reject` paths; that reason is test-driver-only and never emitted by a real
endpoint.

## 3. Shim event schema (version 1)

### 3.1 Framing and decoding

The Hermes reference shim writes one JSON object per line to the sidecar's
private event socket (`AGENTSTATUS_HERMES_EVENTS`). The sidecar re-validates
every line with `DecodeEventLine`; lines are trimmed of surrounding
whitespace, must start with `{`, and must decode as a JSON object.

Decode outcomes:

- `EventOK`: a valid version-1 known event; retained fields are returned.
- `EventUnknown`: the line is a valid object with `v:1`, a non-empty known-shape
  `ev` name that is not a defined event name. The sidecar drops and counts it.
- `EventMalformed`: malformed JSON, non-object input, missing or unsupported
  `v`, empty or invalid `ev`, missing/invalid `ts`, wrong JSON types for known
  members, missing required members for the event, or invalid identifier
  formats. The sidecar drops and counts it.

Unknown extra members are never decoded, retained or forwarded; they are
ignored even if they contain prompts, paths, arguments or results. Known
member names with the wrong JSON type make the line malformed (for example
`"blocked":"yes"`).

### 3.2 Members

Every event carries `v` and `ts`. Known string fields are capped at
`MaxStringLength` (64 bytes) before format validation, without splitting a
UTF-8 rune; strings that still do not match their identifier grammar are
malformed.

| Member | Type | Required | Limit and grammar | Notes |
|---|---|---|---|---|
| `v` | integer | yes | must be `1` | Schema version. |
| `ts` | string | yes | non-empty RFC 3339 timestamp with literal UTC suffix `Z` | Only `Z` is accepted; numeric offsets including `+00:00` and `-00:00` are malformed. |
| `ev` | string | yes | one of the event names in 3.3 | Unknown names produce `EventUnknown`. |
| `session` | string | conditional | exactly 16 lowercase hex characters (SHA-256 prefix) | Required for every session event; optional on `shim_hello` but if present must be valid. |
| `tool` | string | conditional | 1 to 64 bytes, `[A-Za-z0-9][A-Za-z0-9._-]*` | Required for `tool_start` and `tool_end`. |
| `model` | string | conditional | 1 to 64 bytes, `[a-z0-9][a-z0-9._:-]*` | Required for `llm_start` and `llm_end`. |
| `harness_version` | string | conditional | 1 to 64 bytes, `[A-Za-z0-9][A-Za-z0-9.+-]*` | Required for `shim_hello`. |
| `shim_version` | string | conditional | 1 to 64 bytes, `[A-Za-z0-9][A-Za-z0-9.+-]*` | Required for `shim_hello`. |
| `mode` | string | conditional | `cli` or `gateway` | Required for `shim_hello`. |
| `ok` | boolean | conditional | JSON boolean | Required for `tool_end`; optional elsewhere. |
| `blocked` | boolean | no | JSON boolean; default `false` | Optional member; emitted as `true` on a `tool_end` for a blocked finish that never started. |

### 3.3 Events

| `ev` | Required extra members | Meaning / source hook |
|---|---|---|
| `shim_hello` | `mode`, `harness_version`, `shim_version` | Plugin load. `session` is optional but validated when present. |
| `session_start` | `session` | `session.started`. |
| `turn_start` | `session` | Before the first LLM call of a turn. |
| `llm_start` | `session`, `model` | `model.request.started`. |
| `llm_end` | `session`, `model` | `model.request.finished`. |
| `tool_start` | `session`, `tool` | `tool.started`; subagent start maps to tool `subagent`. |
| `tool_end` | `session`, `tool`, `ok` | `tool.finished`; optional `blocked: true` marks a blocked proposal that never started and must not consume a running invocation; subagent stop maps to tool `subagent`. |
| `turn_end` | `session` | Quiet-period turn completion. |
| `session_end` | `session` | `session.close` or `session.reset`. |

The optional `blocked` member is part of frozen schema version 1. A blocked
`tool_end` still requires `tool` and `ok`; `blocked` must be a JSON boolean when
present, and absence or `false` means not blocked. JSON `null` is malformed,
not an alias for absence.

### 3.4 Unknown and missing schema handling

- A missing `v` or any `v` other than `1` is malformed; the line is dropped and
  counted. There is no fallback to version 1 for an unknown version.
- An unknown `ev` name on an otherwise version-1 object is `EventUnknown`;
  the line is dropped and counted separately from malformed lines.
- Unknown extra members are ignored and never retained or forwarded. This
  matches the compatibility rule: version 1 may add optional members, and the
  shim decoder ignores members it does not know. Removing or renaming a known
  member, changing its type or grammar, or adding a required member requires a
  new shim event schema version.
