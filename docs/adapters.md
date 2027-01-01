# Writing an AgentStatus adapter

This guide is for anyone who wants an AI agent harness to report live status to
an AgentStatus endpoint. It covers the adapter protocol, the availability rules
the endpoint derives from it, privacy requirements, and how to test an adapter
with `agentstatus adapter-check`. The reference tables in part 4 are generated
from the endpoint field definitions and the adapter message schema, so they are
the authoritative wire reference.

## 1. What an adapter is

An adapter is the endpoint's only source of agent state. The endpoint itself
owns policy, filtering, persistence, subscriptions and the MCP surface; it
learns nothing about the agent except through the adapter socket. If the
adapter is silent and the agent process is still alive, the endpoint reports
`unobserved` (or `unknown`/`unresponsive` while heartbeats are stale), never
`available` or `busy`.

There are three deployment shapes:

| Shape | Description | When to use it |
|---|---|---|
| Built into the harness | The harness writes the line-delimited JSON protocol directly to the endpoint's Unix socket. | The harness is written in Go, or you can maintain an in-process plugin with direct socket access. |
| Sidecar plus a thin shim | A small adapter process owns process tracking, protocol handling and rate limiting; a tiny hook in the harness reports names and boundaries to the sidecar over a private socket. | The harness is not written in Go. This is the preferred shape: the privacy boundary and protocol logic stay in testable Go code. |
| Generic wrapper | `agentstatus run -- <command>` launches the harness, forwards its stdio, samples output/CPU activity and reports process-level availability. | The harness has no usable hook surface. The wrapper provides availability only, not progress intent. |

Prefer the sidecar shape when the harness is not written in Go. Keep the shim
minimal: it should forward event names and boundaries (turn start/end, tool
start/end, model name, version), never prompts, messages, tool arguments,
results or paths.

## 2. Before you start

**Socket discovery.** The endpoint creates its adapter socket under its
private runtime directory, for example
`<runtime-dir>/agents/<agent-id>/adapter.sock`. How an adapter finds it:

- From the supervisor registration response (the `adapter_socket` member
  returned by `agentstatus register` or in the supervisor index file), or
- from an explicit flag such as `agentstatus run --adapter-socket PATH`, or
- when launched by `agentstatus adapter-check`, from the temporary socket path
  in the `AGENTSTATUS_ADAPTER_SOCKET` environment variable. The generic
  wrapper also reads that variable when neither `--adapter-socket` nor
  `--register` is given.

**Same-user requirement.** The socket is mode `0600` inside an owner-only
runtime directory, and the endpoint checks the peer's user id with kernel peer
credentials. The adapter must run as the same operating-system user as the
endpoint. There is no remote adapter transport.

**Choose signals you can sustain.** The first message, `hello`, declares the
signals the adapter will send. Declare only what your harness can actually
provide: a declared signal that goes quiet is interpreted as a problem. In
particular, declaring `progress` means the endpoint expects progress changes
during busy periods, and a long busy period without one produces `stalled`.
An adapter that cannot see tool or phase boundaries should not declare
`progress`; it can declare `heartbeat`, `process` and `runtime` instead.

Signal names are `heartbeat` (required), `process`, `progress`, `runtime`,
`summary`, `work_items`, `operator` and `activity`. `activity` and `process`
identify adapters such as the generic wrapper that supply process-level
activity evidence.

## 3. Step by step

1. **Connect to the Unix socket.** Use `AF_UNIX`, `SOCK_STREAM`. Do not use an
   abstract socket or TCP. Every message is one JSON object on one line,
   terminated by `\n`. A line is limited to 64 KiB (65536 bytes) including its
   terminator; a longer line is rejected with `rejected:["message"]` and reason
   `message exceeds line limit`, and the connection is closed. Each message
   receives exactly one reply line before you send the next one on that
   connection.

2. **Send `hello` first.** It must be the first message on every connection:

   ```json
   {"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"],"agent_pid":41822,"agent_start":"...","agent_started_at":"2026-12-27T09:00:11Z"}
   ```

   - `adapter` (required) and `version` (optional) identify the adapter. Keep
     them short and ASCII.
   - `signals` (required) is the declared signal list. It must include
     `heartbeat`; duplicates and unknown names are rejected.
   - `agent_pid` (optional) is the agent process id the adapter is reporting.
     When present the endpoint verifies that it is alive and records it as the
     monitored process identity. A sidecar reports its child's PID; a built-in
     adapter reports its own PID.
   - `agent_start` (optional) is an opaque process start-time token obtained
     from the operating system. On Linux this is field 22 (`starttime`) of
     `/proc/<pid>/stat`; on macOS it is the process start time from `ps -o
     lstart=`. The endpoint verifies it against the observed process so a
     reused PID is never mistaken for the original agent. Never put a secret
     or free text in this field.
   - `agent_started_at` (optional) is the wall-clock start time as an RFC 3339
     timestamp. It seeds the snapshot's `runtime.started_at` when the verified
     process identity is first recorded.
   - Other hello members are rejected as unknown fields. A second `hello` on
     the same connection is rejected.

3. **Read the reply.** Every message gets exactly one line back:
   `{"ok":true}` on acceptance, or
   `{"ok":false,"rejected":["field.path"],"reason":"..."}` on rejection.
   Schema, length, unknown-field and undeclared-signal rejections reject the
   whole message before ingestion, so none of its members are applied or
   stored. Ingestion-time redaction is field-level: a rejected free-text field
   is cleared and marked withheld, while other valid fields in the same
   message can still apply. Keep reading replies before sending the next
   message.

4. **Send heartbeats.** A heartbeat is required at least once per
   `stale/3`; with the default thresholds (`stale = 15s`, `lost = 60s`) the
   maximum heartbeat interval is 5 seconds. A heartbeat carries `state`, which
   is `busy` while the agent is working on a task and `idle` when it is not.
   Send the first heartbeat immediately after the accepted `hello`, then at a
   steady interval, and continue while the agent is alive. Include an
   incrementing `seq` if useful for your own debugging. If your adapter can
   supply output or CPU activity evidence for the generic-wrapper hang rule,
   declare `process` or `activity` and set `last_output_at` and
   `last_cpu_change_at` as RFC 3339 timestamps.

5. **Send the optional signals you declared.**
   - `progress`: `phase`, `step`, `steps_total`. Send on phase/counter changes,
     never faster than once per second. A phase is short free text such as
     `thinking`, `testing` or `tool:terminal`; it is redacted at ingestion.
   - `runtime`: `harness`, `harness_version`, `model`, `host`, `pid`,
     `started_at`, `rss_bytes`, and at exit `exit_code` or `signal`. `pid` and
     `started_at` must agree with the verified process identity. Send runtime
     metadata after `hello`, when the model or version changes, and the final
     exit status when the agent exits.
   - `summary`: holder-only `text`, at most 2 KiB (2048 bytes). It is optional
     and should be omitted if your harness has no non-conversational task
     summary.
   - `work_items`: holder-only `items`, an array of at most 100 strings of at
     most 256 bytes each (`null` is accepted as an empty list; the alias
     `work_items` is also accepted).
   - `operator`: holder-only static operator name (`operator` or alias
     `name`), at most 256 bytes. Send it once after `hello` if configured.
   - Messages for a signal not declared in `hello` are rejected with
     `rejected:["<signal>"]` and reason `undeclared signal`.

6. **Handle rejections.** Log the field path and reason, never the rejected
   content. Do not resend the same value. For a rejected phase, fall back to a
   coarser value such as `tool`. Schema or undeclared-signal rejections
   indicate an adapter bug: log them at error level and keep running. See part
   5 for the reply shapes and reasons.

7. **Reconnect with a fresh `hello`.** When the endpoint socket closes or the
   endpoint restarts, reconnect with backoff (for example 1 s doubling to
   30 s) and send a fresh `hello` before any other message. The endpoint
   forgets the previous connection's declared signals and heartbeat state; a
   heartbeat sent without a new `hello` is rejected with `hello must be the
   first message`. Do not queue old events in memory across an outage; fold
   them into the current state so memory stays bounded.

8. **Exit behaviour.** When your adapter disconnects or dies while the agent
   process is still alive, the endpoint reports `unobserved`; the process
   check continues, so a later agent exit still becomes `gone`. When the agent
   itself exits, the endpoint observes that through its own process check
   (PID and start-time token) and reports `gone` within one process-check
   interval. Report the final `runtime` with `exit_code` or `signal` if you
   know it. If the adapter is the parent of the agent (sidecar or generic
   wrapper), exit with the agent's status and close the adapter socket; the
   endpoint owns the post-exit retention period.

## 4. Message reference

Every string field has a length limit; the summary is capped at 2 KiB (2048
bytes). The generated table below derives its limits from the protocol
constants. Schema-invalid messages are rejected as a whole before ingestion;
ingestion-time redaction rejects only the matching field and clears its stored
value, while unrelated fields in the same message can still apply (see part
5). `-` in the snapshot field column means the member is protocol metadata that
is not stored as a snapshot field. Levels are the minimum permission level at
which the snapshot field is served: `presence (1)`, `progress (2)`,
`runtime (3)`, `holder (4)`.

<!-- BEGIN GENERATED ADAPTER TABLES -->
### `hello`

Mandatory first message on every connection. It declares the adapter identity and the signals the adapter will send.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `adapter` | string | yes | 128 bytes | - | - |  |
| `version` | string | no | 64 bytes | - | - |  |
| `signals` | array of strings | yes | 1-8 strings, at most 32 bytes each | - | - | heartbeat is required |
| `agent_pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) | must match the monitored process |
| `agent_start` | string | no | 128 bytes | `availability.process` | progress (2) | process start-time token; no secrets or control characters |
| `agent_started_at` | string | no | 64 bytes | `runtime.started_at` | runtime (3) | RFC 3339 timestamp |
| `supervision` | string | no |  | - | - | optional attach-mode member; absent means parent |
| `identity_source` | string | no |  | - | - | optional attach-mode identity source |
| `identity_corroborated` | bool | no |  | - | - | optional attach-mode corroboration flag |
| `observer_pid` | integer | no | integer >= 0 | - | - | optional attach-mode observer process id |
| `observer_start_token` | string | no | 128 bytes | - | - | optional attach-mode observer start token |
| `observer_instance` | string | no |  | - | - | optional attach-mode observer instance |
| `session_seq` | integer | no | integer >= 0 | - | - | optional attach-mode hello sequence |
| `generation` | integer | no | integer >= 0 | - | - | optional attach-mode identity generation |

### `heartbeat`

Periodic state report. Required by every adapter; the heartbeat interval must not exceed stale/3 (5 s with default thresholds).

Declared signal: `heartbeat`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `seq` | integer | no | integer >= 0 | - | - |  |
| `state` | string | yes | 16 bytes | `availability.effective` | presence (1) | busy or idle |
| `last_output_at` | string | no | 64 bytes | `availability.hang_suspected` | progress (2) | RFC 3339 timestamp; generic-wrapper activity evidence |
| `last_cpu_change_at` | string | no | 64 bytes | `availability.hang_suspected` | progress (2) | RFC 3339 timestamp; generic-wrapper activity evidence |
| `shim_connected` | bool | no |  | - | - | optional attach-mode shim connection flag |
| `last_shim_event_at` | string | no | 64 bytes | - | - | optional attach-mode shim activity timestamp |
| `events_stale` | bool | no |  | - | - | optional attach-mode stale shim activity flag |
| `conflict` | bool | no |  | - | - | optional attach-mode conflict flag |
| `shim_session` | string | no |  | - | - | optional attach-mode shim session nonce |
| `shim_seq` | integer | no | integer >= 0 | - | - | optional attach-mode shim ping sequence |
| `dropped_events` | integer | no | integer >= 0 | - | - | optional attach-mode dropped shim event count |

### `progress`

Optional progress update. Only valid when the progress signal was declared in hello.

Declared signal: `progress`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `phase` | string | no | 256 bytes | `progress.phase` | progress (2) | redacted free text |
| `step` | integer | no | integer >= 0 | `progress.step` | progress (2) |  |
| `steps_total` | integer | no | integer >= 0 | `progress.steps_total` | progress (2) |  |

### `runtime`

Optional runtime metadata and, when known, the agent exit status. Only valid when the runtime signal was declared in hello.

Declared signal: `runtime`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `harness` | string | no | 128 bytes | `runtime.harness` | runtime (3) | redacted free text |
| `harness_version` | string | no | 64 bytes | `runtime.harness_version` | runtime (3) | redacted free text |
| `model` | string | no | 128 bytes | `runtime.model` | runtime (3) | redacted free text |
| `host` | string | no | 255 bytes | `runtime.host` | runtime (3) | redacted free text |
| `pid` | integer | no | integer >= 0 | `runtime.pid` | runtime (3) | must match the verified process identity |
| `started_at` | string | no | 64 bytes | `runtime.started_at` | runtime (3) | RFC 3339 timestamp; must match the verified process identity |
| `rss_bytes` | integer | no | unsigned integer | `runtime.rss_bytes` | runtime (3) | volatile; excluded from notification change keys |
| `exit_code` | integer | no | 32-bit integer | `runtime.exit_code` | runtime (3) |  |
| `signal` | integer | no | integer 0..2147483647 | `runtime.signal` | runtime (3) |  |
| `observation` | string | no |  | - | - | optional attach-mode observation mode |
| `identity_source` | string | no |  | - | - | optional attach-mode identity source update |
| `shim_missing` | bool | no |  | - | - | optional attach-mode shim missing flag |
| `exit_observed` | adapter.ExitObserved | no |  | - | - | optional attach-mode observed exit |

### `summary`

Optional conversation summary. Only valid when the summary signal was declared in hello; holder-only and capped at 2 KiB.

Declared signal: `summary`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `text` | string | yes | 2048 bytes (2 KiB) | `sensitive.conversation_summary` | holder (4) | redacted free text; holder-only |

### `work_items`

Optional list of work item references. Only valid when the work_items signal was declared in hello; holder-only.

Declared signal: `work_items`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `items` | array of strings | yes | array of at most 100 strings, 256 bytes each | `sensitive.work_items` | holder (4) | alias `work_items`; redacted free text; holder-only; null means empty |

### `operator`

Optional static operator name. Only valid when the operator signal was declared in hello; holder-only.

Declared signal: `operator`.

| Member | Type | Required | Limit | Snapshot field | Level | Notes |
|---|---|---|---|---|---|---|
| `operator` | string | yes | 256 bytes | `sensitive.operator` | holder (4) | alias `name`; redacted free text; holder-only |

### Whole-hello ingestion rejection reasons

These ingestion-time reasons reject the whole `hello` message. The wire strings are part of the frozen version-1 contract; additive reasons do not change existing strings.

| Wire `reason` | Rejected path | Trigger |
|---|---|---|
| `redaction` | `["adapter","hello.version","hello.agent_start","hello.agent_started_at","signals"]` | A secret detector matched one or more hello identity fields (`adapter`, `hello.version`, `hello.agent_start`, `hello.agent_started_at`, or `signals`); the rejected paths are recorded in `withheld` and the whole message is refused. |
| `invalid start token` | `["hello.agent_start"]` | The start token contains forbidden bytes or format. |
| `must be an RFC3339 timestamp` | `["hello.agent_started_at"]` | `agent_started_at` did not parse. |
| `agent_pid does not match registration` | `["hello.agent_pid"]` | Declared PID differs from the endpoint's configured agent PID. |
| `agent_pid does not match monitored process` | `["hello.agent_pid"]` | Declared PID differs from the verified monitored PID while the monitored identity is alive. |
| `must not be negative` | `["hello.agent_pid"]` | Negative agent PID. |
| `no monitored process identity for terminal hello` | `["hello.agent_pid"]` | Late hello after gone, with no monitored identity. |
| `agent_pid is required after the agent is gone` | `["hello.agent_pid"]` | Late hello after gone omits `agent_pid`. |
| `agent_start is required after the agent is gone` | `["hello.agent_start"]` | Late hello after gone omits `agent_start`. |
| `agent_start does not match monitored process` | `["hello.agent_start"]` | Start token differs from the monitored or verified process token. |
| `agent_start does not match process` | `["hello.agent_start"]` | Start token differs from the observed live process token. |
| `agent_started_at does not match monitored process` | `["hello.agent_started_at"]` | Start time differs from the persisted verified start time. |
| `cannot verify agent process identity` | `["hello.agent_pid"]` | Process identity cannot be verified as alive or gone. |
| `re-attach not allowed for pinned agent identity` | `["hello.agent_pid"]` | A new PID or start token arrives after gone on a pinned endpoint. |
| `cannot confirm monitored process is gone for re-attach` | `["hello.agent_pid"]` | An elastic re-attach candidate is presented while the old identity observation is unknown or unverifiable. |
| `new agent process is not alive for re-attach` | `["hello.agent_pid"]` | Elastic re-attach names a PID or token confirmed gone. |
| `re-attach not allowed after retention expired` | `["hello.agent_pid"]` | Hello arrives after the gone retention period elapsed or the endpoint wrote its retention marker. |
| `identity_conflict` | `["hello.agent_pid"]` | An external-supervision hello presents a different harness identity while the current identity still verifies live. |
| `duplicate hello` | `["hello"]` | An external-supervision hello arrives for an already-active healthy adapter connection. |
| `observer_pid does not match peer` | `["hello.observer_pid"]` | An external-supervision hello declares observer_pid that differs from the adapter connection's OS peer pid. |
| `cannot verify observer process identity` | `["hello.observer_start_token"]` | An external-supervision hello's observer_pid and observer_start_token do not verify as a live process. |
<!-- END GENERATED ADAPTER TABLES -->

The table also records the two accepted aliases from the M3 schema:
`work_items.items` may be spelled `work_items`, and `operator.operator` may be
spelled `operator.name`. Supplying both forms in one message is a schema
rejection.

## 5. Rejection behaviour

The endpoint answers every message with exactly one reply line:

- accepted: `{"ok":true}`;
- rejected: `{"ok":false,"rejected":["path"],"reason":"..."}`.

The reasons fall into these classes (the wire text is human-readable; the exact
`reason` string is meant for logs, not program logic):

| Class | Example `reason` on the wire | Meaning |
|---|---|---|
| `redaction` | `redaction` | A secret detector matched a free-text field; that field is rejected while other valid fields in the same message may still apply. |
| `schema` | `state must be busy or idle`, `must be an integer`, `must be an RFC3339 timestamp`, `field is required` | The message or a member does not match the schema. |
| `too_long` | `exceeds length limit`, `exceeds 2 KiB length limit` | A string or list exceeded its documented limit. |
| `unknown_field` | `unknown field` | A member is not part of the message schema. |
| `undeclared_signal` | `undeclared signal` | The message type belongs to a signal not declared in `hello`. |

Schema and protocol rejections (classes `schema`, `too_long`,
`unknown_field`, `undeclared_signal`) happen during decoding, before
ingestion. The whole message is rejected: none of its members are applied,
previous stored values are left unchanged, and `withheld` is not modified.

Ingestion-level redaction (`redaction`) is field-level. Only the free-text
field whose normalized text matched a detector is rejected; other valid fields
in the same message still apply. For example, a `progress` message with a
secret-bearing `phase` and valid numeric counters rejects only
`progress.phase` (clearing any previous phase) while still storing `step` and
`steps_total`; a `runtime` message with a secret-bearing `model` and a clean
`host` rejects `runtime.model` while storing `runtime.host`. For the
single-field messages (`summary`, `work_items`, `operator`) the whole field is
rejected. A rejected field is not stored and its previous value is cleared
rather than retained. Its path appears in the snapshot's `withheld` array at
every permission level that can see that field (so `progress.phase` appears at
level 2 and above, `runtime.model` at level 3 and above, and sensitive paths
only at level 4). As in M3, a later accepted value for the same field clears
its `withheld` entry. When the agent is observed `gone`, the `sensitive` block
is dropped from memory and holders see `"withheld":["sensitive"]` with
`"withheld_reason":"agent_gone"`. `withheld` entries name fields only and never
contain content.

Identity fields are an exception to the field-level rule: a detector match in a `hello` identity field (`adapter`, `hello.version`, `hello.agent_start`, `hello.agent_started_at`, `signals`), a `heartbeat` identity field (`state`, `heartbeat.last_output_at`, `heartbeat.last_cpu_change_at`), or `runtime.started_at` rejects the whole message, records the rejected path(s) in `withheld`, and keeps no rejected value.

What a good adapter does on rejection:

- log the field path and reason, never the rejected content;
- do not retry the same value;
- send a coarser value if one is still useful (for example phase `tool` after
  `tool:some-name` was rejected);
- never try to encode, split or obfuscate text to get past the detectors.

Rejection is the safety net, not an obstacle. The endpoint applies redaction at
ingestion and rejects the whole field rather than masking substrings; it does
not roll back other valid fields in the same message. The
detector categories are the ones in design section 8: private key headers,
common API key and token formats, JWT-shaped strings, credential-bearing URLs,
high-entropy runs, long base64 and hex blobs, email addresses outside the
configured allowlist, and operator-supplied regular expressions. Detectors scan
normalized text (Unicode NFKC, zero-width/format-character removal, collapsed
whitespace, percent decoding, and one level of base64 decoding of candidate
runs) with linear-time RE2 expressions. The synthetic test corpus lives in
`testdata/redaction/` (`bad/` entries must all be rejected, `good/` entries
must stay accepted at the recorded baseline; see `testdata/redaction/README.md`).

## 6. How declared signals affect availability

The endpoint computes availability from the verified agent process, the
adapter connection and heartbeat, and the signals declared in `hello`. The
default thresholds are `stale = 15s`, `lost = 60s`, `hang_after = 10m`. Rules
are applied pessimistically; stale or missing inputs never yield `available`
or `busy`.

| Effective state | Condition |
|---|---|
| `available` | Agent process verified alive, adapter alive with fresh heartbeat, adapter reports `idle`, no hang. |
| `busy` | Agent process verified alive, adapter alive with fresh heartbeat, adapter reports `busy`, no hang. |
| `stalled` | Process alive, heartbeat fresh, hang suspected during a busy interval. |
| `unresponsive` | Process alive, adapter alive, heartbeat older than `lost`. |
| `unobserved` | Process alive, but the adapter disconnected or its process died. |
| `gone` | Agent process does not exist, or its start-time token no longer matches. |
| `unknown` | No `hello` yet, no verified PID, or the heartbeat is stale but not yet `lost`. |

- **Heartbeat cadence.** With default thresholds, heartbeat gaps above 5 s
  (`stale/3`) are not acceptable; `adapter-check` allows 100 ms of receive-side
  scheduling tolerance on that bound. A heartbeat older than `stale` fails
  closed to `unknown`, and older than `lost` becomes `unresponsive`. The
  endpoint reports `heartbeat_age_ms` at level 2 so callers can see the age.
- **Progress and hang detection.** If the adapter declared `progress`, a
  `busy` interval with no progress field change for longer than `hang_after`
  sets `hang_suspected` and the state becomes `stalled`. The timer starts at
  the beginning of the current busy interval and resets only on an actual
  progress change, not on every heartbeat. An idle adapter is never considered
  hung. Per-phase thresholds are supported for phases such as `tool:<name>`:
  a tool phase can use a longer `tool_hang_after` (default 30 minutes), capped
  at 2 hours. The generic wrapper instead declares `process`/`activity` and
  supplies output and CPU timestamps; its hang rule requires both timestamps to
  be older than `hang_after` while busy. An adapter that declares only
  `heartbeat` (no progress and no activity evidence) is never marked `stalled`.
- **Adapter death versus agent death.** On Unix the endpoint records the
  adapter's own PID from kernel peer credentials separately from the
  `agent_pid` in `hello`; on Windows the adapter socket token authenticates
  the connection instead. A dead or disconnected adapter makes the agent
  `unobserved` while the verified agent process lives; when the agent itself
  dies, the state becomes `gone` and sensitive data is dropped.

## 7. Privacy checklist

- Never forward prompts, messages, tool arguments, tool results, file paths or
  any other free text from the harness.
- Forward only names and boundaries: tool name, model name, harness/shim
  version, and hashed or opaque session ids.
- Hash session ids before they leave the harness, and cap every string field
  length as documented in part 4.
- Treat `summary` as holder-only and optional. If your harness has no
  non-conversational task summary, do not declare `summary` and do not send
  conversation content. The same applies to `work_items` and `operator`: send
  structured metadata only.
- Redaction is a safety net, not a licence to forward content. A schema-rejected
  message is not applied and a redaction-rejected field is cleared, but a
  careless adapter could still leak through other channels or logs; do not log
  prompts, messages, arguments, results or rejected values.
- Remember that `sensitive` fields are served only to holder-level callers and
  are kept in memory only (never persisted to disk).

## 8. Testing your adapter with `agentstatus adapter-check`

```text
agentstatus adapter-check [--strict] [--duration 30s] [--reject PATH]...
    [--drop-after N] [--json] -- <adapter command> [args...]
```

`adapter-check` creates a temporary owner-only directory with a 0600 Unix
socket (on Windows the directory is created with an owner-only DACL and the
sibling token file gets its own protected owner-only DACL at creation), passes
its path to the adapter command in
`AGENTSTATUS_ADAPTER_SOCKET`, runs the command, and acts as a fake endpoint for
the duration. It validates with the endpoint's own adapter ingestion validator,
so a passing adapter gets the same verdict as the real endpoint would give.

Checks in the report (the text output prints one `PASS`/`FAIL` line per check;
`--json` prints one object with `pass`, `strict`, `duration_ms` and a `checks`
array of `{name, pass, detail}`):

| Check | Validates |
|---|---|
| `hello_first` | A hello arrives first on every connection, before any other message, and is not repeated on one connection. |
| `schema` | Every line decodes as JSON and every message/member matches the schema, types, value ranges and length limits. |
| `ingestion` | The shared ingestion validator accepts the message (identity checks, redaction, exit-metadata conflicts). |
| `declared_signals` | `hello` declares only valid signals (with `heartbeat` required), and every message uses a signal declared on that connection. |
| `heartbeat_interval` | Heartbeats arrive soon enough for the default thresholds: at most `stale/3`, which is 5 seconds with defaults, allowing 100 ms receive-side scheduling tolerance, and at least one heartbeat is sent. The gap since the last heartbeat is checked both at the end of the duration and when the adapter exits early. |
| `coalescing` | With `--strict`, no non-volatile field is sent again faster than the endpoint's 1 s notification coalescing interval (allowing 100 ms receive-side scheduling tolerance). Volatile fields such as `runtime.rss_bytes` are excluded just as they are from notification keys. |
| `rejection` | With one or more `--reject PATH`, answers `ok:false` with `rejected:[PATH]` and reason `injected rejection` for matching fields, checks that the adapter neither resends the rejected value nor hot-loops (three rejections for the same path within one second), and fails if any requested PATH was never exercised. |
| `reconnect` | With `--drop-after N`, closes the socket after N messages and checks that the adapter reconnects and starts the new connection with a fresh `hello` before any other message. |

Other behaviour:

- The adapter command's stdout and stderr are discarded so rejected content or
  credentials printed by the adapter never reach `adapter-check`'s output or CI
  logs. Stdout carries only the PASS/FAIL text or `--json` report; stderr
  carries only `adapter-check` diagnostics.
- The `--` separator before the adapter command is optional, but must be used
  when the command or any argument starts with `-`; without it, flag parsing
  stops at the first non-flag argument.
- The adapter is stopped gracefully (SIGTERM to its process group, then
  SIGKILL after a grace period) when the duration elapses or the command exits.
  Exiting early after sending valid messages is allowed; the trailing
  heartbeat gap and all other checks still apply.
- Exit status is `0` only when every check passes, `1` when a check fails or
  the adapter cannot be started, and `2` for usage errors.
- Example:

  ```sh
  agentstatus adapter-check --duration 5s --strict -- mysidecar --flag
  agentstatus adapter-check --duration 3s --reject progress.phase --json -- \
    mysidecar --flag
  agentstatus adapter-check --drop-after 2 -- mysidecar --flag
  ```

- The generic wrapper can be checked directly; it picks up
  `AGENTSTATUS_ADAPTER_SOCKET` automatically:

  ```sh
  agentstatus adapter-check --strict --duration 5s -- \
    agentstatus run --agent-id agent-check -- sleep 30
  ```

## 9. Minimal example

A complete session transcript for a harness that declares `heartbeat` and
`progress` (member names and values are illustrative; part 4 is authoritative):

```text
> {"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"],"agent_pid":41822,"agent_start":"2026-12-27T09:00:11Z"}
< {"ok":true}
> {"type":"heartbeat","seq":1,"state":"busy"}
< {"ok":true}
> {"type":"progress","phase":"testing","step":3,"steps_total":20}
< {"ok":true}
> {"type":"progress","phase":"deploy with token ghp_example0000000000000000000000000000"}
< {"ok":false,"rejected":["progress.phase"],"reason":"redaction"}
```

The last message's `phase` field is rejected with reason `redaction` while
any numeric fields in the same message would still apply; the previous
accepted phase is cleared and `progress.phase` appears in `withheld` at level
2 and above. A real adapter must not resend the rejected value.

To drive an endpoint socket by hand, use `socat` or a Unix-socket-capable
`nc` and keep the connection open while reading replies:

```sh
SOCK="${XDG_RUNTIME_DIR:-/tmp}/agentstatus/agents/agent-demo/adapter.sock"
{
  printf '%s\n' '{"type":"hello","adapter":"my-harness","version":"0.1.0","signals":["heartbeat","progress"]}'
  sleep 0.2
  printf '%s\n' '{"type":"heartbeat","seq":1,"state":"busy"}'
  sleep 0.2
  printf '%s\n' '{"type":"progress","phase":"testing","step":3,"steps_total":20}'
  sleep 0.2
} | socat - UNIX-CONNECT:"$SOCK"
```

With OpenBSD/macOS `nc` the equivalent consumer is `nc -U "$SOCK"`. On Linux
`nc -U` may be spelled `nc --unixsock`. The same recipe works against an
`adapter-check` socket if you launch `adapter-check` with an adapter command
that waits on the socket (for example a small script that reads
`AGENTSTATUS_ADAPTER_SOCKET`).

## 10. Worked example: Hermes Agent sidecar and shim

This walk-through matches the reference adapter in `internal/adapters/hermes`
and its embedded Python shim in `adapters/hermes/shim`. The verified harness
surface, licence and version facts are pinned in
[`adapters/hermes/SURFACE.md`](../adapters/hermes/SURFACE.md): Hermes Agent
1.0.6 (MIT, Nous Research) with plugin SDK API version `0.1.0-beta`. The
adapter depends on the observer hooks listed there; if a future release
renames or removes one, the shim's import-time check fails loudly and the
sidecar degrades to the generic-wrapper fallback instead of reporting wrong
state.

The shape is the sidecar pattern from part 1:

```text
Hermes Agent process
  plugin shim: observer hook -> one JSON event per line
      | private Unix socket, mode 0600, AGENTSTATUS_HERMES_EVENTS
      v
agentstatus adapter hermes   (Go sidecar, parent of Hermes)
  - child PID/start-time/exit tracking via the generic wrapper helpers
  - shim event validation, state machine, rate limiting, privacy enforcement
      | endpoint adapter socket
      v
agentstatus serve / supervised endpoint
```

### 10.1 Install the shim

The shim uses only the Python standard library and binds only observer hooks:

- `session.started`, `session.close`, `session.reset`
- `tool.started`, `tool.finished`
- `model.request.started`, `model.request.finished`
- `stream.started`, `stream.ended`
- `subagent.started`, `subagent.stopped`

It never subscribes to the transform hooks (`model.output` /
`transform_llm_output` or `pre_tool_call` decisions). It hashes session ids
with SHA-256 to 16 hex characters, forwards only the version-1 allowlisted
members (event name, timestamp, hashed session id, tool name, model name,
harness/shim versions, mode, and the `ok`/`blocked` booleans), caps strings at
64 bytes, catches every exception, and sends without blocking (dropping
buffered bytes when the socket buffer is full). Handlers always return `None`.

The verified plugin layout is a directory containing `plugin.yaml` and the
Python module `__init__.py`. Install both or print the module source:

```sh
agentstatus adapter hermes install-shim --dir /path/to/hermes-plugins/agentstatus
# or manually:
mkdir -p /path/to/hermes-plugins/agentstatus
agentstatus adapter hermes print-shim > /path/to/hermes-plugins/agentstatus/__init__.py
```

`install-shim` writes `plugin.yaml` and `__init__.py` into the target
directory, refuses to overwrite an existing file, and never edits Hermes
configuration or other harness files. The manifest contains only identity
metadata; it does not rely on unverified entrypoint or module fields. Place
the plugin directory in Hermes Agent's plugin directory and enable it
following the plugin mechanism described in `SURFACE.md`. The manifest lists
the twelve observer hooks in `provides_hooks` (Hermes plugin validation
requires registered hooks to be declared), and every handler keeps the plain
two-parameter `(ctx, event)` signature the plugin SDK checks on registration;
call `hermes plugins validate <dir>` after installing to confirm.

### 10.2 Start the harness through the sidecar

```sh
agentstatus adapter hermes --agent-id agent-build \
    --adapter-socket /abs/run/agents/agent-build/adapter.sock \
    [--operator on-call-alice] [--tool-hang-after 30m] [--shim-wait 10s] \
    -- hermes [args...]
```

Use `--register` instead of `--adapter-socket` to register the agent
dynamically with the supervisor and use the returned socket, exactly as the
generic wrapper does; the registration harness kind is `hermes-agent` and the
capped tool-phase threshold is included. `--supervisor-socket` optionally
overrides the default control socket path. As with `agentstatus run`, when
neither flag is given the sidecar reads `AGENTSTATUS_ADAPTER_SOCKET` from the
environment (used by `agentstatus adapter-check`).

The sidecar is the parent of the harness. It creates a private event socket
under a mode-0700 temporary directory, exports its path to the child as
`AGENTSTATUS_HERMES_EVENTS`, records the child PID, start-time token and start
time, forwards stdio, and tracks output/CPU activity for the fallback mode.
`--tool-hang-after` defaults to 30 minutes and is capped at 2 hours; it is
sent to the supervisor only with `--register`. With `--adapter-socket` the
endpoint is already configured and owns its thresholds, so passing
`--tool-hang-after` explicitly is rejected (exit 2) instead of being silently
ignored. Configure `tool_hang_after` (and `hang_after`) on that endpoint or in
its static supervisor registration. `--shim-wait` defaults to 10 seconds.

### 10.3 Shim event schema (version 1)

The shim writes one JSON object per line to `AGENTSTATUS_HERMES_EVENTS`. Every
event carries `v` (1) and `ts` (RFC 3339 UTC):

| `ev` | Extra members | Source hook |
|---|---|---|
| `shim_hello` | `harness_version`, `shim_version`, `mode` (`cli` or `gateway`) | plugin load |
| `session_start` | `session` (16-hex SHA-256 prefix) | `session.started` |
| `turn_start` | `session` | before the first LLM call of a turn |
| `llm_start` / `llm_end` | `session`, `model` | `model.request.started` / `model.request.finished` |
| `tool_start` / `tool_end` | `session`, `tool` (name only), `ok` on end, optional `blocked` (`true` on a blocked finish that never started) | `tool.started` / `tool.finished` |
| `turn_end` | `session` | quiet-period completion after `model.request.finished` or `stream.ended` with no active model, stream, tool or proposed tool |
| `session_end` | `session` | `session.close` or `session.reset` |

Subagent start/stop map to `tool_start` / `tool_end` with tool name
`subagent`; `stream.started` opens a turn if one is not open. A `tool.finished`
call marked blocked emits `tool_end` with `blocked: true` and never consumes a
running invocation, including a parallel invocation with the same tool name. A turn closes
after a short quiet period following model completion, stream end or tool
completion while no tool, model request, stream or proposed tool call is
active; any new observer activity cancels the pending completion. The shim
binds `tool.observe_call` only as an observer to defer completion when a tool
is proposed, and never binds the transform hooks. Both non-streaming
(`model.request.finished`) and streaming (`stream.ended`) turns complete, and
chats are tracked independently per hashed session.

The shim also uses nonblocking connection establishment and send, dropping
events under backpressure (closing a connection after any partial line) so it
never blocks the harness or replays queued events, while every accepted JSON
line stays intact.

The sidecar re-validates every line and enforces the privacy rule
independently of the shim: unknown event names are dropped and counted,
malformed lines are dropped and counted, known string fields are capped at 64
bytes and validated against their permitted identifier formats, and unknown
extra fields from a leaky or careless shim are never decoded or forwarded.
Sessions must be 16-character lowercase hex hashes; `tool_start` and
`tool_end` require a valid tool name and `tool_end` requires `ok`; `llm_start`
and `llm_end` require a valid model identifier; `shim_hello` requires mode,
harness version and shim version. Model identifiers are lowercase ASCII
identifiers (`[a-z0-9][a-z0-9._:-]*`), versions are
`[A-Za-z0-9][A-Za-z0-9.+-]*`, and tools are `[A-Za-z0-9][A-Za-z0-9._-]*`, all
at most 64 bytes; anything containing prompts, paths or other free text is
malformed and dropped before retention or transmission. The only fields the
sidecar can send onward are tool names (sanitised), validated model names and
harness/shim versions, progress phase, counters, child process identity and
the configured static operator. It never forwards prompts, messages, tool
arguments or results, file paths, session ids, summaries or work items.

### 10.4 What the sidecar sends

- **`hello`** once the shim connects, or after `--shim-wait` without it.
  - Shim connected: `signals` is `["heartbeat","process","progress","runtime"]`
    plus `"operator"` when `--operator` is set. `adapter` is `"hermes-agent"`.
  - No shim: `["heartbeat","process","runtime"]`, degrading to generic-wrapper
    behaviour; `operator` is not declared or sent in this mode.
  - `agent_pid`, `agent_start` and `agent_started_at` are the child's.
- **`heartbeat`** every 5 seconds while the child is alive, scheduled against
  the configured interval and always given priority over runtime updates so
  sustained model changes cannot delay it. With a
  live shim the state is `busy` while any turn is open, otherwise `idle`;
  without a shim the state comes from the generic wrapper output/CPU
  heuristic. Generic-wrapper activity timestamps are included as evidence.
- **`progress`** on phase or step changes, at most once per second.
  `phase` is `thinking` inside a turn, `tool:<name>` while a tool runs (the
  name is lowered and validated against `[a-z0-9_.-]{1,48}`; anything else
  becomes the generic phase `tool`), or `idle` when no turn is open. `step`
  is the number of tool calls completed in the current turn; `steps_total` is
  omitted. Per-tool hang thresholds use `tool_hang_after` (default 30 m, capped
  at 2 h), while other phases use `hang_after`.
- **`runtime`** after `hello` and whenever the model or harness version
  changes. `harness` is `"hermes-agent"`, `harness_version` comes from
  `shim_hello`, and `model` comes from `llm_start`/`llm_end`.
- **`operator`** once per endpoint connection after a shim-connected `hello`
  when `--operator` is given; it is redacted at ingestion like any static
  field.
- **`summary` and `work_items`** are never sent in M5: Hermes offers no
  non-conversational summary or structured work item source.

**Gateway mode.** One Hermes gateway serves many chats behind one agent. The
sidecar keeps a turn per hashed session: the state is `busy` if any turn is
open, and `progress` describes the most recently started open turn with that
turn's completed tool count. This is a documented limitation of representing
many conversations as one agent.

### 10.5 Endpoint replies, failures and lifecycle

- **Rejections.** On `{"ok":false,"rejected":[...],"reason":...}` the sidecar
  logs the field paths once per (path, reason) per minute and never logs the
  rejected content. Schema and undeclared-signal rejections are logged at
  error level as bugs. It does not resend the same rejected value.
  `progress.phase` falls back to the generic phase `tool` at the next allowed
  progress slot (respecting the 1 s limit).
- **Endpoint disconnect or restart.** Reconnect with backoff from 1 s doubling
  to 30 s, sending a fresh `hello` and the current folded state (runtime,
  operator if applicable, progress) each time. Shim events are folded into
  current state rather than queued, so memory stays bounded and the harness
  is never blocked or signalled.
- **Late shim.** If the shim connects after a fallback `hello` was sent, the
  sidecar closes the endpoint connection and reconnects immediately with the
  fuller `hello`; the endpoint shows one brief `unobserved` blip, logged at
  info level.
- **Shim disconnect (plugin crash).** Process-level signals continue,
  progress stops, and after 30 seconds without a shim connection the sidecar
  clears the event state and moves heartbeats to `idle` (logged), so a busy
  interval cannot false-trigger `stalled`. A reconnecting shim resumes
  reporting.
- **Malformed or flooding events.** Invalid lines are dropped and counted;
  more than 200 events per second are throttled by sampling while keeping the
  latest event so state converges. Counters are available to diagnostics and
  logged by tests.
- **Harness exit.** Heartbeats stop, a final `runtime` with `exit_code` or
  `signal` is sent, the endpoint socket is closed, and the sidecar exits with
  the child's exit status or `128+signal`. The endpoint's own process check
  marks the agent `gone`. If the sidecar dies, the harness keeps running and
  the endpoint shows `unobserved`, then `gone` when the harness exits.

### 10.6 Testing without Hermes

The sidecar is covered without the real harness by:

- `internal/adapters/hermes/hermessim`, which plays the shim side by replaying
  `testdata/hermes/*.jsonl` fixtures to the event socket and plays the harness
  child through a re-executed test helper controlled by a JSON spec;
- simulator tests covering a CLI session, gateway with two concurrent chats,
  long tool, tool error, harness crash mid tool, shim never connects, shim
  connects late, shim crash, event flood, malformed lines and endpoint
  restart mid session, asserting endpoint snapshots at each step;
- a strict contract test through `agentstatus adapter-check --strict` with a
  deliberately leaky fixture shim whose canaries must never reach the
  endpoint socket or logs;
- Python shim unit tests run with `python3 -I -m unittest` in
  `adapters/hermes/shim` (skipped in the Go suite when `python3` is absent and
  run in their own CI job);
- an optional real-harness smoke test gated by the build tag `harness_hermes`
  and requiring `hermes` on PATH.

A manual strict check of the sidecar is:

```sh
agentstatus adapter hermes print-shim
agentstatus adapter-check --strict --duration 10s -- \
  agentstatus adapter hermes --agent-id agent-hermes \
    --adapter-socket "$SOCK" -- hermes
```

### 10.7 Attach-mode observer operations

Attach mode runs the sidecar as its own sibling service next to the harness
service. The operator commands below never edit the harness source, launcher,
or service definition; they install only our own service definition and the
plugin configuration file beside the installed shim. Unix uses a private Unix
domain socket or loopback TCP on Windows, as described below.

Attach mode requires an endpoint that understands the additive attach members
in `hello`, `heartbeat` and `runtime`; upgrade the endpoint before switching an
observer to attach mode. Parent mode output is unchanged and keeps working with
older endpoints. In attach mode the observer learns the harness identity from
the shim connection's OS peer credentials (re-verified with the start token)
and corroborates it against the native supervisor. When no shim connects, the
observer independently discovers the harness identity from the native
supervisor (`systemd` MainPID, `launchctl list`, or the Windows process scan)
while unbound, verifies the process start token twice, and binds with
`identity_source:"supervisor"`; this covers a harness started without the
plugin and an observer restart while the harness stays up. Independent
discovery is enabled only when `--harness-ref` is configured, `--corroborate`
is `required` or `preferred` (not `off`), and the platform supervisor reader
can resolve the harness pid; Windows also requires `--harness-image`, because
the harness is identified by matching its process image path against that
glob. PID 0/4, session 0 processes, and processes owned by SYSTEM, LOCAL
SERVICE or NETWORK SERVICE are confirmed exclusions because they cannot be a
harness in a user session. For remaining candidates, ownership or image lookup
failures are not treated as exclusions: a same-session candidate that could
still match is unresolved and fails the scan closed. The
scan re-resolves the supervisor pid between the two start-token reads and
rejects a changed candidate. A later same-H shim connection upgrades the
source in-session without a new hello or generation bump, and the scan stops
while an identity is bound; negotiated hello capabilities do not change
in-session, so progress is not sent until a session is negotiated with
progress. When supervisor discovery binds a launcher/wrapper process (for
example a macOS launchd job running `osascript` that starts the harness as a
child) and a verified same-user shim connects from a bounded parent-pid
descendant of that bound pid, the observer keeps the bound supervisor pid,
start token and start time, attaches the shim to that binding, and upgrades
the reported source to `peer_cred` with full observation and
`shim_missing:false`. On observer start, when supervisor discovery is enabled,
the initial supervisor pass runs before the observer serves shim connections,
so a reconnecting descendant shim after an observer restart is admitted
against the rebound supervisor wrapper instead of becoming the reported
identity; if no supervisor identity is found, or corroboration is off, unbound
shim admission works as before. Once accepted, the descendant pid and start
token are persisted in the state file with the bound identity and restored only
when the same wrapper identity is rebound across a restart, so a sibling
descendant is rejected as a conflict and only the same pid and start token
reconnects; the persisted descendant is cleared when the binding exits or is
replaced. An unrelated live pid is still rejected as an identity conflict, and
a shim that fails required supervisor corroboration is still rejected.
Unreadable or ambiguous
supervisor state fails closed and binds nothing. The observer keeps reporting
liveness for the bound harness when the shim disconnects: its `runtime` update
switches to `observation:"liveness_only"` with `shim_missing:true`, and a
same-H shim reconnect returns it to `observation:"full"` with
`shim_missing:false`. A bound harness discovered before its first shim
connection reports the same `liveness_only`/`shim_missing:true` combination
immediately, without a 120 s delay. The endpoint passes those members through
the snapshot unchanged; neither changes agent liveness. `liveness_only` is live
but degraded, and `doctor` refuses it so an operator sees a missing or broken
shim. The observer state file persists the bound harness identity together
with the `agent_started_at` value already sent to the endpoint, plus the
accepted descendant pid and start token for a supervisor-bound wrapper. When a
restarted observer rebinds the same PID and start token (from supervisor
discovery or a shim reconnect), it reuses that persisted start time, so a
same-H reattach during observer-down grace keeps a stable
`hello.agent_started_at` and is accepted, provided the persisted timestamp
matches the value the endpoint has already fixed for that identity. A legacy
state file with no persisted `started_at` does not invent a new bind time: the
observer omits `hello.agent_started_at` and `runtime.started_at`, keeps the
persisted start time unknown for later restarts, and the endpoint retains its
already-fixed `runtime.started_at` (or uses its own acceptance time when it has
not fixed one). A malformed persisted timestamp fails closed and refuses the
bind instead of being replaced. A different harness identity still binds with
its own start time, and a changed `agent_started_at` for an already verified
identity is still rejected in parent mode and for external supervision.

**Operator commands.**

```sh
# Run an observer in the foreground (supervised by systemd/launchd normally):
agentstatus adapter hermes attach --agent-id ID \
    --adapter-socket PATH --runtime-dir DIR \
    --shim-token-file PATH --harness-ref NAME \
    [--corroborate required|preferred|off] [--state-dir DIR]

# Render and install our own observer service definition:
agentstatus adapter hermes install-observer --agent-id ID --service-name NAME \
    --runtime-dir DIR --adapter-socket PATH \
    --shim-token-file PATH --harness-ref NAME [--plan] [--force]

# Verify the running observer and endpoint snapshot:
agentstatus adapter hermes doctor --agent-id ID [--json]

# Migrate from parent mode (idempotent; --plan writes nothing):
agentstatus adapter hermes migrate --agent-id ID [--plan] [--start-observer]
```

**Upgrade from parent mode to attach mode.** The shim supports both modes and
gives the parent-mode environment variables precedence, so upgrading the shim
does not disturb a running parent-mode deployment.

1. Upgrade the endpoint first. An older endpoint rejects the additive
   attach-mode members and an observer cannot connect to it.
2. Upgrade the installed shim in place (`install-shim` or a shim refresh) and
   write `observer-shim.json`. While the parent environment is still present
   the shim keeps using parent mode.
3. Run `migrate --agent-id ID --plan` and then without `--plan` (or run
   `install-observer` directly). This installs our observer service definition
   but does not start it, and does not touch the harness definition.
4. Restore the harness's canonical service definition with the harness's own
   installer or normal restart path. We never edit or wrap that definition.
5. Start the observer (`migrate --start-observer`, or start our service), let
   the unwrapped harness/plugin reconnect through discovery, then run `doctor`.
   All checks must pass and the endpoint snapshot must show
   `supervision:"external"`, `observation:"full"` and the observer connected.

Rollback is to stop and remove our observer service definition and, if needed,
re-apply the parent-mode wrapper by hand; the shim upgrade itself needs no
revert because it still supports parent mode. The harness service definition
is never rewritten by `migrate` or `install-observer`. On Linux, user units
that must run without a login session also need `loginctl enable-linger`; check
that separately if the harness also runs as a user unit.

**Security and residual risk.** The observer socket, discovery record, state
file and per-install shim token are owner-only. The 256-bit `shim_token`
authenticates the shim to the observer only and is never sent to the endpoint;
the endpoint verifies the bound harness identity independently with the OS
start-token check before accepting lifecycle transitions. The observer control
socket and the snapshot's `observation`/`shim_missing` fields are informational
and never set or preserve liveness. Same-user residual risks (reading the
discovery record, killing the observer, moving into a user-delegated harness
cgroup, or spoofing a copied interpreter under `preferred` corroboration) are
documented in section 2.7 of the
[M8 attach design](design/M8-attach-design.md) and the same-user section of
[`docs/threat-model.md`](threat-model.md). On Windows the loopback listener is
127.0.0.1-only and the transport token rotates at every observer start.

**Windows attach listener and shim transport.** On Windows the listener binds
`127.0.0.1:0` and publishes a discovery record with
`"transport":"tcp"`, `"address":"127.0.0.1:<port>"`, and `"token_file"` pointing
at the per-run 256-bit `event.token` in
`%LOCALAPPDATA%\agentstatus\agents\<agent-id>\event.token`. The token file is
created atomically with the protected owner-only DACL helper and verified
before the listener is published; the discovery record and observer state are
written atomically with owner-only protection as well. The observer takes its
single-instance lock with `LockFileEx` on `observer.lock`.

The Windows shim reads the discovery record, re-reads it on every reconnect,
and connects with `socket.create_connection`. It presents the transport token
from `token_file` as the first newline-terminated line (the same convention as
the Windows adapter socket and the parent-mode events TCP transport), then a
`shim_pid` preliminary PID line, and then the normal `shim_hello` carrying
`shim_token` (and the optional `transport_token` copy). The observer verifies
the transport token in constant time, captures T0 immediately after the
preliminary PID line and before reading any `shim_hello` bytes, validates
`shim_hello` and `shim_token` identically to Unix, and confirms T1 afterward.
Discovery records must carry a numeric IPv4 loopback address; Unix shims
accept only `unix` records and Windows shims accept only `tcp` records. The
Windows attach shim never uses `AF_UNIX`; the existing parent-mode
`AGENTSTATUS_HERMES_EVENTS` path is unchanged.

Peer identity on Windows resolves the connecting process with
`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` by matching the accepted
connection's client and server endpoints to the owning PID, requires that PID
to equal the PID claimed in `shim_hello`, and verifies the process belongs to
the current user SID. If the lookup is unavailable or ambiguous the connection
fails closed. `--identity-source token` explicitly skips the TCP owner lookup;
the resulting binding is reported to the endpoint with
`identity_source:"token"` and always requires supervisor corroboration (even if
`--corroborate preferred` or `off` was requested). Windows corroboration uses
`--harness-image` (a case-insensitive path glob matched against the process
image from `QueryFullProcessImageNameW`) and defaults to `--corroborate
preferred`. Start tokens use the existing `GetProcessTimes` creation FILETIME
read twice (`T0 == T1`) around the shim handshake; dead or exited processes are
rejected, and a handle-based `WaitForSingleObject` watcher observes exit
promptly with the 1 s poll loop as fallback.

**Windows scheduled task.** `install-observer` renders Task Scheduler XML for
task `\<service-name>\observer-<agent-id>` at
`%LOCALAPPDATA%\agentstatus\agents\<agent-id>\observer-task.xml` (or under an
explicit `--state-dir`) and registers it with
`schtasks /Create /TN <task> /XML <path>` (`/F` only with `--force`), then runs
`schtasks /Run /TN <task>` when starting. The XML runs the current user's
GUI-subsystem `agentstatus.exe` directly with no wrapper script, uses a logon
trigger with a one-minute repetition, `MultipleInstancesPolicy=IgnoreNew`,
`RestartOnFailure` (interval one minute, count 999),
`ExecutionTimeLimit=PT0S`, and keeps battery-start/stop restrictions off.
The task principal and logon trigger user come from the current process token
SID (failing closed if unavailable); the logon trigger emits base trigger
elements (`Enabled`, `Repetition`) before its extension `UserId`, and task
path collision checks are canonical and case-insensitive. A `--harness-ref`
on Windows may be a Task Scheduler path.
`--plan` prints the XML path, XML content, and commands without writing or
running anything. Windows system scope (`--scope system` or `--system`) writes
nothing and only prints the XML and the exact `schtasks` commands. A
`schtasks` failure aborts installation with the task name and command error.

Windows path defaults: plugin configuration (`observer-shim.json`) is written
beside the installed shim, discovered from `$HERMES_HOME\plugins\agentstatus`,
`%LOCALAPPDATA%\hermes\plugins\agentstatus`,
`%LOCALAPPDATA%\Programs\hermes\plugins\agentstatus`, and the user profile
Hermes plugin directories; the default observer binary path is
`%LOCALAPPDATA%\Programs\agentstatus\agentstatus.exe`, the default state root
is `%LOCALAPPDATA%\agentstatus`, and the default runtime directory is
`%LOCALAPPDATA%\agentstatus\runtime`. `doctor` verifies the Windows TCP
discovery record and owner-only event token file, the lock, bound identity and
corroboration (token source always requires corroboration), the endpoint
snapshot (`identity_source` may be `peer_cred` or `token` on Windows, must
match the configured source, and token requires `identity_corroborated:true`),
and that the observer scheduled task exists via `schtasks /Query /TN <task>`.
Migration verifies owner-only Windows DACLs on existing token-bearing targets
before any write and rejects insecure existing targets without modifying any
target. The shim's
single-discovery-record fallback still does not read `observer-shim.json`.

**Supervisor corroboration defaults.** `attach`, `install-observer`, and
`migrate` default to `--corroborate required` on Unix. `--harness-ref NAME`
names the harness systemd unit or launchd label. In `required` mode a shim
identity that cannot be corroborated against that supervisor reference is
rejected with `shim_reject` reason `identity`, and unreadable supervisor state
counts as not corroborated. `--corroborate preferred` binds the shim with
`identity_corroborated:false` in the adapter hello; `--corroborate off` skips
the supervisor lookup entirely. The effective flags are stored in
`<state>/agents/<agent-id>/observer.conf.json` (mode 0600) next to the
discovery record. On Linux the observer resolves the supervisor PID with
`systemctl [--user] show -p MainPID --value UNIT` and otherwise checks that
`/proc/<pid>/cgroup` belongs to the unit. The cgroup fallback validates the
manager hierarchy for the selected scope: a user-scope lookup requires
`/user.slice/user-<uid>.slice/...` for the observer's uid, and a system-scope
lookup requires `/system.slice/...`. `--supervisor-scope` accepts `user`,
`system`, or empty (auto); any other value is rejected rather than silently
treated as auto. On macOS it parses `launchctl list LABEL` and accepts the job
PID or a descendant up to 16 parent-PID hops; output must identify one
unambiguous matching label and PID.

**Install the observer service (`install-observer`):**

```sh
agentstatus adapter hermes install-observer \
    --agent-id agent-build --service-name agentstatus \
    --runtime-dir /tmp/agentstatus-$(id -u) \
    --adapter-socket /path/to/agents/agent-build/adapter.sock \
    --shim-token-file /path/to/agent-build/shim-token \
    --harness-ref hermes.service \
    [--corroborate required|preferred|off] [--plan] [--force] \
    [--scope user|system]
```

- `--plan` prints the target file plus the commands it would run and writes
  nothing. Installation is idempotent; an existing different definition is
  left untouched and refused unless `--force` is given.
- macOS writes `~/Library/LaunchAgents/<service>.observer.<agent-id>.plist`
  with `RunAtLoad`, `KeepAlive` as a dict with `SuccessfulExit=false`
  (restart only after a non-zero exit, so a clean exit 0 when another
  observer holds the lock does not loop), `ThrottleInterval=5` and
  `ProcessType=Background`, logs under `~/Library/Logs/<service>/`, and runs
  `launchctl bootstrap gui/$UID <plist>`.
- Linux user scope writes
  `~/.config/systemd/user/<service>-observer@<agent-id>.service` with
  `Restart=always`, `RestartSec=2`, `After=<harness-ref>` and
  `WantedBy=default.target`, then runs `systemctl --user daemon-reload` and
  `systemctl --user enable --now <unit>`. System scope
  (`--scope system` or `--system`) writes nothing and prints the exact `sudo`
  commands for the operator to run instead. The unit never depends on or
  wraps the harness unit.

**Verify (`doctor`):**

```sh
agentstatus adapter hermes doctor --agent-id agent-build \
    [--runtime-dir DIR] [--state-dir DIR] [--json]
```

`doctor` prints every check (`PASS`/`FAIL` with a reason) and exits non-zero
unless all pass: the observer holds its per-agent lock (process alive), the
discovery record and event socket have the required owner-only modes and
ownership, the observer state has a bound identity whose PID is alive and whose
current process start token still matches the persisted token, the bound PID
corroborates against the supervisor when the stored mode is `required`, the
endpoint reports a current peer-credential binding, and the endpoint status
snapshot reports both `supervision:"external"` and `observation:"full"` (with
the observer and shim connected, and explicit `identity_source:"peer_cred"`).
An unreachable endpoint status socket, missing identity or connection fields,
connection error such as permission denial, stale identity, disconnected
observer, or degraded observation fails the check; it is never skipped. On
Unix when socket token auth is disabled the local status socket serves the
non-sensitive snapshot (`sensitive` cleared) to same-user peers, including
roster-backed endpoints, so this check works there; cross-user peers are still
refused. On Windows the socket token credential and the roster-backed status
snapshot refusal remain unchanged. These
are the migration acceptance criteria, so `doctor` is suitable as the
post-migration gate. `--json` prints one report object with `pass` and a
`checks` array.

**Migrate from parent mode (`migrate`):**

```sh
agentstatus adapter hermes migrate --agent-id agent-build \
    [--plan] [--start-observer]
```

`migrate` is idempotent and never touches the harness definition. It writes
or refreshes `observer-shim.json` with `agent_id`, `observer_rendezvous`
(the state directory root) and the 256-bit `shim_token` beside the installed
shim, ensures the owner-only shim token file, and installs the observer
service definition without starting it unless `--start-observer` is given.
Optional flags (`--plugin-dir`, `--state-dir`, `--runtime-dir`,
`--adapter-socket`, `--shim-token-file`, `--harness-ref`, `--service-name`,
`--corroborate`, `--scope`, `--supervisor-scope`, `--service-user`) override
the defaults or values read back from `observer.conf.json`. The persisted
harness `supervisor_scope` is preserved in the rendered observer configuration
and is independent of the observer installation `--scope`. The plugin config is looked up under
`$HERMES_HOME/plugins/agentstatus` and then `~/.hermes/plugins/agentstatus`.
On Linux `--harness-ref` defaults to the fully qualified `hermes.service`.
Before any write, migration preflights the complete configuration and every
target: invalid service names, scopes, users, or harness references are
rejected with nothing written, an existing conflicting observer service
definition or plugin configuration is refused (never overwritten), and a
service name that collides with the harness reference is rejected.
`--plan` lists steps and target files, redacts the shim token in printed
plugin JSON (existing tokens are never printed), lists start commands only
when `--start-observer` is given, and writes nothing. Repeating
`--start-observer` reconciles actual supervisor state: activation is retried
when the definition exists but activation previously failed, and an already
loaded macOS job is not bootstrapped again. After migration it prints the
operator instruction to restore the harness's canonical definition through the
harness's own installer or normal restart path, then runs `doctor`, which must
report full observation with an external supervisor.

**Caveats.** Unix uses the event socket path described above; Windows uses
loopback TCP plus the per-run token. The shim's single-discovery-record fallback does not read
`observer-shim.json`: it stays idle unless `AGENTSTATUS_HERMES_SHIM_TOKEN` is
set to the 64-hex per-install shim token, so the plugin configuration file
(or that environment variable) is required when no agent id is configured.
The shim token file and `observer-shim.json` must be owner-only (0600); the
observer refuses group/world-accessible tokens and records. If the harness
installer rewrites its own definition, our observer service is unaffected;
do not add drop-ins, wrappers, or dependencies to the harness unit. A
disconnected shim while the harness stays bound reports `liveness_only` and
`shim_missing:true`, never `gone`; reconnects the same H without a new adapter
`hello` and restores `full`/`shim_missing:false`. Parent mode remains available
for one minor release with a deprecation note from `doctor`; remove it in the
next major release.

See [`adapters/hermes/README.md`](../adapters/hermes/README.md) for the
install, configuration and limit summary.

## 11. Compatibility

The adapter socket protocol, the version-1 status snapshot schema and the
version-1 shim event schema are frozen at version 1 (M6 part 1). The frozen
contract is [`schema-v1.md`](schema-v1.md); this guide's generated part 4
tables and `agentstatus adapter-check` reflect the same protocol.

Within version 1 the only permitted change is the addition of an optional
member; removing or renaming a member, changing its type, range, format, level
or meaning, or adding a required member requires a new schema version. The
endpoint rejects unknown members and unknown or undeclared signals, so an
adapter must not send a new optional member until the endpoint version it
talks to accepts it: upgrade endpoints before adapters. A newer endpoint
rejects an old adapter only if the adapter sends a member that version 1 does
not define; removing support for a member requires a new schema version.
Consumers of the status snapshot must ignore unknown optional members and may
omit optional members they do not use. Changes are announced in the release
notes and reflected in this guide, `docs/schema-v1.md` and `agentstatus
adapter-check`; run `adapter-check --strict` after upgrading the binary or the
adapter.

The public Go packages `roster` and `rosterauth` implement the frozen version
1 roster and request authentication wire format in
[`roster-spec.md`](roster-spec.md) and are part of the version 1 surface.
