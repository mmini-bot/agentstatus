# Hermes Agent reference adapter

This directory contains the reference adapter for Hermes Agent: a Go sidecar
(`agentstatus adapter hermes`) and a thin standard-library Python plugin shim
that follows the verified plugin surface in [`SURFACE.md`](SURFACE.md).

Facts pinned in `SURFACE.md`:

- Hermes Agent 1.0.6 by Nous Research, MIT licensed (Copyright (c) 2025 Nous
  Research); plugin SDK API version `0.1.0-beta` is independent of the release
  version.
- Plugins are directories with a `plugin.yaml` manifest and a Python module
  using `hermes_sdk` (`Plugin`, `HookContext`, and the `session`, `tool`,
  `model`, `stream`, `subagent` hook targets).
- The adapter subscribes only to observer hooks. If a future Hermes release
  renames or drops one, the shim fails loudly at import time and the sidecar
  degrades to generic-wrapper process tracking instead of reporting wrong
  state.

## Install

1. Install Hermes Agent normally.
2. Install the verified plugin layout (`plugin.yaml` plus `__init__.py`):

   ```sh
   # writes plugin.yaml and __init__.py without overwriting:
   agentstatus adapter hermes install-shim --dir /path/to/plugins/agentstatus
   # or manually:
   mkdir -p /path/to/plugins/agentstatus
   agentstatus adapter hermes print-shim > /path/to/plugins/agentstatus/__init__.py
   ```

   `install-shim` refuses to overwrite existing files and never edits Hermes
   configuration. The manifest carries identity metadata only and no
   unverified entrypoint or module fields. Follow Hermes Agent's plugin
   mechanism to enable the installed directory.
3. Start Hermes through the sidecar:

   ```sh
   agentstatus adapter hermes --agent-id agent-build \
       --adapter-socket /abs/run/agents/agent-build/adapter.sock \
       [--operator NAME] [--tool-hang-after 30m] [--shim-wait 10s] \
       -- hermes [args...]
   ```

   Or register dynamically with a supervisor:

   ```sh
   agentstatus adapter hermes --agent-id agent-build --register \
       --supervisor-socket /abs/run/control.sock -- hermes [args...]
   ```

   The registration uses harness kind `hermes-agent` and sends the capped
   `--tool-hang-after` threshold to the supervisor. With `--adapter-socket`
   the endpoint is preconfigured, so passing `--tool-hang-after` explicitly
   is rejected; configure `tool_hang_after` on that endpoint instead.
4. Optionally set the static operator name with `--operator NAME`, and use
   per-harness thresholds in the supervisor registration (`stale`, `lost`,
   `hang_after`, `tool_hang_after`). The sidecar caps `--tool-hang-after` at
   2 hours.

When run by `agentstatus adapter-check`, the sidecar accepts the endpoint
socket from `AGENTSTATUS_ADAPTER_SOCKET` if neither `--adapter-socket` nor
`--register` is given.

## How it works

The sidecar is the parent of the harness. It creates a private 0600 Unix
socket, exports its path as `AGENTSTATUS_HERMES_EVENTS`, and tracks the child
PID, start time and exit status with the generic wrapper helpers. On Windows
the sidecar also writes a random token to the sibling `<socket>.token` file,
and the shim presents that token as the first newline-terminated line of the
event connection before any event (see the main README Windows runtime notes). The shim
writes version-1 line-delimited JSON events (`shim_hello`, `session_start`,
`turn_start`, `llm_start`, `llm_end`, `tool_start`, `tool_end`, `turn_end`,
`session_end`) carrying only event names, tool/model names, harness/shim
versions, hashed 16-hex session ids, completion status and counters.
`tool_end` carries an optional `blocked: true` member for a blocked proposal
that never started; it is never counted as a running invocation. The sidecar re-validates
every line, caps strings at 64 bytes, drops unknown events and extra fields,
and maps state to adapter protocol messages:

- `hello` once the shim connects (signals `heartbeat`, `process`, `progress`,
  `runtime`, and `operator` if configured) or after `--shim-wait` without the
  shim (signals `heartbeat`, `process`, `runtime`);
- `heartbeat` every 5 seconds while the child is alive and prioritized ahead
  of runtime updates so model churn cannot delay it, `busy` while any turn is
  open, otherwise `idle`;
- `progress` on phase/step changes at most once per second: `thinking`,
  `tool:<name>` (name sanitised to `[a-z0-9_.-]{1,48}`, otherwise `tool`), or
  `idle`, with `step` as completed tool calls in the current turn;
- `runtime` after `hello` and on model/version changes;
- `operator` once per endpoint connection if `--operator` is given.

Gateway mode keeps a turn per hashed session, reports `busy` if any turn is
open, and describes the most recently started open turn in `progress`.

## Limits and failure behaviour

- `summary` and `work_items` are never sent in M5.
- `--tool-hang-after` defaults to 30 minutes and is capped at 2 hours.
- Shim event strings are capped at 64 bytes; tool names at 48 characters.
- Progress is sent at most once per second.
- More than 200 shim events per second are throttled by sampling while keeping
  the latest event; malformed lines are dropped and counted.
- Rejections log field paths once per (path, reason) per minute without
  content; a rejected `progress.phase` falls back to `tool`; rejected values
  are not resent.
- Endpoint reconnects use fresh `hello` messages with backoff from 1 s
  doubling to 30 s.
- A late shim connection after a fallback `hello` triggers an immediate fresh
  `hello` with the full signal set (one brief `unobserved` blip).
- After a shim disconnect, process-level signals continue, progress stops,
  and the state moves to `idle` after 30 seconds.
- Harness exit sends a final `runtime` with `exit_code` or `signal`, closes
  the endpoint socket, and exits with the child status or `128+signal`.
- Privacy: prompts, messages, tool arguments and results, file paths and
  session content are never forwarded or logged. Session ids must be 16-hex
  hashes; model and version fields must match their identifier formats;
  invalid events are counted as malformed and never retained or transmitted.
- The shim binds only observer hooks (including `tool.observe_call` to defer
  completion for a proposed tool) and completes non-streaming and streaming
  turns after a quiet period with no active work.
- Socket sends are nonblocking and drop events under backpressure without
  blocking the harness or replaying queued events, preserving line framing.

## Testing

The simulator package is `internal/adapters/hermes/hermessim` and the recorded
fixtures are in `testdata/hermes/`. The Go suite runs all simulator scenarios,
the strict `adapter-check` contract test with a leaky fixture shim, and the
Python shim unit tests when `python3` is available. To run the shim tests
directly:

```sh
cd adapters/hermes/shim
python3 -I -m unittest -v
```

An optional real-harness smoke test is behind the `harness_hermes` build tag
and requires `hermes` on PATH:

```sh
go test -tags harness_hermes ./internal/adapters/hermes -run TestRealHermesSmoke
```
