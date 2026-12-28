# Hermes Agent plugin surface (verified)

Scope of this note: the facts an adapter author needs, verified against a
specific checkout rather than from memory, as design 3.1.3 (step S8.0) requires.

## Target

- Project: Hermes Agent (Nous Research), an open-source agent harness.
- Licence: MIT, Copyright (c) 2025 Nous Research (LICENSE at the checkout root).
- Version verified: 1.0.6 (pyproject.toml `version`), plus the in-checkout
  plugin SDK at that release.
- Plugin API version: `hermes_sdk.API_VERSION` is `0.1.0-beta` and is
  independent of the release version.

## Plugin mechanism

A plugin is a directory with a `plugin.yaml` manifest and an `__init__.py`
module. New plugins use the Python SDK (`hermes_sdk`):

```python
from hermes_sdk import Plugin, HookContext
from hermes_sdk import model, session, tool, stream, subagent

plugin = Plugin()

@plugin.on(session.started)
def on_started(ctx: HookContext, event) -> None:
    ...
```

The legacy native API `register(ctx)` with `ctx.register_*` still loads but is
deprecated for new plugins. The SDK reference and a step-by-step guide ship in
the checkout under `apps/docs/content/en/developer-guide/plugins/`
(`sdk-guide.md`, `sdk/`).

## Hooks the adapter uses

Event names are the strings the SDK passes to the host; the `hermes_sdk.hooks`
module maps each typed target to its wire name (second column).

| SDK target | Wire event name | Fires when |
|---|---|---|
| `session.started` | `on_session_start` | during the first turn of a new session |
| `session.close` | `on_session_finalize` | the whole conversation is torn down |
| `session.reset` | `on_session_reset` | a chat switches to a new session |
| `tool.started` | `on_tool_start` | immediately before a tool runs (after approvals) |
| `tool.observe_call` | `pre_tool_call` | a tool call is proposed (observe only) |
| `tool.finished` | `post_tool_call` | after a tool call returns, fails or is blocked |
| `model.request.started` | `pre_api_request` | before each provider attempt in the main turn |
| `model.request.finished` | `post_api_request` | after a provider response is received |
| `model.output` | `transform_llm_output` | once per turn with the final reply (transform) |
| `stream.started` | `on_stream_start` | a streamed response begins |
| `stream.ended` | `on_stream_end` | a streamed response finishes or fails |
| `subagent.started` | `subagent_start` | a child agent is built and about to run |
| `subagent.stopped` | `subagent_stop` | a child agent finishes |

Notes on handler shapes:

- Observers (`on_session_start`, `on_session_finalize`, `on_tool_start`,
  `post_tool_call`, `pre_api_request`, `post_api_request`,
  `on_stream_start`, `on_stream_end`, `subagent_start`, `subagent_stop`) return
  `None`.
- Transform hooks (`transform_llm_output`, `transform_tool_result`,
  `transform_terminal_output`, `pre_tool_call` decisions) can change or veto
  behaviour. An adapter must only observe: it subscribes to the observer hooks
  and never to the transform ones.
- Hook handlers receive `(ctx: HookContext, event)` and must return quickly;
  slow handlers block the host's turn.

## What this supports for the status protocol

Mapping used by the reference adapter (state is derived from the events):

| Adapter message | Source events |
|---|---|
| heartbeat `busy` / `idle` | `on_session_start`, `pre_api_request`, `on_tool_start`, `subagent_start` mark busy; `post_api_request` / `on_stream_end` / `post_tool_call` with no active tool, model request, stream or proposed tool and after a quiet period mark idle |
| progress phase and step | `on_tool_start` / `post_tool_call` (phase is the tool category, step counts tool calls within the turn); `pre_api_request` counts model attempts |
| runtime (harness version, model) | session start event metadata |
| summary / work_items / operator | not sent by the reference adapter (no content forwarding; design 3.2) |

A blocked `post_tool_call` proposal emits `tool_end` with the optional
`blocked: true` member. It never counts as a started tool and never consumes a
running invocation, even a parallel one with the same tool name.

Privacy: the shim forwards only event names, tool names and counters. It must
never forward prompts, messages, tool arguments or results, file paths, or
session content. Session ids are hashed before use as identifiers.

## Verification status

- Checked in this repository's reference run against Hermes Agent 1.0.6.
- If a future release renames a hook or drops one of the observer hooks above,
  the shim's import-time check fails loudly and the adapter reports `degraded`
  rather than silently reporting wrong state.
