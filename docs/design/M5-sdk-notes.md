# M5 S0: vendored MCP SDK capability check

This note records the findings from exercising the vendored MCP SDK
(`github.com/modelcontextprotocol/go-sdk/mcp`) as required by design section
2.4.4 and slice S0. The pinning tests are in
`internal/mcpserver/sdk_pinning_test.go`; they use the SDK directly and fail if
a vendor update changes any behavior relied on here.

## Summary of findings

### Subscribe and unsubscribe handlers, and capability advertisement

- `ServerOptions.SubscribeHandler` and `ServerOptions.UnsubscribeHandler` are
  both required. `mcp.NewServer` panics if only one is set. Without either
  handler, `resources/subscribe` and `resources/unsubscribe` fail with JSON-RPC
  method not found (`-32601`).
- When both handlers are set and at least one resource exists, the SDK sets
  `capabilities.resources.subscribe = true` during `initialize`. The SDK's
  default inference also sets `capabilities.resources.listChanged = true` and
  `capabilities.tools.listChanged = true`. Passing an explicit
  `ServerOptions.Capabilities` with `Resources: &ResourceCapabilities{Subscribe:
  true, ListChanged: false}` and `Tools: &ToolCapabilities{}` preserves
  `listChanged: false` and is what the endpoint uses to match the design's
  capability shape.
- The SDK keeps its own `resourceSubscriptions` map from URI to sessions. It
  updates the map only after the subscribe/unsubscribe handler returns nil.
  `disconnect` removes a session from every subscription registry when the
  session ends.
- `UnsubscribeHandler` is called even when the session is not currently
  subscribed; the SDK treats unsubscribe as idempotent.

### `ResourceUpdated` fan-out and `_meta`

- `Server.ResourceUpdated(ctx, params)` broadcasts
  `notifications/resources/updated` to every session the SDK map says is
  subscribed to `params.URI`. For legacy protocol sessions it calls
  `notifySessions`, which starts one goroutine per session, each with
  `context.Background()` plus a hard-coded 10 second `notifyTimeout`, and then
  waits for all of them (`wg.Wait`). `ResourceUpdated` itself always returns
  nil; per-session write errors are logged as warnings.
- Legacy sessions receive the notification on their shared session channel
  (on Streamable HTTP, the standalone GET SSE stream because the notification
  context is detached from any request).
- `ResourceUpdatedNotificationParams` embeds `Meta` with JSON tag
  `"_meta,omitempty"`. For legacy sessions the SDK sends the params object
  unchanged, so a custom `_meta` marker reaches the client exactly as supplied.
  The SDK only injects `_meta` subscription ids for the newer
  `subscriptions/listen` protocol streams.
- The SDK has a sending middleware hook, `Server.AddSendingMiddleware`. It
  wraps `Server.sendingMethodHandler_`, so it observes both requests and
  notifications sent by the server, including every per-session send made by
  `notifySessions`. Middleware can return before calling `next` to suppress a
  send. The middleware receives `req.GetSession()` and `req.GetParams()`.

### Per-session send primitive

- The SDK does expose `ServerSession.NotifyResourceUpdated(ctx, params)`.
  However, its implementation starts with `if ss.negotiatedLegacyProtocol() {
  return nil }`. It only sends on `subscriptions/listen` streams from protocol
  version `2026-07-28` or later. For legacy sessions it is a silent no-op and
  does not even invoke sending middleware.
- Legacy `resources/subscribe` and `resources/unsubscribe` are removed in the
  new `2026-07-28` protocol. In addition, the stateful `StreamableHTTPHandler`
  required for sessions, GET SSE streams and DELETE refuses `2026-07-28` and
  later requests; `StreamableServerTransport.SupportsProtocolVersion` returns
  true for modern versions only when `Stateless` is true, and a stateless
  handler rejects GET and DELETE.
- Consequently the per-session send primitive cannot be used for the
  subscription protocol this milestone implements. The endpoint restricts its
  server to the legacy protocol versions advertised by the SDK, so both
  Streamable HTTP and stdio clients use legacy `initialize` and
  `resources/subscribe`. The default SDK client tries `server/discover` first
  and falls back to the legacy handshake when the server advertises only
  legacy versions.

### Session close signal

- `ServerSession.Wait()` blocks until the logical JSON-RPC connection closes.
  It returns when the client closes the connection or sends DELETE, and when
  the server calls `ServerSession.Close()`. Closing the transport unblocks
  both `Wait()` and in-flight read handlers.
- The `onClose` callback used internally by the Streamable HTTP handler is not
  exposed through `ServerOptions` or `ServerSessionOptions`. The endpoint
  therefore captures `*ServerSession` values in receiving middleware and runs
  one `Wait()` goroutine per captured session to learn about disconnects.
- `Server.disconnect` removes the session from its subscription map and from
  all subscription registries when the connection ends.

### Buffering when no GET stream is open

- A stateful `StreamableServerTransport` always creates a logical standalone
  stream with id `""`, but that stream only gets an HTTP `ResponseWriter` when a
  GET request opens it. Until then `stream.done` is nil.
- With no GET stream open, a notification write returns
  `jsonrpc2.ErrRejected: write to closed stream` (the SDK logs a warning). No
  queue, slice or event store accumulates messages: there is no event store
  configured, and `deliverLocked` does not buffer failed writes. Opening a GET
  stream later replays nothing.
- The endpoint's sender still checks whether the session has an open GET stream
  and skips the send when none is open, avoiding SDK warnings and needless
  work. The client re-reads after reconnecting, so content-free hints are not
  lost.

### Slow consumers

- `notifySessions` is concurrent across sessions: a blocked write to one
  session does not prevent delivery to the other sessions, so healthy
  subscribers receive concurrently.
- `ResourceUpdated` waits (`wg.Wait`) for all session writes to complete. The
  10 second `notifyTimeout` is only a context deadline; `stream.deliverLocked`
  calls `writeEvent(s.w, ...)` and does not observe a context cancellation or
  deadline. A client that stops reading can block the response writer
  indefinitely, and `ServerSession.Close()` waits for in-flight connections to
  drain in the jsonrpc2 layer. The SDK has no built-in slow-consumer close.
- The endpoint therefore bounds standalone GET SSE writes with an HTTP write
  deadline (through a wrapping `ResponseWriter` using `http.ResponseController`)
  and runs each delivery with the configured send-block timeout; when the
  timeout expires it removes and closes the session as a slow consumer.

### Stateless versus stateful HTTP

- The M4 handler used `StreamableHTTPOptions.Stateless: true`. Stateless mode
  assigns no session id, rejects GET with 405 and DELETE with 405, and creates
  an ephemeral session per POST; subscriptions cannot work in that mode.
- The endpoint switches to a stateful `StreamableHTTPHandler` with no event
  store. GET opens the standalone SSE stream and DELETE closes the session.
  `StreamableHTTPOptions.SessionTimeout` tracks POST activity only and does not
  count an open GET stream, so the endpoint implements its own idle timeout
  that pauses while a GET stream is open.

## Chosen delivery path

The endpoint uses the **broadcast plus sending-middleware fallback** from design
2.4.4, not the per-session primitive:

1. The notifier hands a delivery for one session (`sessionID`, optional
   closing marker) to the delivery manager.
2. A bounded worker pool sends each delivery by calling
   `Server.ResourceUpdated` for that one target session.
3. A `Server.AddSendingMiddleware` hook sees each
   `notifications/resources/updated` send, looks up the target entry for the
   session, verifies the expected `_meta` state (normal versus closed), and
   suppresses the notification for every other session. The target entry is
   removed as the notification is let through.
4. Because concurrent `Server.ResourceUpdated` calls are safe and each call
   fans out concurrently inside the SDK, one blocked/slow session does not
   delay broadcasts for other sessions. There is no global broadcast lock that
   a slow consumer can hold. Rounds for the same session are serialized by the
   per-session single-slot sender.
5. `NotifyUpdated(session, meta)` in `internal/mcpserver` is the single wrapper
   around this SDK coupling; no other package imports the SDK.
