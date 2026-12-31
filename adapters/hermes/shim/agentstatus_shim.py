"""AgentStatus Hermes Agent plugin shim.

Binds only the verified observer hooks of the Hermes SDK and forwards compact
lifecycle events over the sidecar's private Unix socket. Standard library only;
never forwards messages, prompts, tool arguments, results or paths.
"""
import errno
import hashlib
import json
import os
import socket
import sys
import threading
import time

try:
    from hermes_sdk import Plugin, HookContext
    from hermes_sdk import model, session, tool, stream, subagent
except Exception as exc:
    raise RuntimeError("agentstatus shim: hermes_sdk unavailable: %s" % (exc,))

_REQUIRED = (
    ("session.started", session, "started"),
    ("session.close", session, "close"),
    ("session.reset", session, "reset"),
    ("tool.started", tool, "started"),
    ("tool.observe_call", tool, "observe_call"),
    ("tool.finished", tool, "finished"),
    ("model.request.started", model, "request.started"),
    ("model.request.finished", model, "request.finished"),
    ("stream.started", stream, "started"),
    ("stream.ended", stream, "ended"),
    ("subagent.started", subagent, "started"),
    ("subagent.stopped", subagent, "stopped"),
)


def _check_surface():
    missing = []
    for name, obj, path in _REQUIRED:
        cur = obj
        ok = True
        for part in path.split("."):
            if not hasattr(cur, part):
                ok = False
                break
            cur = getattr(cur, part)
        if not ok:
            missing.append(name)
    if missing:
        raise RuntimeError(
            "agentstatus shim: unsupported Hermes hook surface; missing: "
            + ", ".join(missing)
        )


_check_surface()

_SHIM_VERSION = "0.1.0"
_QUIET_PERIOD = 0.25
_PROPOSED_GRACE = 1.0
_MAX_RETAINED_SESSIONS = 256
_SOCK = None
_SEND_LOCK = threading.Lock()
_LOCK = threading.RLock()
_OPEN_TURNS = set()
_ACTIVE_TOOLS = {}
_ACTIVE_MODELS = {}
_ACTIVE_STREAMS = {}
_PROPOSED = {}
_TURN_GEN = {}
_GEN_SEQ = 0
_TIMERS = {}
_SESSION_ORDER = {}
_MODE = "cli"
_VERSION = ""


def _version():
    for key in ("AGENTSTATUS_HERMES_VERSION", "HERMES_VERSION"):
        val = os.environ.get(key)
        if isinstance(val, str) and val:
            return val[:64]
    try:
        import importlib.metadata as md
        for dist in ("hermes-agent", "hermes"):
            try:
                return str(md.version(dist))[:64]
            except Exception:
                pass
    except Exception:
        pass
    return "unknown"


def _cap(value):
    if isinstance(value, str):
        return value[:64]
    return ""


def _get(obj, *names):
    if obj is None:
        return None
    if isinstance(obj, dict):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return None
    for name in names:
        if hasattr(obj, name):
            val = getattr(obj, name)
            if val is not None:
                return val
    return None


def _connect_nonblocking(path):
    s = None
    try:
        if sys.platform == "win32" and path.startswith("tcp://"):
            # CPython on Windows has no AF_UNIX; the sidecar listens on
            # loopback TCP and guards the connection with a token file.
            host, sep, port = path[len("tcp://"):].rpartition(":")
            if not sep or not port.isdigit():
                return None
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect((host, int(port)))
            tokpath = os.environ.get("AGENTSTATUS_HERMES_EVENTS_TOKEN", "")
            if not tokpath:
                s.close()
                return None
            with open(tokpath, "rb") as f:
                token = f.read().strip()
            if not token:
                s.close()
                return None
            s.sendall(token + b"\n")
            s.settimeout(None)
            s.setblocking(False)
            return s
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.setblocking(False)
        rc = s.connect_ex(path)
        if rc not in (0, errno.EISCONN):
            try:
                s.close()
            except Exception:
                pass
            return None
        return s
    except Exception:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
        return None


def _reset_socket():
    global _SOCK
    s = _SOCK
    _SOCK = None
    if s is not None:
        try:
            s.close()
        except Exception:
            pass


def _send(data):
    global _SOCK
    try:
        with _SEND_LOCK:
            if _SOCK is None:
                path = os.environ.get("AGENTSTATUS_HERMES_EVENTS", "")
                if not path:
                    return
                _SOCK = _connect_nonblocking(path)
                if _SOCK is None:
                    return
            try:
                n = _SOCK.send(data)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                _reset_socket()
                return
            if n <= 0:
                _reset_socket()
                return
            if n < len(data):
                # A partial JSON line cannot be resumed later without risking
                # framing corruption, so drop the rest and close the stream.
                _reset_socket()
    except Exception:
        _reset_socket()


def _emit(ev, **fields):
    try:
        payload = {
            "v": 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ev": ev,
        }
        for key, val in fields.items():
            if isinstance(val, str):
                val = _cap(val)
            payload[key] = val
        line = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        _send(line.encode("utf-8") + b"\n")
    except Exception:
        pass


def _sid(event, ctx):
    raw = _get(event, "session_id", "session", "chat_id")
    if raw is None:
        raw = _get(ctx, "session_id", "session")
    if not isinstance(raw, str):
        raw = _get(raw, "id")
    if not isinstance(raw, str) or not raw:
        return ""
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _tool_name(event, ctx):
    raw = _get(event, "tool_name", "tool", "name")
    if raw is None:
        raw = _get(ctx, "tool_name", "tool", "name")
    if not isinstance(raw, str):
        raw = _get(raw, "name")
    return _cap(raw) if isinstance(raw, str) else ""


def _model_name(event, ctx):
    raw = _get(event, "model", "model_name")
    if raw is None:
        raw = _get(ctx, "model", "model_name")
    return _cap(raw) if isinstance(raw, str) else ""


def _tool_ok(event):
    for key in ("ok", "success"):
        val = _get(event, key)
        if isinstance(val, bool) and not val:
            return False
    if _get(event, "error") or _get(event, "blocked"):
        return False
    status = _get(event, "status", "outcome")
    if isinstance(status, str) and status.lower() in ("error", "failed", "failure", "blocked"):
        return False
    return True


def _tool_blocked(event):
    if _get(event, "blocked"):
        return True
    status = _get(event, "status", "outcome")
    return isinstance(status, str) and status.lower() == "blocked"


def _detect_mode(event, ctx):
    val = _get(event, "mode", "harness_mode")
    if val is None:
        val = _get(ctx, "mode", "harness_mode")
    if isinstance(val, str) and val in ("cli", "gateway"):
        return val
    for obj in (event, ctx):
        for key in ("is_gateway", "gateway"):
            flag = _get(obj, key)
            if flag is True:
                return "gateway"
    env = os.environ.get("AGENTSTATUS_HERMES_MODE", "")
    return env if env in ("cli", "gateway") else "cli"


def _update_meta(event, ctx):
    global _MODE, _VERSION
    mode = _detect_mode(event, ctx)
    if mode != _MODE:
        _MODE = mode
        _emit("shim_hello", harness_version=_VERSION, shim_version=_SHIM_VERSION, mode=_MODE)
    hv = _get(event, "harness_version")
    if isinstance(hv, str) and hv:
        hv = _cap(hv)
        if hv != _VERSION:
            _VERSION = hv
            _emit("shim_hello", harness_version=_VERSION, shim_version=_SHIM_VERSION, mode=_MODE)


def _remember_session(sid):
    if sid in _SESSION_ORDER:
        return
    if len(_SESSION_ORDER) >= _MAX_RETAINED_SESSIONS:
        oldest = next(iter(_SESSION_ORDER))
        _SESSION_ORDER.pop(oldest, None)
        _OPEN_TURNS.discard(oldest)
        _ACTIVE_TOOLS.pop(oldest, None)
        _ACTIVE_MODELS.pop(oldest, None)
        _ACTIVE_STREAMS.pop(oldest, None)
        _PROPOSED.pop(oldest, None)
        _cancel_timer(oldest)
    _SESSION_ORDER[sid] = None


def _cancel_timer(sid):
    global _GEN_SEQ
    timer = _TIMERS.pop(sid, None)
    if timer is not None:
        try:
            timer.cancel()
        except Exception:
            pass
    _GEN_SEQ += 1
    _TURN_GEN[sid] = _GEN_SEQ


def _activity(sid):
    _cancel_timer(sid)


def _clear_session(sid):
    _cancel_timer(sid)
    _OPEN_TURNS.discard(sid)
    _SESSION_ORDER.pop(sid, None)
    _ACTIVE_TOOLS.pop(sid, None)
    _ACTIVE_MODELS.pop(sid, None)
    _ACTIVE_STREAMS.pop(sid, None)
    _PROPOSED.pop(sid, None)
    _TURN_GEN.pop(sid, None)


def _quiet(sid):
    return (
        _ACTIVE_TOOLS.get(sid, 0) == 0
        and _ACTIVE_MODELS.get(sid, 0) == 0
        and _ACTIVE_STREAMS.get(sid, 0) == 0
        and _PROPOSED.get(sid, 0) == 0
    )


def _schedule_completion(sid, delay=None):
    if delay is None:
        delay = _QUIET_PERIOD
    if sid not in _OPEN_TURNS:
        return
    global _GEN_SEQ
    _remember_session(sid)
    _GEN_SEQ += 1
    gen = _GEN_SEQ
    _TURN_GEN[sid] = gen
    old = _TIMERS.pop(sid, None)
    if old is not None:
        try:
            old.cancel()
        except Exception:
            pass
    timer = threading.Timer(delay, _complete_if_quiet, args=(sid, gen))
    timer.daemon = True
    _TIMERS[sid] = timer
    timer.start()


def _schedule_after_activity(sid):
    if not _quiet(sid):
        if sid in _OPEN_TURNS and _PROPOSED.get(sid, 0) > 0:
            _arm_proposal_timer(sid)
        return
    _schedule_completion(sid)


def _arm_proposal_timer(sid):
    if sid not in _OPEN_TURNS or _PROPOSED.get(sid, 0) <= 0:
        return
    gen = _TURN_GEN.get(sid, 0)
    old = _TIMERS.pop(sid, None)
    if old is not None:
        try:
            old.cancel()
        except Exception:
            pass
    timer = threading.Timer(_PROPOSED_GRACE, _complete_proposed, args=(sid, gen))
    timer.daemon = True
    _TIMERS[sid] = timer
    timer.start()


def _complete_if_quiet(sid, gen):
    emit = False
    with _LOCK:
        if _TURN_GEN.get(sid) != gen:
            return
        _TIMERS.pop(sid, None)
        if sid not in _OPEN_TURNS:
            return
        if not _quiet(sid):
            return
        _OPEN_TURNS.discard(sid)
        emit = True
    if emit:
        _emit("turn_end", session=sid)


def _complete_proposed(sid, gen):
    with _LOCK:
        if _TURN_GEN.get(sid) != gen:
            return
        if _PROPOSED.get(sid, 0) <= 0:
            return
        _PROPOSED[sid] = 0
        _TIMERS.pop(sid, None)
        if sid in _OPEN_TURNS and _quiet(sid):
            _schedule_completion(sid)


plugin = Plugin()


def _observe(target):
    def register(fn):
        # The plugin SDK validates the handler signature: exactly two positional
        # parameters (ctx, event) with no *args/**kwargs.
        def handler(ctx, event):
            try:
                fn(ctx, event)
            except Exception:
                pass
            return None
        plugin.on(target)(handler)
        return handler
    return register


@_observe(session.started)
def _on_session_started(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _remember_session(sid)
        _activity(sid)
        _OPEN_TURNS.discard(sid)
        _ACTIVE_TOOLS.pop(sid, None)
        _ACTIVE_MODELS.pop(sid, None)
        _ACTIVE_STREAMS.pop(sid, None)
        _PROPOSED.pop(sid, None)
        _update_meta(event, ctx)
        _emit("session_start", session=sid)


@_observe(session.close)
def _on_session_close(ctx, event):
    _emit_session_end(ctx, event)


@_observe(session.reset)
def _on_session_reset(ctx, event):
    _emit_session_end(ctx, event)


def _emit_session_end(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    turn_end = False
    with _LOCK:
        turn_end = sid in _OPEN_TURNS
        _clear_session(sid)
        if turn_end:
            _emit("turn_end", session=sid)
        _emit("session_end", session=sid)


@_observe(tool.observe_call)
def _on_tool_observe_call(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _activity(sid)
        if sid in _OPEN_TURNS:
            _PROPOSED[sid] = _PROPOSED.get(sid, 0) + 1
            _arm_proposal_timer(sid)


@_observe(tool.started)
def _on_tool_start(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _remember_session(sid)
        _activity(sid)
        if _PROPOSED.get(sid, 0) > 0:
            _PROPOSED[sid] -= 1
        _ACTIVE_TOOLS[sid] = _ACTIVE_TOOLS.get(sid, 0) + 1
        _emit("tool_start", session=sid, tool=_tool_name(event, ctx))
        _schedule_after_activity(sid)


@_observe(tool.finished)
def _on_tool_finished(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _activity(sid)
        if _tool_blocked(event):
            # A blocked proposal never started; consuming an active tool here
            # would end the turn while a parallel tool is still running.
            if _PROPOSED.get(sid, 0) > 0:
                _PROPOSED[sid] -= 1
            _emit(
                "tool_end",
                session=sid,
                tool=_tool_name(event, ctx),
                ok=_tool_ok(event),
                blocked=True,
            )
            _schedule_after_activity(sid)
            return
        elif _ACTIVE_TOOLS.get(sid, 0) > 0:
            _ACTIVE_TOOLS[sid] -= 1
        elif _PROPOSED.get(sid, 0) > 0:
            _PROPOSED[sid] -= 1
        _emit("tool_end", session=sid, tool=_tool_name(event, ctx), ok=_tool_ok(event))
        _schedule_after_activity(sid)


@_observe(model.request.started)
def _on_model_started(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _remember_session(sid)
        _activity(sid)
        _ACTIVE_MODELS[sid] = _ACTIVE_MODELS.get(sid, 0) + 1
        if sid not in _OPEN_TURNS:
            _OPEN_TURNS.add(sid)
            _emit("turn_start", session=sid)
        fields = {"session": sid}
        model_name = _model_name(event, ctx)
        if model_name:
            fields["model"] = model_name
        _emit("llm_start", **fields)
        _schedule_after_activity(sid)


@_observe(model.request.finished)
def _on_model_finished(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _activity(sid)
        if _ACTIVE_MODELS.get(sid, 0) > 0:
            _ACTIVE_MODELS[sid] -= 1
        fields = {"session": sid}
        model_name = _model_name(event, ctx)
        if model_name:
            fields["model"] = model_name
        _emit("llm_end", **fields)
        _schedule_after_activity(sid)


@_observe(stream.started)
def _on_stream_start(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _remember_session(sid)
        _activity(sid)
        _ACTIVE_STREAMS[sid] = _ACTIVE_STREAMS.get(sid, 0) + 1
        if sid not in _OPEN_TURNS:
            _OPEN_TURNS.add(sid)
            _emit("turn_start", session=sid)
        _schedule_after_activity(sid)


@_observe(stream.ended)
def _on_stream_end(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _activity(sid)
        if _ACTIVE_STREAMS.get(sid, 0) > 0:
            _ACTIVE_STREAMS[sid] -= 1
        _schedule_after_activity(sid)


@_observe(subagent.started)
def _on_subagent_start(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _remember_session(sid)
        _activity(sid)
        _ACTIVE_TOOLS[sid] = _ACTIVE_TOOLS.get(sid, 0) + 1
        _emit("tool_start", session=sid, tool="subagent")
        _schedule_after_activity(sid)


@_observe(subagent.stopped)
def _on_subagent_stop(ctx, event):
    sid = _sid(event, ctx)
    if not sid:
        return
    with _LOCK:
        _activity(sid)
        if _ACTIVE_TOOLS.get(sid, 0) > 0:
            _ACTIVE_TOOLS[sid] -= 1
        _emit("tool_end", session=sid, tool="subagent", ok=_tool_ok(event))
        _schedule_after_activity(sid)


_VERSION = _version()
_MODE = _detect_mode(None, None)
_emit("shim_hello", harness_version=_VERSION, shim_version=_SHIM_VERSION, mode=_MODE)
