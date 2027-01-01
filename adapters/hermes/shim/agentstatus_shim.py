"""AgentStatus Hermes Agent plugin shim.

Binds only the verified observer hooks of the Hermes SDK and forwards compact
lifecycle events over the sidecar's private Unix socket. Standard library only;
never forwards messages, prompts, tool arguments, results or paths.
"""
import errno
import collections
import hashlib
import ipaddress
import json
import logging
import os
import select
import socket
import stat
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


def _send_parent(data):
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


# ---- Attach mode (shim v1 over discovery) ---------------------------------

_ATTACH_LOCK = threading.Lock()
_ATTACH_COND = threading.Condition(_ATTACH_LOCK)
_ATTACH_QUEUE = collections.deque()
_ATTACH_DROPPED = 0
_ATTACH_QUEUE_MAX = 1024
_ATTACH_BACKOFF_MIN = 0.5
_ATTACH_BACKOFF_MAX = 10.0
_ATTACH_PING_INTERVAL = 5.0
_ATTACH_HELLO_TIMEOUT = 5.0
_ATTACH_THREAD = None
_ATTACH_STOP = threading.Event()
_ATTACH_PING_SEQ = 0
_ATTACH_CONFIG_PATH = ""
_ATTACH_STATE_ROOT = ""
_ATTACH_LOGGED = {}
_ATTACH_LOG_LOCK = threading.Lock()
_ATTACH_MAX_LINE = 64 * 1024
_ATTACH_HEX_DIGITS = set("0123456789abcdefABCDEF")


def _attach_valid_token(token):
    if not isinstance(token, str) or len(token) != 64:
        return False
    for ch in token:
        if ch not in _ATTACH_HEX_DIGITS:
            return False
    return True


def _attach_log(key, msg):
    try:
        now = time.monotonic()
        with _ATTACH_LOG_LOCK:
            last = _ATTACH_LOGGED.get(key, 0.0)
            if now - last < 60.0:
                return
            _ATTACH_LOGGED[key] = now
        logging.getLogger(__name__).warning("agentstatus shim: %s", msg)
    except Exception:
        pass


def _attach_config_path():
    if _ATTACH_CONFIG_PATH:
        return _ATTACH_CONFIG_PATH
    try:
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "observer-shim.json")
    except Exception:
        return "observer-shim.json"


def _attach_state_root():
    if _ATTACH_STATE_ROOT:
        return _ATTACH_STATE_ROOT
    return _attach_state_root_dynamic()


def _attach_state_root_dynamic():
    override = os.environ.get("AGENTSTATUS_STATE_DIR", "").strip()
    if override:
        return os.path.expanduser(override)
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            return os.path.join(local, "agentstatus")
    if sys.platform == "darwin":
        return os.path.join(os.path.expanduser("~"), "Library", "Application Support", "agentstatus")
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg:
        return os.path.join(xdg, "agentstatus")
    return os.path.join(os.path.expanduser("~"), ".local", "state", "agentstatus")


def _attach_owner_ok(st):
    if sys.platform == "win32":
        return True
    try:
        return st.st_uid == os.geteuid()
    except Exception:
        return False


def _attach_read_private_file(path, owner_only=True):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("not a regular file")
    if not _attach_owner_ok(st):
        raise ValueError("foreign owner")
    mode = stat.S_IMODE(st.st_mode)
    if sys.platform != "win32":
        if mode & 0o022:
            raise ValueError("group/world writable")
        if owner_only and mode & 0o077:
            raise ValueError("not owner-only")
    with open(path, "rb") as fh:
        return fh.read()


def _attach_read_config(path):
    data = _attach_read_private_file(path, owner_only=True)
    obj = json.loads(data.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("config is not an object")
    protocol = obj.get("protocol", "shim-v1")
    if protocol not in ("shim-v1", "shim_v1", "v1", 1):
        raise ValueError("unsupported protocol")
    agent_id = obj.get("agent_id")
    token = obj.get("shim_token")
    if not isinstance(agent_id, str) or not agent_id:
        raise ValueError("missing agent_id")
    if not isinstance(token, str) or not token:
        raise ValueError("missing shim_token")
    if not _attach_valid_token(token):
        raise ValueError("shim_token must be 64 hex characters")
    rendezvous = obj.get("observer_rendezvous", "")
    if rendezvous is None:
        rendezvous = ""
    if not isinstance(rendezvous, str):
        raise ValueError("invalid observer_rendezvous")
    return {
        "protocol": protocol,
        "agent_id": agent_id,
        "observer_rendezvous": rendezvous,
        "shim_token": token,
    }


def _attach_check_socket(address):
    if not isinstance(address, str) or not address:
        raise ValueError("missing socket address")
    st = os.lstat(address)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
        raise ValueError("address is not a socket")
    if not _attach_owner_ok(st):
        raise ValueError("socket foreign owner")
    if sys.platform != "win32" and stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError("socket accessible by group or others")
    parent = os.path.dirname(address)
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise ValueError("socket parent is not a directory")
    if not _attach_owner_ok(pst):
        raise ValueError("socket parent foreign owner")
    if sys.platform != "win32" and stat.S_IMODE(pst.st_mode) != 0o700:
        raise ValueError("socket parent mode is not 0700")
    return True


def _attach_check_tcp_address(address):
    if not isinstance(address, str) or not address:
        raise ValueError("missing tcp address")
    host, sep, port = address.rpartition(":")
    if not sep or not port.isdigit():
        raise ValueError("invalid tcp address")
    if host.startswith("[") and host.endswith("]"):
        raise ValueError("tcp address is not loopback")
    try:
        ip = ipaddress.IPv4Address(host)
    except Exception:
        raise ValueError("tcp address is not a numeric IPv4 loopback address")
    if str(ip) != host or not ip.is_loopback:
        raise ValueError("tcp address is not a numeric IPv4 loopback address")
    port_num = int(port)
    if port_num <= 0 or port_num > 65535:
        raise ValueError("invalid tcp port")
    return host, port_num


def _attach_read_transport_token(token_file):
    if not isinstance(token_file, str) or not token_file:
        raise ValueError("missing token_file")
    data = _attach_read_private_file(token_file, owner_only=True)
    token = data.decode("ascii", "replace").strip()
    if not _attach_valid_token(token):
        raise ValueError("invalid transport token")
    return token


def _attach_read_record(path, expected_agent=None):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("record is not a regular file")
    if not _attach_owner_ok(st):
        raise ValueError("record foreign owner")
    if sys.platform != "win32":
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o022:
            raise ValueError("record group/world writable")
        if mode & 0o077:
            raise ValueError("record not owner-only")
    pst = os.lstat(os.path.dirname(path))
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise ValueError("record parent is not a directory")
    if not _attach_owner_ok(pst):
        raise ValueError("record parent foreign owner")
    if sys.platform != "win32":
        pmode = stat.S_IMODE(pst.st_mode)
        if pmode & 0o022:
            raise ValueError("record parent group/world writable")
        if pmode & 0o077:
            raise ValueError("record parent not owner-only")
    data = _attach_read_private_file(path, owner_only=True)
    obj = json.loads(data.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("record is not an object")
    if obj.get("v") != 1:
        raise ValueError("unsupported record version")
    agent_id = obj.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id:
        raise ValueError("missing record agent_id")
    if expected_agent is not None and agent_id != expected_agent:
        raise ValueError("record agent_id mismatch")
    transport = obj.get("transport")
    token_file = obj.get("token_file")
    _attach_require_platform_transport(transport)
    if transport == "unix":
        if token_file not in (None,):
            raise ValueError("unexpected token_file")
        address = obj.get("address")
        _attach_check_socket(address)
    elif transport == "tcp":
        if not isinstance(token_file, str) or not token_file:
            raise ValueError("missing token_file")
        address = obj.get("address")
        _attach_check_tcp_address(address)
        _attach_read_transport_token(token_file)
    else:
        raise ValueError("unsupported transport")
    return obj


def _attach_require_platform_transport(transport):
    if sys.platform == "win32":
        if transport != "tcp":
            raise ValueError("unsupported transport")
    elif transport != "unix":
        raise ValueError("unsupported transport")


def _attach_record_from_config(cfg):
    agent_id = cfg["agent_id"]
    rdv = cfg.get("observer_rendezvous") or ""
    candidates = []
    if rdv:
        rdv = os.path.expanduser(rdv)
        if rdv.startswith("unix://"):
            rdv = rdv[len("unix://"):]
        elif rdv.startswith("unix:"):
            rdv = rdv[len("unix:"):]
        try:
            rdv_st = os.lstat(rdv)
        except OSError:
            rdv_st = None
        if rdv_st is None and rdv.endswith(".sock"):
            _attach_require_platform_transport("unix")
            _attach_check_socket(rdv)
            return {"v": 1, "agent_id": agent_id, "transport": "unix", "address": rdv, "token_file": None}
        if rdv_st is not None and stat.S_ISSOCK(rdv_st.st_mode):
            _attach_require_platform_transport("unix")
            _attach_check_socket(rdv)
            return {"v": 1, "agent_id": agent_id, "transport": "unix", "address": rdv, "token_file": None}
        if rdv_st is not None and stat.S_ISREG(rdv_st.st_mode):
            candidates.append(rdv)
        else:
            candidates.extend([
                os.path.join(rdv, "agents", agent_id, "observer.json"),
                os.path.join(rdv, "observer.json"),
                os.path.join(rdv, agent_id, "observer.json"),
            ])
    else:
        candidates.append(os.path.join(_attach_state_root(), "agents", agent_id, "observer.json"))
    for path in candidates:
        if os.path.lexists(path):
            return _attach_read_record(path, expected_agent=agent_id)
    return None


def _attach_scan_records():
    agents_dir = os.path.join(_attach_state_root(), "agents")
    out = []
    try:
        names = sorted(os.listdir(agents_dir))
    except OSError:
        return out
    for name in names:
        path = os.path.join(agents_dir, name, "observer.json")
        if not os.path.lexists(path):
            continue
        try:
            out.append(_attach_read_record(path))
        except Exception as exc:
            _attach_log("record:" + path, "rejected discovery record: %s" % (exc,))
    return out


def _attach_resolve_target():
    path = _attach_config_path()
    cfg = None
    if os.path.lexists(path):
        try:
            cfg = _attach_read_config(path)
        except Exception as exc:
            _attach_log("config", "rejected shim config: %s" % (exc,))
            return None
    if cfg is not None:
        try:
            rec = _attach_record_from_config(cfg)
        except Exception as exc:
            _attach_log("record-config", "rejected discovery record: %s" % (exc,))
            return None
        if rec is None:
            return None
        return {
            "address": rec["address"],
            "transport": rec.get("transport", "unix"),
            "token_file": rec.get("token_file"),
            "agent_id": cfg["agent_id"],
            "shim_token": cfg["shim_token"],
            "via": "config",
        }
    records = _attach_scan_records()
    if len(records) != 1:
        if len(records) > 1:
            _attach_log("scan-many", "multiple discovery records; staying idle")
        elif len(records) == 0:
            _attach_log("scan-none", "no discovery record; staying idle")
        return None
    rec = records[0]
    token = os.environ.get("AGENTSTATUS_HERMES_SHIM_TOKEN", "")
    if not _attach_valid_token(token):
        _attach_log(
            "scan-token",
            "single discovery record found but AGENTSTATUS_HERMES_SHIM_TOKEN is not a 64-hex token; staying idle",
        )
        return None
    return {
        "address": rec["address"],
        "transport": rec.get("transport", "unix"),
        "token_file": rec.get("token_file"),
        "agent_id": rec["agent_id"],
        "shim_token": token,
        "via": "scan",
    }


def _attach_backoff(attempt):
    try:
        attempt = max(0, int(attempt))
    except Exception:
        attempt = 0
    delay = _ATTACH_BACKOFF_MIN * (2 ** min(attempt, 16))
    if delay > _ATTACH_BACKOFF_MAX:
        delay = _ATTACH_BACKOFF_MAX
    return delay


def _attach_read_line(sock, limit=_ATTACH_MAX_LINE):
    buf = bytearray()
    while len(buf) <= limit:
        chunk = sock.recv(1)
        if not chunk:
            raise OSError("connection closed")
        if chunk == b"\n":
            line = bytes(buf)
            if line.endswith(b"\r"):
                line = line[:-1]
            return line
        buf.extend(chunk)
    raise ValueError("line too long")


def _attach_connect_once():
    target = _attach_resolve_target()
    if target is None:
        return None
    sock = None
    transport = target.get("transport", "unix")
    transport_token = ""
    try:
        if transport == "tcp":
            _attach_require_platform_transport("tcp")
            host, port = _attach_check_tcp_address(target["address"])
            tokpath = target.get("token_file")
            if tokpath:
                transport_token = _attach_read_transport_token(tokpath)
            sock = socket.create_connection((host, port), timeout=_ATTACH_HELLO_TIMEOUT)
            sock.settimeout(_ATTACH_HELLO_TIMEOUT)
            if transport_token:
                sock.sendall(transport_token.encode("ascii") + b"\n")
            # Preliminary PID line before shim_hello so the observer can
            # capture T0 before any shim_hello bytes are read.
            prelude = {"type": "shim_pid", "v": 1, "pid": os.getpid()}
            sock.sendall(
                json.dumps(prelude, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
            )
        elif transport == "unix":
            _attach_require_platform_transport("unix")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(_ATTACH_HELLO_TIMEOUT)
            sock.connect(target["address"])
        else:
            raise ValueError("unsupported transport")
        hello = {
            "type": "shim_hello",
            "v": 1,
            "agent_id": target["agent_id"],
            "pid": os.getpid(),
            "harness_version": _VERSION or "unknown",
            "plugin_version": _SHIM_VERSION,
            "shim_token": target["shim_token"],
        }
        if transport == "tcp" and transport_token:
            hello["transport_token"] = transport_token
        line = json.dumps(hello, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
        sock.sendall(line)
        reply = json.loads(_attach_read_line(sock).decode("utf-8"))
        if not isinstance(reply, dict) or reply.get("type") != "shim_welcome" or reply.get("v") != 1:
            reason = reply.get("reason", "rejected") if isinstance(reply, dict) else "invalid"
            _attach_log("welcome", "observer rejected shim hello: %s" % (reason,))
            sock.close()
            return None
        sock.settimeout(2.0)
        return sock
    except Exception as exc:
        _attach_log("connect", "attach connection failed: %s" % (exc,))
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        return None


def _attach_next_event(timeout):
    with _ATTACH_COND:
        if not _ATTACH_QUEUE:
            _ATTACH_COND.wait(timeout)
        if _ATTACH_QUEUE:
            return _ATTACH_QUEUE.popleft()
    return None


def _attach_worker():
    global _ATTACH_PING_SEQ
    attempt = 0
    while not _ATTACH_STOP.is_set():
        try:
            sock = _attach_connect_once()
            if sock is None:
                delay = _attach_backoff(attempt)
                attempt = min(attempt + 1, 16)
                _ATTACH_STOP.wait(delay)
                continue
            attempt = 0
            next_ping = time.monotonic() + _ATTACH_PING_INTERVAL
            while not _ATTACH_STOP.is_set():
                try:
                    readable, _, _ = select.select([sock], [], [], 0)
                except Exception:
                    break
                if readable:
                    try:
                        data = sock.recv(4096)
                    except Exception:
                        break
                    if not data:
                        break
                now = time.monotonic()
                if now >= next_ping:
                    _ATTACH_PING_SEQ += 1
                    ping = {"type": "shim_ping", "seq": _ATTACH_PING_SEQ}
                    if _ATTACH_DROPPED > 0:
                        ping["dropped"] = _ATTACH_DROPPED
                    line = json.dumps(ping, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
                    try:
                        sock.sendall(line)
                    except Exception:
                        break
                    next_ping = now + _ATTACH_PING_INTERVAL
                    continue
                wait_for = max(0.0, min(next_ping - now, 0.25))
                item = _attach_next_event(wait_for)
                if item is not None:
                    try:
                        sock.sendall(item)
                    except Exception:
                        break
            try:
                sock.close()
            except Exception:
                pass
            delay = _attach_backoff(attempt)
            attempt = min(attempt + 1, 16)
            _ATTACH_STOP.wait(delay)
        except Exception as exc:
            _attach_log("worker", "attach worker error: %s" % (exc,))
            _ATTACH_STOP.wait(_attach_backoff(attempt))
            attempt = min(attempt + 1, 16)


def _attach_ensure_worker_locked():
    global _ATTACH_THREAD
    if _ATTACH_THREAD is not None and _ATTACH_THREAD.is_alive():
        return
    if _ATTACH_THREAD is not None and _ATTACH_STOP.is_set():
        return
    _ATTACH_THREAD = threading.Thread(target=_attach_worker, name="agentstatus-attach", daemon=True)
    _ATTACH_THREAD.start()


def _attach_enqueue(data):
    global _ATTACH_DROPPED
    try:
        if not data.endswith(b"\n"):
            data = data + b"\n"
        with _ATTACH_COND:
            if len(_ATTACH_QUEUE) >= _ATTACH_QUEUE_MAX:
                _ATTACH_QUEUE.popleft()
                _ATTACH_DROPPED += 1
            _ATTACH_QUEUE.append(data)
            _attach_ensure_worker_locked()
            _ATTACH_COND.notify()
    except Exception:
        pass


def _send(data):
    if os.environ.get("AGENTSTATUS_HERMES_EVENTS", ""):
        _send_parent(data)
    else:
        _attach_enqueue(data)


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
_ATTACH_STATE_ROOT = _attach_state_root_dynamic()
_emit("shim_hello", harness_version=_VERSION, shim_version=_SHIM_VERSION, mode=_MODE)
