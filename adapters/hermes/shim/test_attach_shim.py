import importlib.util
import inspect
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

SHIM_PATH = Path(__file__).with_name("agentstatus_shim.py")
TOKEN_CONFIG = "c" * 64
TOKEN_BACKOFF = "b" * 64
TOKEN_PROTO = "d" * 64
TOKEN_PLAIN = "e" * 64


class FakePlugin:
    def __init__(self):
        self.handlers = []

    def on(self, target):
        def decorator(fn):
            params = list(inspect.signature(fn).parameters.values())
            kinds = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            if len(params) != 2 or any(p.kind not in kinds for p in params):
                raise TypeError("handler must take exactly two positional parameters (ctx, event)")
            self.handlers.append((target, fn))
            return fn
        return decorator


class HookContext:
    pass


def make_stub():
    session = types.SimpleNamespace(started=object(), close=object(), reset=object())
    tool = types.SimpleNamespace(started=object(), finished=object(), observe_call=object())
    model = types.SimpleNamespace(
        request=types.SimpleNamespace(started=object(), finished=object()),
        output=object(),
    )
    stream = types.SimpleNamespace(started=object(), ended=object())
    subagent = types.SimpleNamespace(started=object(), stopped=object())
    mod = types.ModuleType("hermes_sdk")
    mod.Plugin = FakePlugin
    mod.HookContext = HookContext
    mod.session = session
    mod.tool = tool
    mod.model = model
    mod.stream = stream
    mod.subagent = subagent
    return mod


def load_shim_from(path, name):
    sys.modules["hermes_sdk"] = make_stub()
    sys.modules.pop(name, None)
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def write_file(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data.encode("utf-8") if isinstance(data, str) else data)
    finally:
        os.close(fd)
    os.chmod(path, mode)


class AttachShimTest(unittest.TestCase):
    def setUp(self):
        self.old_env = dict(os.environ)
        self.modules = []
        self.servers = []
        self.tmpdirs = []

    def tearDown(self):
        for mod in self.modules:
            try:
                mod._ATTACH_STOP.set()
                with mod._ATTACH_COND:
                    mod._ATTACH_COND.notify_all()
            except Exception:
                pass
        for srv in self.servers:
            try:
                srv.close()
            except Exception:
                pass
        os.environ.clear()
        os.environ.update(self.old_env)
        sys.modules.pop("hermes_sdk", None)
        for d in self.tmpdirs:
            shutil.rmtree(d, ignore_errors=True)

    def tempdir(self, prefix="as-pytest-"):
        d = tempfile.mkdtemp(prefix=prefix)
        os.chmod(d, 0o700)
        self.tmpdirs.append(d)
        return d

    def load_plugin(self, config=None, state_root=None, env_events=None, consts=None):
        plugin_dir = self.tempdir("as-plugin-")
        src = SHIM_PATH.read_text()
        if consts:
            for old, new in consts.items():
                src = src.replace(old, new)
        shim_copy = os.path.join(plugin_dir, "agentstatus_shim.py")
        write_file(shim_copy, src, 0o600)
        if config is not None:
            write_file(os.path.join(plugin_dir, "observer-shim.json"), json.dumps(config), 0o600)
        if env_events is not None:
            os.environ["AGENTSTATUS_HERMES_EVENTS"] = env_events
        else:
            os.environ.pop("AGENTSTATUS_HERMES_EVENTS", None)
        if state_root is not None:
            os.environ["AGENTSTATUS_STATE_DIR"] = state_root
        else:
            os.environ.pop("AGENTSTATUS_STATE_DIR", None)
        name = "agentstatus_shim_attach_%d" % len(self.modules)
        mod = load_shim_from(shim_copy, name)
        self.modules.append(mod)
        return mod

    def make_record(self, state_root, agent_id):
        agent_dir = os.path.join(state_root, "agents", agent_id)
        os.makedirs(agent_dir, mode=0o700, exist_ok=True)
        os.chmod(agent_dir, 0o700)
        sock_dir = self.tempdir("as-sock-")
        sock_path = os.path.join(sock_dir, "events.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        os.chmod(sock_path, 0o600)
        self.servers.append(srv)
        rec = {
            "v": 1,
            "agent_id": agent_id,
            "transport": "unix",
            "address": sock_path,
            "token_file": None,
            "observer_instance": "a" * 32,
            "observer_pid": os.getpid(),
            "observer_start_token": "1",
            "written_at": "2026-12-27T09:00:00Z",
        }
        rec_path = os.path.join(agent_dir, "observer.json")
        write_file(rec_path, json.dumps(rec), 0o600)
        return rec_path, sock_path, rec, srv

    def test_discovery_precedence_env_config_single_record(self):
        # 1. Parent env wins over config and discovery records.
        state_root = self.tempdir()
        rec_path, _, _, _ = self.make_record(state_root, "agent-cfg")
        cfg = {
            "protocol": "shim-v1",
            "agent_id": "agent-cfg",
            "observer_rendezvous": state_root,
            "shim_token": TOKEN_CONFIG,
        }
        parent_dir = self.tempdir()
        parent_path = os.path.join(parent_dir, "events.sock")
        parent_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        parent_srv.bind(parent_path)
        parent_srv.listen(1)
        os.chmod(parent_path, 0o600)
        self.servers.append(parent_srv)
        mod = self.load_plugin(config=cfg, state_root=state_root, env_events=parent_path)
        self.assertEqual(len(mod._ATTACH_QUEUE), 0)
        parent_srv.settimeout(1.0)
        conn, _ = parent_srv.accept()
        data = conn.recv(4096)
        conn.close()
        self.assertIn(b'"ev":"shim_hello"', data)

        # 2. Config wins over fallback scan even when multiple records exist.
        self.make_record(state_root, "agent-other")
        mod2 = self.load_plugin(config=cfg, state_root=state_root)
        target = mod2._attach_resolve_target()
        self.assertIsNotNone(target)
        self.assertEqual(target["via"], "config")
        self.assertEqual(target["agent_id"], "agent-cfg")
        self.assertEqual(target["shim_token"], TOKEN_CONFIG)
        self.assertIn("events.sock", target["address"])

        # 3. Fallback scan accepts exactly one valid record.
        single_root = self.tempdir()
        single_rec, single_sock, _, _ = self.make_record(single_root, "agent-only")
        os.environ["AGENTSTATUS_HERMES_SHIM_TOKEN"] = TOKEN_PLAIN
        mod3 = self.load_plugin(config=None, state_root=single_root)
        target3 = mod3._attach_resolve_target()
        self.assertIsNotNone(target3)
        self.assertEqual(target3["via"], "scan")
        self.assertEqual(target3["agent_id"], "agent-only")
        self.assertEqual(target3["address"], single_sock)
        self.assertEqual(target3["shim_token"], TOKEN_PLAIN)

        # 4. Fallback scan with two records stays idle.
        self.make_record(single_root, "agent-second")
        mod4 = self.load_plugin(config=None, state_root=single_root)
        self.assertIsNone(mod4._attach_resolve_target())
        mod5 = self.load_plugin(config=None, state_root=self.tempdir())
        self.assertIsNone(mod5._attach_resolve_target())

        # 5. Fallback scan with one record refuses to attach without a token.
        os.environ.pop("AGENTSTATUS_HERMES_SHIM_TOKEN", None)
        token_root = self.tempdir()
        self.make_record(token_root, "agent-no-token")
        mod6 = self.load_plugin(config=None, state_root=token_root)
        self.assertIsNone(mod6._attach_resolve_target())
        os.environ["AGENTSTATUS_HERMES_SHIM_TOKEN"] = "not-a-64-hex-token"
        self.assertIsNone(mod6._attach_resolve_target())

    def test_permission_rejections(self):
        state_root = self.tempdir()
        rec_path, sock_path, rec, _ = self.make_record(state_root, "agent-perm")
        cfg_path = os.path.join(self.tempdir("as-plugin-"), "observer-shim.json")
        mod = self.load_plugin(config=None, state_root=state_root)
        good = mod._attach_read_record(rec_path)
        self.assertEqual(good["agent_id"], "agent-perm")

        os.chmod(rec_path, 0o644)
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        os.chmod(rec_path, 0o600)
        agent_dir = os.path.dirname(rec_path)
        os.chmod(agent_dir, 0o755)
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        os.chmod(agent_dir, 0o700)
        sock_parent = os.path.dirname(sock_path)
        os.chmod(sock_parent, 0o755)
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        os.chmod(sock_parent, 0o700)
        os.chmod(sock_path, 0o666)
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        os.chmod(sock_path, 0o600)
        bad = dict(rec)
        bad["v"] = 2
        write_file(rec_path, json.dumps(bad), 0o600)
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        write_file(rec_path, json.dumps(rec), 0o600)

        # Config file must be owner-only; invalid config fails closed (no scan).
        write_file(cfg_path, json.dumps({
            "protocol": "shim-v1",
            "agent_id": "agent-perm",
            "observer_rendezvous": state_root,
            "shim_token": TOKEN_CONFIG,
        }), 0o644)
        os.environ["AGENTSTATUS_STATE_DIR"] = state_root
        mod._ATTACH_CONFIG_PATH = cfg_path
        self.assertIsNone(mod._attach_resolve_target())
        os.chmod(cfg_path, 0o600)
        target = mod._attach_resolve_target()
        self.assertIsNotNone(target)
        self.assertEqual(target["via"], "config")

        # Config token must be 64 hex characters.
        write_file(cfg_path, json.dumps({
            "protocol": "shim-v1",
            "agent_id": "agent-perm",
            "observer_rendezvous": state_root,
            "shim_token": "tok-short",
        }), 0o600)
        self.assertIsNone(mod._attach_resolve_target())

        # Symlinked discovery record is rejected.
        link = os.path.join(agent_dir, "link.json")
        os.symlink(rec_path, link)
        with self.assertRaises(Exception):
            mod._attach_read_record(link)
        os.unlink(link)

    def test_reconnect_backoff_and_reread(self):
        state_root = self.tempdir()
        rec_path, sock1, rec, srv1 = self.make_record(state_root, "agent-bk")
        cfg = {
            "protocol": "shim-v1",
            "agent_id": "agent-bk",
            "observer_rendezvous": state_root,
            "shim_token": TOKEN_BACKOFF,
        }
        mod = self.load_plugin(
            config=cfg,
            state_root=state_root,
            consts={
                "_ATTACH_BACKOFF_MIN = 0.5": "_ATTACH_BACKOFF_MIN = 0.05",
                "_ATTACH_BACKOFF_MAX = 10.0": "_ATTACH_BACKOFF_MAX = 0.2",
                "_ATTACH_PING_INTERVAL = 5.0": "_ATTACH_PING_INTERVAL = 0.05",
            },
        )
        self.assertEqual(mod._attach_backoff(0), 0.05)
        self.assertEqual(mod._attach_backoff(1), 0.10)
        self.assertEqual(mod._attach_backoff(2), 0.20)
        self.assertEqual(mod._attach_backoff(3), 0.20)
        mod._ATTACH_BACKOFF_MIN = 0.5
        mod._ATTACH_BACKOFF_MAX = 10.0
        self.assertEqual(mod._attach_backoff(0), 0.5)
        self.assertEqual(mod._attach_backoff(1), 1.0)
        self.assertEqual(mod._attach_backoff(2), 2.0)
        self.assertEqual(mod._attach_backoff(3), 4.0)
        self.assertEqual(mod._attach_backoff(4), 8.0)
        self.assertEqual(mod._attach_backoff(5), 10.0)
        self.assertEqual(mod._attach_backoff(6), 10.0)
        mod._ATTACH_BACKOFF_MIN = 0.05
        mod._ATTACH_BACKOFF_MAX = 0.2

        # First server accepts and immediately closes without welcome.
        srv1.settimeout(1.5)
        conn, _ = srv1.accept()
        conn.close()
        # Move discovery to a second server; the shim must re-read on reconnect.
        rec_path2, sock2, rec2, srv2 = self.make_record(state_root, "agent-bk")
        # make_record rewrites same agent record path to sock2.
        self.assertEqual(rec_path, rec_path2)
        srv2.settimeout(2.0)
        conn2, _ = srv2.accept()
        conn2.settimeout(1.0)
        buf = b""
        while b"\n" not in buf:
            chunk = conn2.recv(4096)
            if not chunk:
                break
            buf += chunk
        hello = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        self.assertEqual(hello["type"], "shim_hello")
        self.assertEqual(hello["v"], 1)
        self.assertEqual(hello["agent_id"], "agent-bk")
        self.assertEqual(hello["pid"], os.getpid())
        self.assertEqual(hello["shim_token"], TOKEN_BACKOFF)
        self.assertTrue(hello["harness_version"])
        self.assertTrue(hello["plugin_version"])
        conn2.close()

    def test_worker_backoff_attempt_sequence(self):
        state_root = self.tempdir()
        mod = self.load_plugin(
            config={
                "protocol": "shim-v1",
                "agent_id": "agent-none",
                "observer_rendezvous": state_root,
                "shim_token": TOKEN_CONFIG,
            },
            state_root=state_root,
            consts={
                "_ATTACH_BACKOFF_MIN = 0.5": "_ATTACH_BACKOFF_MIN = 0.01",
                "_ATTACH_BACKOFF_MAX = 10.0": "_ATTACH_BACKOFF_MAX = 0.02",
            },
        )
        mod._ATTACH_STOP.set()
        t = mod._ATTACH_THREAD
        if t is not None:
            t.join(timeout=0.5)
        delays = []
        lock = threading.Lock()

        def fake_backoff(attempt):
            with lock:
                delays.append(attempt)
            return 0.01

        mod._ATTACH_BACKOFF_MIN = 0.01
        mod._ATTACH_BACKOFF_MAX = 0.02
        mod._attach_backoff = fake_backoff
        mod._ATTACH_STOP = threading.Event()
        mod._ATTACH_THREAD = None
        with mod._ATTACH_COND:
            mod._attach_ensure_worker_locked()
        deadline = time.time() + 1.0
        while time.time() < deadline:
            with lock:
                if len(delays) >= 3:
                    break
            time.sleep(0.01)
        with lock:
            got = list(delays[:3])
        self.assertEqual(got, [0, 1, 2])

    def test_bounded_queue_drops_oldest_never_blocks_hooks(self):
        state_root = self.tempdir()
        mod = self.load_plugin()
        mod._ATTACH_STOP.set()
        t = mod._ATTACH_THREAD
        if t is not None:
            t.join(timeout=0.5)
        with mod._ATTACH_COND:
            mod._ATTACH_QUEUE.clear()
            mod._ATTACH_DROPPED = 0
        self.assertEqual(mod._ATTACH_QUEUE_MAX, 1024)
        for i in range(1100):
            mod._attach_enqueue(("line-%d\n" % i).encode("utf-8"))
        self.assertEqual(len(mod._ATTACH_QUEUE), 1024)
        self.assertEqual(mod._ATTACH_DROPPED, 76)
        self.assertEqual(mod._ATTACH_QUEUE[0], b"line-76\n")
        self.assertEqual(mod._ATTACH_QUEUE[-1], b"line-1099\n")
        # Hook path remains fast and never raises even while full and offline.
        handlers = {t: fn for t, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-attach", tool_name="terminal")
        start = time.time()
        for _ in range(2000):
            self.assertIsNone(handlers[mod.tool.started](HookContext(), event))
        self.assertLess(time.time() - start, 1.5)
        self.assertLessEqual(len(mod._ATTACH_QUEUE), 1024)

    def test_hook_safety_with_broken_config_and_socket(self):
        plugin_dir = self.tempdir("as-plugin-")
        write_file(os.path.join(plugin_dir, "observer-shim.json"), "{not json", 0o600)
        src = SHIM_PATH.read_text()
        shim_copy = os.path.join(plugin_dir, "agentstatus_shim.py")
        write_file(shim_copy, src, 0o600)
        os.environ.pop("AGENTSTATUS_HERMES_EVENTS", None)
        mod = load_shim_from(shim_copy, "agentstatus_shim_broken")
        self.modules.append(mod)
        self.assertIsNone(mod._attach_resolve_target())
        handlers = {t: fn for t, fn in mod.plugin.handlers}

        class Exploding:
            def __getattr__(self, name):
                raise RuntimeError("boom")

        for fn in handlers.values():
            self.assertIsNone(fn(HookContext(), Exploding()))
            self.assertIsNone(fn(None, None))

        # A transport exception inside the worker is caught, never raised into
        # the hook path.
        orig = mod._attach_resolve_target
        calls = []

        def boom():
            calls.append(1)
            raise RuntimeError("transport exploded")

        mod._attach_resolve_target = boom
        self.assertIsNone(mod._attach_enqueue(b"event\n"))
        time.sleep(0.1)
        self.assertIsNone(handlers[mod.tool.started](HookContext(), types.SimpleNamespace(session_id="s", tool_name="t")))
        mod._attach_resolve_target = orig

    def test_attach_worker_handshake_events_and_ping(self):
        state_root = self.tempdir()
        agent_dir = os.path.join(state_root, "agents", "agent-proto")
        os.makedirs(agent_dir, mode=0o700, exist_ok=True)
        os.chmod(agent_dir, 0o700)
        sock_dir = self.tempdir("as-sock-")
        sock_path = os.path.join(sock_dir, "events.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        os.chmod(sock_path, 0o600)
        self.servers.append(srv)
        rec = {
            "v": 1,
            "agent_id": "agent-proto",
            "transport": "unix",
            "address": sock_path,
            "token_file": None,
            "observer_instance": "b" * 32,
            "observer_pid": os.getpid(),
            "observer_start_token": "2",
            "written_at": "2026-12-27T09:00:00Z",
        }
        write_file(os.path.join(agent_dir, "observer.json"), json.dumps(rec), 0o600)
        cfg = {
            "protocol": "shim-v1",
            "agent_id": "agent-proto",
            "observer_rendezvous": state_root,
            "shim_token": TOKEN_PROTO,
        }
        mod = self.load_plugin(
            config=cfg,
            state_root=state_root,
            consts={"_ATTACH_PING_INTERVAL = 5.0": "_ATTACH_PING_INTERVAL = 0.05"},
        )
        srv.settimeout(2.0)
        conn, _ = srv.accept()
        conn.settimeout(2.0)
        f = conn.makefile("rwb", buffering=0)
        hello = json.loads(f.readline().decode("utf-8"))
        self.assertEqual(hello["type"], "shim_hello")
        self.assertEqual(hello["v"], 1)
        self.assertEqual(hello["agent_id"], "agent-proto")
        self.assertEqual(hello["pid"], os.getpid())
        self.assertEqual(hello["shim_token"], TOKEN_PROTO)
        self.assertTrue(hello["plugin_version"])
        f.write((json.dumps({
            "type": "shim_welcome",
            "v": 1,
            "observer_instance": "b" * 32,
            "bound": True,
        }) + "\n").encode("utf-8"))
        handlers = {t: fn for t, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-proto", tool_name="terminal")
        handlers[mod.tool.started](HookContext(), event)
        saw_event = False
        saw_ping = False
        deadline = time.time() + 2.0
        while time.time() < deadline and not (saw_event and saw_ping):
            line = f.readline()
            if not line:
                break
            msg = json.loads(line.decode("utf-8"))
            if msg.get("type") == "shim_ping":
                self.assertEqual(msg["seq"], 1)
                saw_ping = True
            elif msg.get("ev") == "tool_start":
                saw_event = True
        self.assertTrue(saw_event, "queued shim event was not delivered")
        self.assertTrue(saw_ping, "shim_ping was not delivered")
        conn.close()

    def test_fallback_single_record_authenticated_handshake(self):
        state_root = self.tempdir()
        _, sock_path, rec, srv = self.make_record(state_root, "agent-fallback")
        os.environ["AGENTSTATUS_HERMES_SHIM_TOKEN"] = TOKEN_PLAIN
        mod = self.load_plugin(
            config=None,
            state_root=state_root,
            consts={"_ATTACH_PING_INTERVAL = 5.0": "_ATTACH_PING_INTERVAL = 0.05"},
        )
        srv.settimeout(2.0)
        conn, _ = srv.accept()
        conn.settimeout(2.0)
        f = conn.makefile("rwb", buffering=0)
        hello = json.loads(f.readline().decode("utf-8"))
        self.assertEqual(hello["type"], "shim_hello")
        self.assertEqual(hello["v"], 1)
        self.assertEqual(hello["agent_id"], "agent-fallback")
        self.assertEqual(hello["pid"], os.getpid())
        self.assertEqual(hello["shim_token"], TOKEN_PLAIN)
        f.write((json.dumps({
            "type": "shim_welcome",
            "v": 1,
            "observer_instance": rec["observer_instance"],
            "bound": True,
        }) + "\n").encode("utf-8"))
        handlers = {t: fn for t, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-fallback", tool_name="terminal")
        handlers[mod.tool.started](HookContext(), event)
        saw_tool = False
        deadline = time.time() + 2.0
        while time.time() < deadline and not saw_tool:
            line = f.readline()
            if not line:
                break
            msg = json.loads(line.decode("utf-8"))
            if msg.get("ev") == "tool_start":
                saw_tool = True
        self.assertTrue(saw_tool, "authenticated fallback handshake did not deliver tool_start")
        conn.close()

    def make_tcp_record(self, state_root, agent_id, transport_token="f" * 64, host="127.0.0.1"):
        agent_dir = os.path.join(state_root, "agents", agent_id)
        os.makedirs(agent_dir, mode=0o700, exist_ok=True)
        os.chmod(agent_dir, 0o700)
        token_path = os.path.join(agent_dir, "event.token")
        write_file(token_path, transport_token + "\n", 0o600)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, 0))
        srv.listen(4)
        self.servers.append(srv)
        addr = "127.0.0.1:%d" % srv.getsockname()[1]
        if host != "127.0.0.1":
            addr = "%s:%d" % (host, srv.getsockname()[1])
        rec = {
            "v": 1,
            "agent_id": agent_id,
            "transport": "tcp",
            "address": addr,
            "token_file": token_path,
            "observer_instance": "c" * 32,
            "observer_pid": os.getpid(),
            "observer_start_token": "3",
            "written_at": "2026-12-27T09:00:00Z",
        }
        rec_path = os.path.join(agent_dir, "observer.json")
        write_file(rec_path, json.dumps(rec), 0o600)
        return rec_path, token_path, transport_token, srv, rec

    def test_tcp_record_validation_and_windows_transport(self):
        state_root = self.tempdir()
        rec_path, token_path, token, _, rec = self.make_tcp_record(state_root, "agent-tcp")
        mod = self.load_plugin(config=None, state_root=state_root)
        # Unix shims reject TCP discovery records outright: tcp is Windows-only.
        with self.assertRaises(Exception):
            mod._attach_read_record(rec_path)
        # Transport token file permissions are still enforced on Unix.
        write_file(token_path, "not-a-token\n", 0o600)
        with self.assertRaises(Exception):
            mod._attach_read_transport_token(token_path)
        write_file(token_path, token + "\n", 0o644)
        with self.assertRaises(Exception):
            mod._attach_read_transport_token(token_path)
        write_file(token_path, token + "\n", 0o600)
        self.assertEqual(mod._attach_read_transport_token(token_path), token)

        old_platform = sys.platform
        try:
            sys.platform = "win32"
            good = mod._attach_read_record(rec_path)
            self.assertEqual(good["transport"], "tcp")
            self.assertEqual(good["address"], rec["address"])
            self.assertEqual(good["token_file"], token_path)
            self.assertEqual(mod._attach_read_transport_token(token_path), token)

            # Missing token_file, non-numeric/non-IPv4/non-loopback addresses,
            # and malformed tokens fail closed.
            missing = dict(rec)
            missing.pop("token_file")
            write_file(rec_path, json.dumps(missing), 0o600)
            with self.assertRaises(Exception):
                mod._attach_read_record(rec_path)
            for bad_addr in (
                "192.0.2.1:53122",
                "localhost:53122",
                "[::1]:53122",
                "::1:53122",
                "127.000.000.001:53122",
            ):
                nonloop = dict(rec)
                nonloop["address"] = bad_addr
                write_file(rec_path, json.dumps(nonloop), 0o600)
                with self.assertRaises(Exception):
                    mod._attach_read_record(rec_path)
            write_file(rec_path, json.dumps(rec), 0o600)
            write_file(token_path, "not-a-token\n", 0o600)
            with self.assertRaises(Exception):
                mod._attach_read_transport_token(token_path)
            write_file(token_path, token + "\n", 0o600)

            # On Windows the shim rejects unix records and accepts tcp records.
            _, _, _, _ = self.make_record(state_root, "agent-unix")
            unix_path = os.path.join(state_root, "agents", "agent-unix", "observer.json")
            with self.assertRaises(Exception):
                mod._attach_read_record(unix_path)
            self.assertEqual(mod._attach_read_record(rec_path)["transport"], "tcp")
        finally:
            sys.platform = old_platform

    def test_tcp_attach_handshake_token_presentation_and_reconnect(self):
        state_root = self.tempdir()
        token1 = "1" * 64
        rec_path, token_path, _, srv1, rec = self.make_tcp_record(state_root, "agent-tcp-hs", token1)
        cfg = {
            "protocol": "shim-v1",
            "agent_id": "agent-tcp-hs",
            "observer_rendezvous": state_root,
            "shim_token": TOKEN_BACKOFF,
        }
        old_platform = sys.platform
        sys.platform = "win32"
        try:
            mod = self.load_plugin(
                config=cfg,
                state_root=state_root,
                consts={
                    "_ATTACH_BACKOFF_MIN = 0.5": "_ATTACH_BACKOFF_MIN = 0.05",
                    "_ATTACH_BACKOFF_MAX = 10.0": "_ATTACH_BACKOFF_MAX = 0.2",
                    "_ATTACH_PING_INTERVAL = 5.0": "_ATTACH_PING_INTERVAL = 0.05",
                },
            )
            self.assertEqual(mod._attach_resolve_target()["transport"], "tcp")
            srv1.settimeout(2.0)
            conn, _ = srv1.accept()
            conn.settimeout(2.0)
            f = conn.makefile("rwb", buffering=0)
            presented = f.readline().decode("utf-8").strip()
            self.assertEqual(presented, token1)
            prelude = json.loads(f.readline().decode("utf-8"))
            self.assertEqual(prelude["type"], "shim_pid")
            self.assertEqual(prelude["v"], 1)
            self.assertEqual(prelude["pid"], os.getpid())
            hello = json.loads(f.readline().decode("utf-8"))
            self.assertEqual(hello["type"], "shim_hello")
            self.assertEqual(hello["agent_id"], "agent-tcp-hs")
            self.assertEqual(hello["pid"], os.getpid())
            self.assertEqual(hello["shim_token"], TOKEN_BACKOFF)
            self.assertEqual(hello["transport_token"], token1)
            f.write((json.dumps({
                "type": "shim_welcome", "v": 1,
                "observer_instance": rec["observer_instance"], "bound": True,
            }) + "\n").encode("utf-8"))
            handlers = {t: fn for t, fn in mod.plugin.handlers}
            event = types.SimpleNamespace(session_id="chat-tcp", tool_name="terminal")
            handlers[mod.tool.started](HookContext(), event)
            saw_event = False
            saw_ping = False
            deadline = time.time() + 2.0
            while time.time() < deadline and not (saw_event and saw_ping):
                line = f.readline()
                if not line:
                    break
                msg = json.loads(line.decode("utf-8"))
                if msg.get("type") == "shim_ping":
                    saw_ping = True
                elif msg.get("ev") == "tool_start":
                    saw_event = True
            self.assertTrue(saw_event, "tcp transport did not deliver queued event")
            self.assertTrue(saw_ping, "tcp transport did not deliver shim_ping")
            f.close()
            conn.close()
            srv1.close()

            # Observer restarts with a new port and token; the shim re-reads both.
            token2 = "2" * 64
            _, token_path2, _, srv2, rec2 = self.make_tcp_record(state_root, "agent-tcp-hs", token2)
            self.assertEqual(rec_path, os.path.join(state_root, "agents", "agent-tcp-hs", "observer.json"))
            self.assertEqual(token_path, token_path2)
            srv2.settimeout(2.0)
            conn2, _ = srv2.accept()
            conn2.settimeout(2.0)
            f2 = conn2.makefile("rwb", buffering=0)
            self.assertEqual(f2.readline().decode("utf-8").strip(), token2)
            prelude2 = json.loads(f2.readline().decode("utf-8"))
            self.assertEqual(prelude2["type"], "shim_pid")
            self.assertEqual(prelude2["pid"], os.getpid())
            hello2 = json.loads(f2.readline().decode("utf-8"))
            self.assertEqual(hello2["shim_token"], TOKEN_BACKOFF)
            self.assertEqual(hello2["transport_token"], token2)
            self.assertNotEqual(rec2["address"], rec["address"])
            f2.write((json.dumps({
                "type": "shim_welcome", "v": 1,
                "observer_instance": rec2["observer_instance"], "bound": True,
            }) + "\n").encode("utf-8"))
            handlers = {t: fn for t, fn in mod.plugin.handlers}
            handlers[mod.tool.finished](HookContext(), types.SimpleNamespace(
                session_id="chat-tcp", tool_name="terminal", ok=True))
            saw_event2 = False
            deadline = time.time() + 2.0
            while time.time() < deadline and not saw_event2:
                line = f2.readline()
                if not line:
                    break
                msg = json.loads(line.decode("utf-8"))
                if msg.get("ev") == "tool_end":
                    saw_event2 = True
            self.assertTrue(saw_event2, "reconnected tcp transport did not deliver event")
            f2.close()
            conn2.close()
        finally:
            sys.platform = old_platform


if __name__ == "__main__":
    unittest.main()
