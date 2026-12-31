import hashlib
import inspect
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

SHIM_PATH = Path(__file__).with_name("agentstatus_shim.py")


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


def make_stub(missing=None):
    session = types.SimpleNamespace(started=object(), close=object(), reset=object())
    tool = types.SimpleNamespace(started=object(), finished=object(), observe_call=object())
    model = types.SimpleNamespace(
        request=types.SimpleNamespace(started=object(), finished=object()),
        output=object(),
    )
    stream = types.SimpleNamespace(started=object(), ended=object())
    subagent = types.SimpleNamespace(started=object(), stopped=object())
    targets = {
        "session": {"started": session.started, "close": session.close, "reset": session.reset},
        "tool": {"started": tool.started, "finished": tool.finished, "observe_call": tool.observe_call},
        "model": {
            "request.started": model.request.started,
            "request.finished": model.request.finished,
            "output": model.output,
        },
        "stream": {"started": stream.started, "ended": stream.ended},
        "subagent": {"started": subagent.started, "stopped": subagent.stopped},
    }
    if missing:
        group, attr = missing.split(".", 1)
        if "." in attr:
            first, second = attr.split(".", 1)
            setattr(getattr(locals()[group], first), second, None)
            delattr(getattr(getattr(locals()[group], first), second))
        else:
            delattr(locals()[group], attr)
    mod = types.ModuleType("hermes_sdk")
    mod.Plugin = FakePlugin
    mod.HookContext = HookContext
    mod.session = session
    mod.tool = tool
    mod.model = model
    mod.stream = stream
    mod.subagent = subagent
    mod.targets = targets
    return mod


def load_shim(module_name, stub):
    if stub is not None:
        sys.modules["hermes_sdk"] = stub
    sys.modules.pop(module_name, None)
    spec = importlib.util.spec_from_file_location(module_name, str(SHIM_PATH))
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class EventServer:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "events.sock")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.path)
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.events = []
        self.raw = []
        self.lock = threading.Lock()
        self.stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.settimeout(0.2)
            buf = b""
            while not self.stop:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                with self.lock:
                    self.raw.append(chunk)
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if line:
                            self.events.append(json.loads(line.decode("utf-8")))
            try:
                conn.close()
            except OSError:
                pass

    def wait_for(self, count, timeout=2.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                if len(self.events) >= count:
                    return list(self.events)
            time.sleep(0.01)
        with self.lock:
            return list(self.events)

    def raw_bytes(self):
        with self.lock:
            return b"".join(self.raw)

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1.0)
        self.tmp.cleanup()


class ShimTest(unittest.TestCase):
    def setUp(self):
        self.old_env = dict(os.environ)
        os.environ["AGENTSTATUS_HERMES_VERSION"] = "1.0.6"
        os.environ["AGENTSTATUS_HERMES_MODE"] = "cli"
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()
        os.environ.clear()
        os.environ.update(self.old_env)
        sys.modules.pop("hermes_sdk", None)

    def start_server(self):
        srv = EventServer()
        self.servers.append(srv)
        os.environ["AGENTSTATUS_HERMES_EVENTS"] = srv.path
        return srv

    def test_missing_sdk_fails_loudly(self):
        sys.modules["hermes_sdk"] = None
        with self.assertRaises(RuntimeError) as ctx:
            load_shim("agentstatus_shim_missing_sdk", None)
        self.assertIn("hermes_sdk", str(ctx.exception))

    def test_missing_hook_fails_loudly(self):
        for missing in ("stream.ended", "model.request.started", "subagent.stopped", "session.reset"):
            if missing == "model.request.started":
                stub = make_stub()
                delattr(stub.model.request, "started")
            else:
                stub = make_stub()
                group, attr = missing.split(".")
                delattr(getattr(stub, group), attr)
            with self.assertRaises(RuntimeError) as ctx:
                load_shim("agentstatus_shim_missing_" + missing.replace(".", "_"), stub)
            self.assertIn(missing, str(ctx.exception))

    def test_binds_only_observer_hooks(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_observers", stub)
        bound = {target for target, _ in mod.plugin.handlers}
        expected = {
            stub.session.started,
            stub.session.close,
            stub.session.reset,
            stub.tool.started,
            stub.tool.observe_call,
            stub.tool.finished,
            stub.model.request.started,
            stub.model.request.finished,
            stub.stream.started,
            stub.stream.ended,
            stub.subagent.started,
            stub.subagent.stopped,
        }
        self.assertEqual(bound, expected)
        self.assertNotIn(stub.model.output, bound)
        events = srv.wait_for(1)
        self.assertEqual(events[0]["ev"], "shim_hello")
        self.assertEqual(events[0]["v"], 1)
        self.assertEqual(events[0]["harness_version"], "1.0.6")
        self.assertEqual(events[0]["mode"], "cli")
        self.assertEqual(len(events[0]["shim_version"]) > 0, True)

    def test_event_flow_hashes_session_and_forwards_no_content(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_flow", stub)
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        raw_session = "raw-session-secret-123"
        expected_session = hashlib.sha256(raw_session.encode()).hexdigest()[:16]
        canaries = [
            "CANARY_PROMPT_1", "CANARY_MESSAGE_2", "CANARY_ARGS_3",
            "CANARY_RESULT_4", "CANARY_PATH_5", "CANARY_CONTENT_6",
        ]
        event = types.SimpleNamespace(
            session_id=raw_session,
            prompt=canaries[0],
            message=canaries[1],
            args=[canaries[2]],
            result=canaries[3],
            path=canaries[4],
            content=canaries[5],
            tool_name="terminal",
            model="example-model",
            ok=False,
            error="CANARY_ERROR",
        )
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.model.request.started](HookContext(), event)
        handlers[stub.tool.started](HookContext(), event)
        handlers[stub.tool.finished](HookContext(), event)
        handlers[stub.model.request.finished](HookContext(), event)
        handlers[stub.stream.started](HookContext(), event)
        handlers[stub.stream.ended](HookContext(), event)
        handlers[stub.session.close](HookContext(), event)
        events = srv.wait_for(10)
        names = [e["ev"] for e in events]
        self.assertEqual(names[0], "shim_hello")
        self.assertIn("session_start", names)
        self.assertIn("turn_start", names)
        self.assertIn("llm_start", names)
        self.assertIn("tool_start", names)
        self.assertIn("tool_end", names)
        self.assertIn("llm_end", names)
        self.assertIn("turn_end", names)
        self.assertIn("session_end", names)
        self.assertEqual(names.count("turn_start"), 1)
        for e in events[1:]:
            self.assertEqual(e.get("session"), expected_session)
            self.assertEqual(len(e.get("session", "")), 16)
            self.assertLessEqual(len(json.dumps(e)), 512)
        tool_end = [e for e in events if e["ev"] == "tool_end"][0]
        self.assertEqual(tool_end["tool"], "terminal")
        self.assertIs(tool_end["ok"], False)
        llm_start = [e for e in events if e["ev"] == "llm_start"][0]
        self.assertEqual(llm_start["model"], "example-model")
        raw_text = srv.raw_bytes().decode("utf-8", "replace")
        for canary in canaries + [raw_session, "CANARY_ERROR"]:
            self.assertNotIn(canary, raw_text)
        allowed = {"v", "ts", "ev", "session", "tool", "model", "ok", "blocked",
                   "harness_version", "shim_version", "mode"}
        for e in events:
            self.assertTrue(set(e.keys()).issubset(allowed), e.keys())

    def test_handlers_never_raise_and_send_is_nonblocking(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_safe", stub)
        handlers = {target: fn for target, fn in mod.plugin.handlers}

        class Exploding:
            def __getattr__(self, name):
                raise RuntimeError("boom")

        for _, fn in handlers.items():
            self.assertIsNone(fn(HookContext(), Exploding()))
            self.assertIsNone(fn(None, None))

        event = types.SimpleNamespace(session_id="s1", tool_name="terminal")
        start = time.time()
        for _ in range(5000):
            handlers[stub.tool.started](HookContext(), event)
        elapsed = time.time() - start
        self.assertLess(elapsed, 2.0)

    def test_missing_socket_path_is_ignored(self):
        os.environ.pop("AGENTSTATUS_HERMES_EVENTS", None)
        stub = make_stub()
        mod = load_shim("agentstatus_shim_nosock", stub)
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="s1", tool_name="terminal")
        self.assertIsNone(handlers[stub.tool.started](HookContext(), event))

    def test_subagent_and_stream_observer_mapping(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_subagent", stub)
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-1", ok=True)
        handlers[stub.subagent.started](HookContext(), event)
        handlers[stub.subagent.stopped](HookContext(), event)
        events = srv.wait_for(3)
        names = [e["ev"] for e in events]
        self.assertEqual(names, ["shim_hello", "tool_start", "tool_end"])
        self.assertEqual(events[1]["tool"], "subagent")
        self.assertEqual(events[2]["tool"], "subagent")

    def test_non_streaming_turn_completion_after_quiet_period(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_nonstream", stub)
        mod._QUIET_PERIOD = 0.05
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-nonstream", model="example-model")
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.model.request.started](HookContext(), event)
        handlers[stub.model.request.finished](HookContext(), event)
        initial = srv.wait_for(5)
        names = [e["ev"] for e in initial]
        self.assertEqual(names, ["shim_hello", "session_start", "turn_start", "llm_start", "llm_end"])
        # Completion is delayed by the quiet period, not emitted synchronously.
        self.assertNotIn("turn_end", names)
        events = srv.wait_for(6, timeout=1.0)
        self.assertEqual([e["ev"] for e in events][-1], "turn_end")

    def test_stream_end_before_proposed_tool_does_not_close_turn(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_proposed", stub)
        mod._QUIET_PERIOD = 0.05
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(session_id="chat-proposed", tool_name="terminal", model="m")
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.stream.started](HookContext(), event)
        handlers[stub.stream.ended](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        time.sleep(0.12)
        events = srv.wait_for(4, timeout=0.2)
        names = [e["ev"] for e in events]
        self.assertNotIn("turn_end", names)
        handlers[stub.tool.started](HookContext(), event)
        handlers[stub.tool.finished](HookContext(), event)
        events = srv.wait_for(7, timeout=1.0)
        names = [e["ev"] for e in events]
        self.assertEqual(names[-1], "turn_end")
        self.assertLess(names.index("tool_start"), names.index("turn_end"))
        self.assertLess(names.index("tool_end"), names.index("turn_end"))

    def test_blocked_tool_proposal_completes_turn(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_blocked", stub)
        mod._QUIET_PERIOD = 0.05
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(
            session_id="chat-blocked", tool_name="terminal", model="m",
            ok=False, blocked=True,
        )
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.model.request.started](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        # A blocked proposal finishes without tool.started.
        handlers[stub.tool.finished](HookContext(), event)
        handlers[stub.model.request.finished](HookContext(), event)
        events = srv.wait_for(7, timeout=1.0)
        names = [e["ev"] for e in events]
        self.assertEqual(names, [
            "shim_hello", "session_start", "turn_start", "llm_start",
            "tool_end", "llm_end", "turn_end",
        ])
        self.assertEqual(mod._PROPOSED.get(mod._sid(event, None), 0), 0)

    def test_blocked_parallel_proposals_preserve_outstanding(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_parallel", stub)
        mod._QUIET_PERIOD = 0.05
        mod._PROPOSED_GRACE = 0.4
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(
            session_id="chat-parallel", tool_name="terminal", model="m",
            ok=False, blocked=True,
        )
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.model.request.started](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        handlers[stub.tool.finished](HookContext(), event)
        time.sleep(0.12)
        events = srv.wait_for(5, timeout=0.2)
        self.assertNotIn("turn_end", [e["ev"] for e in events])
        sid = mod._sid(event, None)
        self.assertEqual(mod._PROPOSED.get(sid, 0), 1)
        handlers[stub.tool.finished](HookContext(), event)
        handlers[stub.model.request.finished](HookContext(), event)
        events = srv.wait_for(8, timeout=1.0)
        self.assertEqual(events[-1]["ev"], "turn_end")
        self.assertEqual(mod._PROPOSED.get(sid, 0), 0)

    def test_mixed_running_and_blocked_parallel_preserves_running_tool(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_mixed_parallel", stub)
        mod._QUIET_PERIOD = 0.05
        mod._PROPOSED_GRACE = 0.15
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        running = types.SimpleNamespace(
            session_id="chat-mixed", tool_name="terminal", model="m", ok=True,
        )
        blocked = types.SimpleNamespace(
            session_id="chat-mixed", tool_name="read_file", model="m",
            ok=False, blocked=True,
        )
        handlers[stub.session.started](HookContext(), running)
        handlers[stub.model.request.started](HookContext(), running)
        handlers[stub.tool.observe_call](HookContext(), running)
        handlers[stub.tool.observe_call](HookContext(), blocked)
        handlers[stub.tool.started](HookContext(), running)
        handlers[stub.tool.finished](HookContext(), blocked)
        handlers[stub.model.request.finished](HookContext(), running)
        events = srv.wait_for(7, timeout=0.3)
        self.assertEqual(len(events), 7)
        self.assertNotIn("turn_end", [e["ev"] for e in events])
        # Wait past both the proposal grace and quiet period.
        time.sleep(0.25)
        events = srv.wait_for(7, timeout=0.1)
        names = [e["ev"] for e in events]
        self.assertNotIn("turn_end", names)
        sid = mod._sid(running, None)
        self.assertEqual(mod._ACTIVE_TOOLS.get(sid, 0), 1)
        self.assertEqual(mod._PROPOSED.get(sid, 0), 0)
        handlers[stub.tool.finished](HookContext(), running)
        events = srv.wait_for(9, timeout=1.0)
        self.assertEqual(events[-1]["ev"], "turn_end")
        self.assertEqual(mod._ACTIVE_TOOLS.get(sid, 0), 0)

    def test_same_name_running_and_blocked_parallel_preserves_running_tool(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_same_name_parallel", stub)
        mod._QUIET_PERIOD = 0.05
        mod._PROPOSED_GRACE = 0.15
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        running = types.SimpleNamespace(
            session_id="chat-same-name", tool_name="terminal", model="m", ok=True,
        )
        blocked = types.SimpleNamespace(
            session_id="chat-same-name", tool_name="terminal", model="m",
            ok=False, blocked=True,
        )
        handlers[stub.session.started](HookContext(), running)
        handlers[stub.model.request.started](HookContext(), running)
        handlers[stub.tool.observe_call](HookContext(), running)
        handlers[stub.tool.observe_call](HookContext(), blocked)
        handlers[stub.tool.started](HookContext(), running)
        handlers[stub.tool.finished](HookContext(), blocked)
        handlers[stub.model.request.finished](HookContext(), running)
        events = srv.wait_for(7, timeout=0.3)
        self.assertEqual(len(events), 7)
        blocked_ends = [
            e for e in events if e["ev"] == "tool_end" and e.get("blocked") is True
        ]
        self.assertEqual(len(blocked_ends), 1)
        self.assertEqual(blocked_ends[0]["tool"], "terminal")
        self.assertNotIn("turn_end", [e["ev"] for e in events])
        # Wait past both the proposal grace and quiet period.
        time.sleep(0.25)
        events = srv.wait_for(7, timeout=0.1)
        self.assertEqual(len(events), 7)
        self.assertNotIn("turn_end", [e["ev"] for e in events])
        sid = mod._sid(running, None)
        self.assertEqual(mod._ACTIVE_TOOLS.get(sid, 0), 1)
        self.assertEqual(mod._PROPOSED.get(sid, 0), 0)
        handlers[stub.tool.finished](HookContext(), running)
        events = srv.wait_for(9, timeout=1.0)
        self.assertEqual(events[-1]["ev"], "turn_end")
        self.assertEqual(events[7]["ev"], "tool_end")
        self.assertNotIn("blocked", events[7])
        self.assertEqual(mod._ACTIVE_TOOLS.get(sid, 0), 0)

    def test_outstanding_proposal_expiry_still_completes_turn(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_proposed_expiry", stub)
        mod._QUIET_PERIOD = 0.05
        mod._PROPOSED_GRACE = 0.4
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        event = types.SimpleNamespace(
            session_id="chat-expiry", tool_name="terminal", model="m",
            ok=False, blocked=True,
        )
        handlers[stub.session.started](HookContext(), event)
        handlers[stub.model.request.started](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        handlers[stub.tool.observe_call](HookContext(), event)
        handlers[stub.tool.finished](HookContext(), event)
        handlers[stub.model.request.finished](HookContext(), event)
        time.sleep(0.12)
        events = srv.wait_for(6, timeout=0.1)
        self.assertNotIn("turn_end", [e["ev"] for e in events])
        events = srv.wait_for(7, timeout=1.0)
        self.assertEqual(events[-1]["ev"], "turn_end")
        self.assertEqual(mod._PROPOSED.get(mod._sid(event, None), 0), 0)

    def test_concurrent_chats_complete_independently(self):
        srv = self.start_server()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_concurrent", stub)
        mod._QUIET_PERIOD = 0.05
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        a = types.SimpleNamespace(session_id="chat-a", model="model-a")
        b = types.SimpleNamespace(session_id="chat-b", model="model-b")
        handlers[stub.session.started](HookContext(), a)
        handlers[stub.session.started](HookContext(), b)
        handlers[stub.model.request.started](HookContext(), a)
        handlers[stub.model.request.started](HookContext(), b)
        handlers[stub.model.request.finished](HookContext(), a)
        events = srv.wait_for(9, timeout=1.0)
        turns_a = [e for e in events if e["ev"] == "turn_end" and e["session"] == mod._sid(a, None)]
        turns_b = [e for e in events if e["ev"] == "turn_end" and e["session"] == mod._sid(b, None)]
        self.assertEqual(len(turns_a), 1)
        self.assertEqual(len(turns_b), 0)
        handlers[stub.model.request.finished](HookContext(), b)
        events = srv.wait_for(11, timeout=1.0)
        turns_b = [e for e in events if e["ev"] == "turn_end" and e["session"] == mod._sid(b, None)]
        self.assertEqual(len(turns_b), 1)

    def test_full_socket_drops_events_without_blocking_or_corrupting_frames(self):
        self.servers.clear()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "events.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        os.environ["AGENTSTATUS_HERMES_EVENTS"] = path
        conn_holder = []
        stop = [False]

        def accept_once():
            srv.settimeout(2.0)
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn_holder.append(conn)

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        stub = make_stub()
        mod = load_shim("agentstatus_shim_full", stub)
        handlers = {target: fn for target, fn in mod.plugin.handlers}
        deadline = time.time() + 1.0
        while not conn_holder and time.time() < deadline:
            time.sleep(0.005)
        self.assertTrue(conn_holder, "server did not accept shim connection")
        conn = conn_holder[0]
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        except OSError:
            pass
        event = types.SimpleNamespace(session_id="chat-full", tool_name="terminal")
        start = time.time()
        for _ in range(4000):
            handlers[stub.tool.started](HookContext(), event)
        elapsed = time.time() - start
        self.assertLess(elapsed, 1.5)
        conn.settimeout(0.2)
        chunks = []
        while True:
            try:
                chunk = conn.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        lines = [line for line in raw.split(b"\n") if line]
        self.assertLess(len(lines), 4000)
        for line in lines:
            parsed = json.loads(line.decode("utf-8"))
            self.assertIn(parsed["ev"], ("shim_hello", "tool_start"))
        conn.close()
        srv.close()
        t.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main()
