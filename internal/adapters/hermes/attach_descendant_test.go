package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func TestAdmitShimDescendantOfSupervisorBoundIdentity(t *testing.T) {
	now := time.Unix(17000, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		switch pid {
		case 200:
			return 150, nil
		case 150:
			return 100, nil
		default:
			return 1, nil
		}
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	if snap := core.snapshot(); snap.Generation != 1 || snap.Bound == nil || snap.Bound.Source != "supervisor" {
		t.Fatalf("after supervisor bind: %+v", snap)
	}

	shim := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	resetCalled := 0
	noteCalled := 0
	out, _, _ := core.admitShimConnectionCorroborated(shim, "peer_cred", 7, "sess-desc", now.Add(time.Second), true,
		func() { resetCalled++ }, func() { noteCalled++ })
	if out != bindUpgrade {
		t.Fatalf("descendant admission = %v, want bindUpgrade", out)
	}
	if resetCalled != 0 || noteCalled != 1 {
		t.Fatalf("descendant callbacks = reset %d note %d, want reset 0 note 1", resetCalled, noteCalled)
	}
	snap := core.snapshot()
	if snap.Generation != 1 {
		t.Fatalf("descendant upgrade bumped generation to %d, want 1", snap.Generation)
	}
	if snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Identity.PID != bound.PID || snap.Bound.Identity.StartToken != bound.StartToken ||
		!snap.Bound.Identity.StartedAt.Equal(bound.StartedAt) {
		t.Fatalf("bound supervisor identity changed: %+v", snap.Bound)
	}
	if snap.Bound.Source != "peer_cred" || !snap.Bound.Corroborated {
		t.Fatalf("upgraded binding = %+v, want peer_cred corroborated", snap.Bound)
	}
	if !snap.ShimConnected || snap.ShimSession != "sess-desc" {
		t.Fatalf("shim not attached to binding: %+v", snap)
	}
	if obs := attachObservation(snap); obs != "full" {
		t.Fatalf("observation = %q, want full", obs)
	}
	if attachShimMissing(snap) {
		t.Fatal("shim reported missing after descendant attach")
	}
	if !core.commitShimEvent(7, now.Add(2*time.Second), true, nil) {
		t.Fatal("descendant shim connection could not commit events")
	}
	if !core.disconnectShim(7, shim, nil) {
		t.Fatal("descendant shim disconnect rejected")
	}
	if snap := core.snapshot(); snap.ShimConnected || snap.Generation != 1 || !snap.Bound.Identity.sameProcess(bound) {
		t.Fatalf("after descendant disconnect: %+v", snap)
	}
	// A reconnect by the same descendant stays attached to the bound wrapper
	// without another generation bump or source regression.
	out, _, _ = core.admitShimConnectionCorroborated(shim, "peer_cred", 8, "sess-desc-2", now.Add(3*time.Second), true, nil, nil)
	if out != bindReconnect {
		t.Fatalf("descendant reconnect = %v, want bindReconnect", out)
	}
	if snap := core.snapshot(); snap.Generation != 1 || !snap.ShimConnected ||
		!snap.Bound.Identity.sameProcess(bound) || snap.Bound.Source != "peer_cred" {
		t.Fatalf("after descendant reconnect: %+v", snap)
	}
}

func TestAdmitShimSiblingDescendantRejectedAsConflict(t *testing.T) {
	now := time.Unix(17400, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	r.set(201, "tok-201", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		switch pid {
		case 200, 201:
			return 100, nil
		default:
			return 1, nil
		}
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
		t.Fatalf("first descendant admission = %v, want bindUpgrade", out)
	}
	sibling := AttachIdentity{PID: 201, StartToken: "tok-201", StartedAt: now.Add(2 * time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(sibling, "peer_cred", 8, "sess-sibling", now.Add(2*time.Second), true, nil, nil); out != bindConflict {
		t.Fatalf("sibling descendant admission = %v, want bindConflict", out)
	}
	snap := core.snapshot()
	if !snap.Conflict || !snap.ShimConnected || snap.ShimSession != "sess-q" ||
		snap.Generation != 1 || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "peer_cred" {
		t.Fatalf("after sibling conflict: %+v", snap)
	}
	if !core.disconnectShim(7, q, nil) {
		t.Fatal("accepted descendant disconnect rejected")
	}
	if out, _, _ := core.admitShimConnectionCorroborated(sibling, "peer_cred", 9, "sess-sibling-2", now.Add(3*time.Second), true, nil, nil); out != bindConflict {
		t.Fatalf("sibling descendant after disconnect = %v, want bindConflict", out)
	}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 10, "sess-q-2", now.Add(4*time.Second), true, nil, nil); out != bindReconnect {
		t.Fatalf("accepted descendant reconnect = %v, want bindReconnect", out)
	}
	snap = core.snapshot()
	if !snap.ShimConnected || snap.ShimSession != "sess-q-2" ||
		snap.Generation != 1 || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "peer_cred" {
		t.Fatalf("after accepted descendant reconnect: %+v", snap)
	}
}

func TestAdmitShimDescendantRejectedAfterEqualPIDUpgrade(t *testing.T) {
	now := time.Unix(17500, 0)
	r := newFakeReader()
	r.set(110, "tok-110", true)
	r.set(210, "tok-210", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 210 {
			return 110, nil
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 110, StartToken: "tok-110", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	if out, _, _ := core.admitShimConnectionCorroborated(bound, "peer_cred", 1, "sess-eq", now, true, nil, nil); out != bindUpgrade {
		t.Fatalf("equal pid upgrade = %v, want bindUpgrade", out)
	}
	child := AttachIdentity{PID: 210, StartToken: "tok-210", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(child, "peer_cred", 2, "sess-child", now.Add(time.Second), true, nil, nil); out != bindConflict {
		t.Fatalf("descendant after equal pid upgrade = %v, want bindConflict", out)
	}
	snap := core.snapshot()
	if !snap.Conflict || !snap.ShimConnected || snap.ShimSession != "sess-eq" ||
		snap.Generation != 1 || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "peer_cred" {
		t.Fatalf("after descendant admission post-upgrade: %+v", snap)
	}
}

func TestAdmitShimPIDReuseOfAcceptedDescendantRejected(t *testing.T) {
	now := time.Unix(17600, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 200 {
			return 100, nil
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
		t.Fatalf("descendant admission = %v, want bindUpgrade", out)
	}
	if !core.disconnectShim(7, q, nil) {
		t.Fatal("accepted descendant disconnect rejected")
	}
	// The accepted descendant exited and its pid was reused by a new process.
	r.set(200, "tok-200-reused", true)
	reused := AttachIdentity{PID: 200, StartToken: "tok-200-reused", StartedAt: now.Add(2 * time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(reused, "peer_cred", 8, "sess-reused", now.Add(2*time.Second), true, nil, nil); out != bindConflict {
		t.Fatalf("reused descendant pid admission = %v, want bindConflict", out)
	}
	snap := core.snapshot()
	if !snap.Conflict || snap.ShimConnected || snap.Generation != 1 ||
		snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "peer_cred" {
		t.Fatalf("after reused descendant pid: %+v", snap)
	}
}

func TestAdmitShimAcceptedDescendantReconnectReplacesDeadWrapper(t *testing.T) {
	now := time.Unix(17700, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 200 {
			return 100, nil
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
		t.Fatalf("descendant admission = %v, want bindUpgrade", out)
	}
	if !core.disconnectShim(7, q, nil) {
		t.Fatal("accepted descendant disconnect rejected")
	}
	// The bound wrapper exits before exit polling observes it, and the
	// accepted descendant reconnects against the still-bound dead identity.
	r.setAlive(100, false)
	resetCalled := 0
	out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 8, "sess-q-2", now.Add(2*time.Second), true,
		func() { resetCalled++ }, nil)
	if out != bindReplaced {
		t.Fatalf("reconnect against dead wrapper = %v, want bindReplaced", out)
	}
	if resetCalled != 1 {
		t.Fatalf("replacement reset calls = %d, want 1", resetCalled)
	}
	snap := core.snapshot()
	if snap.Generation != 3 || snap.Conflict || !snap.ShimConnected ||
		snap.ShimSession != "sess-q-2" || snap.Bound == nil ||
		!snap.Bound.Identity.sameProcess(q) || snap.Bound.Source != "peer_cred" {
		t.Fatalf("after reconnect against dead wrapper: %+v", snap)
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || !notices[0].Identity.sameProcess(bound) || notices[0].Via != "poll" {
		t.Fatalf("exit notices = %+v, want one for dead wrapper", notices)
	}
}

func TestAdmitShimAcceptedDescendantPIDReuseReplacesDeadWrapper(t *testing.T) {
	now := time.Unix(17800, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 200 {
			return 100, nil
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
		t.Fatalf("descendant admission = %v, want bindUpgrade", out)
	}
	if !core.disconnectShim(7, q, nil) {
		t.Fatal("accepted descendant disconnect rejected")
	}
	// The bound wrapper exits before polling, and the accepted descendant pid
	// is reused by a new process.
	r.setAlive(100, false)
	r.set(200, "tok-200-reused", true)
	reused := AttachIdentity{PID: 200, StartToken: "tok-200-reused", StartedAt: now.Add(2 * time.Second)}
	resetCalled := 0
	out, _, _ := core.admitShimConnectionCorroborated(reused, "peer_cred", 8, "sess-reused", now.Add(2*time.Second), true,
		func() { resetCalled++ }, nil)
	if out != bindReplaced {
		t.Fatalf("reused descendant pid against dead wrapper = %v, want bindReplaced", out)
	}
	if resetCalled != 1 {
		t.Fatalf("replacement reset calls = %d, want 1", resetCalled)
	}
	snap := core.snapshot()
	if snap.Generation != 3 || snap.Conflict || !snap.ShimConnected ||
		snap.ShimSession != "sess-reused" || snap.Bound == nil ||
		!snap.Bound.Identity.sameProcess(reused) || snap.Bound.Source != "peer_cred" {
		t.Fatalf("after reused pid against dead wrapper: %+v", snap)
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || !notices[0].Identity.sameProcess(bound) || notices[0].Via != "poll" {
		t.Fatalf("exit notices = %+v, want one for dead wrapper", notices)
	}
}

func TestAdmitShimEqualPIDKeepsSupervisorBoundIdentity(t *testing.T) {
	now := time.Unix(17100, 0)
	r := newFakeReader()
	r.set(110, "tok-110", true)
	core, _ := newTestCore(t, r, &now)
	bound := AttachIdentity{PID: 110, StartToken: "tok-110", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	if out, _, _ := core.admitShimConnectionCorroborated(bound, "peer_cred", 1, "sess-eq", now, true, nil, nil); out != bindUpgrade {
		t.Fatalf("equal pid upgrade = %v, want bindUpgrade", out)
	}
	snap := core.snapshot()
	if snap.Generation != 1 {
		t.Fatalf("equal pid source upgrade bumped generation to %d", snap.Generation)
	}
	if snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		!snap.Bound.Identity.StartedAt.Equal(bound.StartedAt) || snap.Bound.Source != "peer_cred" {
		t.Fatalf("bound identity after equal pid upgrade: %+v", snap.Bound)
	}
	if obs := attachObservation(snap); obs != "full" || attachShimMissing(snap) {
		t.Fatalf("equal pid observation = %q missing=%v", obs, attachShimMissing(snap))
	}
}

func TestAdmitShimUnrelatedPIDRejectedAsConflict(t *testing.T) {
	now := time.Unix(17200, 0)
	r := newFakeReader()
	r.set(120, "tok-120", true)
	r.set(220, "tok-220", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		switch pid {
		case 220:
			return 300, nil
		default:
			return 1, nil
		}
	}
	bound := AttachIdentity{PID: 120, StartToken: "tok-120", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	other := AttachIdentity{PID: 220, StartToken: "tok-220", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(other, "peer_cred", 2, "sess-other", now, true, nil, nil); out != bindConflict {
		t.Fatalf("unrelated pid admission = %v, want bindConflict", out)
	}
	snap := core.snapshot()
	if !snap.Conflict || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "supervisor" || snap.ShimConnected || snap.Generation != 1 {
		t.Fatalf("after unrelated pid: %+v", snap)
	}
}

func TestAdmitShimDescendantParentWalkFailureFailsClosed(t *testing.T) {
	now := time.Unix(17300, 0)
	r := newFakeReader()
	r.set(130, "tok-130", true)
	r.set(230, "tok-230", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 230 {
			return 0, errors.New("ppid unreadable")
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 130, StartToken: "tok-130", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	shim := AttachIdentity{PID: 230, StartToken: "tok-230", StartedAt: now}
	if out := core.admitShimIdentity(shim, "peer_cred"); out != bindConflict {
		t.Fatalf("unreadable parent walk admission = %v, want bindConflict", out)
	}
	if snap := core.snapshot(); !snap.Conflict || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) {
		t.Fatalf("after unreadable parent walk: %+v", snap)
	}
}

func launchdDescendantSupervisor(t *testing.T, mainPID int, parentOf func(int) (int, error)) *LaunchdSupervisorReader {
	t.Helper()
	listing := "{\n\"Label\" = \"com.example.harness\";\n\"PID\" = " + itoa(mainPID) + ";\n}\n"
	return &LaunchdSupervisorReader{
		RunCommand: func(name string, args ...string) ([]byte, error) {
			if name != "launchctl" || len(args) != 2 || args[0] != "list" || args[1] != "com.example.harness" {
				t.Fatalf("unexpected launchctl invocation %s %v", name, args)
			}
			return []byte(listing), nil
		},
		ParentOf: parentOf,
	}
}

func itoa(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestObserverSupervisorBoundDescendantShimAccepted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(5100, "tok-5100", true)
	reader.set(5200, "tok-5200", true)
	parentOf := func(pid int) (int, error) {
		switch pid {
		case 5200:
			return 5150, nil
		case 5150:
			return 5100, nil
		default:
			return 1, nil
		}
	}
	sup := launchdDescendantSupervisor(t, 5100, parentOf)
	agentID := "agent-desc-accept"
	rec := startTestObserver(t, ep, agentID, reader, func(c *AttachConfig) {
		c.HarnessRef = "com.example.harness"
		c.Corroborate = CorroborateRequired
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 5200, UID: os.Getuid()}, nil
		}
	})
	waitForAtt(t, 3*time.Second, "supervisor hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(5100) && m["identity_source"] == "supervisor" {
				return true
			}
		}
		return false
	})
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, 5200, testShimTokenA)
	buf := bufio.NewReader(conn)
	line, err := readShimLineWithDeadline(t, buf, conn, 2*time.Second)
	if err != nil || !strings.Contains(line, "shim_welcome") {
		t.Fatalf("shim welcome = %q err=%v", line, err)
	}
	waitForAtt(t, 3*time.Second, "descendant peer_cred full runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["identity_source"] == "peer_cred" &&
				m["observation"] == "full" && m["shim_missing"] == false {
				return true
			}
		}
		return false
	})
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
			if m["agent_pid"] != float64(5100) {
				t.Fatalf("hello agent_pid = %v, want bound supervisor pid 5100", m["agent_pid"])
			}
		}
	}
	if hellos != 1 {
		t.Fatalf("descendant upgrade sent %d hellos, want 1", hellos)
	}
}

func TestObserverSupervisorBoundDescendantCorroborationFailureRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(6100, "tok-6100", true)
	reader.set(6200, "tok-6200", true)
	parentOf := func(pid int) (int, error) {
		if pid == 6200 {
			return 9000, nil
		}
		return 1, nil
	}
	sup := launchdDescendantSupervisor(t, 6100, parentOf)
	agentID := "agent-desc-reject"
	rec := startTestObserver(t, ep, agentID, reader, func(c *AttachConfig) {
		c.HarnessRef = "com.example.harness"
		c.Corroborate = CorroborateRequired
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 6200, UID: os.Getuid()}, nil
		}
	})
	waitForAtt(t, 3*time.Second, "supervisor hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(6100) && m["identity_source"] == "supervisor" {
				return true
			}
		}
		return false
	})
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, 6200, testShimTokenA)
	line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
	if err != nil {
		t.Fatalf("reading corroboration rejection: %v", err)
	}
	var rej map[string]any
	if err := json.Unmarshal([]byte(line), &rej); err != nil {
		t.Fatal(err)
	}
	if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
		t.Fatalf("corroboration rejection = %s", line)
	}
	for _, m := range ep.snapshot() {
		if m["type"] == "runtime" && m["identity_source"] == "peer_cred" {
			t.Fatalf("uncorroborated descendant published peer_cred runtime: %v", m)
		}
	}
}

func writeRestartObserverState(t *testing.T, stateDir, agentID string, st ObserverStateFile) {
	t.Helper()
	if err := ensureAttachStateRoot(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(attachAgentDir(stateDir, agentID)); err != nil {
		t.Fatal(err)
	}
	if st.ObserverID == "" {
		st.ObserverID = "0123456789abcdef0123456789abcdef"
	}
	if err := writeObserverState(attachStatePath(stateDir, agentID), st); err != nil {
		t.Fatal(err)
	}
}

func startTestObserverWithState(t *testing.T, ep *attRecordServer, agentID string, reader IdentityReader, state ObserverStateFile, tune func(*AttachConfig)) (ObserverRecord, string) {
	t.Helper()
	stateDir := t.TempDir()
	writeRestartObserverState(t, stateDir, agentID, state)
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	runtimeDir, err := os.MkdirTemp(base, "as-att-rt-")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := AttachConfig{
		AgentID:             agentID,
		AdapterSocket:       ep.path,
		RuntimeDir:          runtimeDir,
		StateDir:            stateDir,
		ShimTokenFile:       tokenPath,
		IdentityReader:      reader,
		HeartbeatInterval:   40 * time.Millisecond,
		PollInterval:        50 * time.Millisecond,
		ShimHelloTimeout:    time.Second,
		ReconnectBase:       30 * time.Millisecond,
		ReconnectMax:        100 * time.Millisecond,
		DialTimeout:         300 * time.Millisecond,
		ProgressMinInterval: 20 * time.Millisecond,
		EventsStaleAfter:    500 * time.Millisecond,
	}
	if tune != nil {
		tune(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunAttach(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("RunAttach: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("RunAttach did not stop")
		}
		_ = os.RemoveAll(runtimeDir)
	})
	recordPath := attachRecordPath(stateDir, agentID)
	waitForAtt(t, 3*time.Second, "discovery record", func() bool {
		_, err := os.Lstat(recordPath)
		return err == nil
	})
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	return rec, stateDir
}

func blockingLaunchdSupervisor(mainPID int, parentOf func(int) (int, error)) (*LaunchdSupervisorReader, <-chan struct{}, chan struct{}) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	listing := "{\n\"Label\" = \"com.example.harness\";\n\"PID\" = " + itoa(mainPID) + ";\n}\n"
	sup := &LaunchdSupervisorReader{
		RunCommand: func(name string, args ...string) ([]byte, error) {
			once.Do(func() {
				close(started)
				<-release
			})
			return []byte(listing), nil
		},
		ParentOf: parentOf,
	}
	return sup, started, release
}

func TestObserverRestartOrderingBindsSupervisorBeforeDescendantShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(7100, "tok-7100", true)
	reader.set(7200, "tok-7200", true)
	parentOf := func(pid int) (int, error) {
		switch pid {
		case 7200:
			return 7150, nil
		case 7150:
			return 7100, nil
		default:
			return 1, nil
		}
	}
	sup, scanStarted, releaseScan := blockingLaunchdSupervisor(7100, parentOf)
	agentID := "agent-desc-restart-order"
	const persistedGeneration int64 = 3
	rec, stateDir := startTestObserverWithState(t, ep, agentID, reader, ObserverStateFile{
		ObserverID: "observer-restart-order",
		Generation: persistedGeneration,
		LastIdentity: &PersistedIdentity{
			PID: 7100, StartToken: "tok-7100", StartedAt: "2026-01-01T00:00:00Z",
		},
	}, func(c *AttachConfig) {
		c.HarnessRef = "com.example.harness"
		c.Corroborate = CorroborateRequired
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 7200, UID: os.Getuid()}, nil
		}
	})
	select {
	case <-scanStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial supervisor scan did not start")
	}
	// Dial Q while the initial supervisor scan is still blocked. Q must not
	// be admitted as the reported identity when the scan completes.
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, 7200, testShimTokenA)
	close(releaseScan)
	line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
	if err != nil || !strings.Contains(line, "shim_welcome") {
		t.Fatalf("shim welcome = %q err=%v", line, err)
	}
	waitForAtt(t, 3*time.Second, "hello bound to persisted wrapper", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				return m["agent_pid"] == float64(7100) && m["generation"] == float64(persistedGeneration)
			}
		}
		return false
	})
	waitForAtt(t, 3*time.Second, "descendant peer_cred full runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["pid"] == float64(7100) &&
				m["identity_source"] == "peer_cred" && m["observation"] == "full" &&
				m["shim_missing"] == false {
				return true
			}
		}
		return false
	})
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" && m["agent_pid"] != float64(7100) {
			t.Fatalf("restart bound descendant as reported identity: %v", m)
		}
	}
	st, err := readObserverState(attachStatePath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation != persistedGeneration || st.LastIdentity == nil ||
		st.LastIdentity.PID != 7100 || st.LastIdentity.StartToken != "tok-7100" {
		t.Fatalf("state after restart ordering = %+v", st)
	}
	if st.AcceptedDescendant == nil || st.AcceptedDescendant.PID != 7200 ||
		st.AcceptedDescendant.StartToken != "tok-7200" {
		t.Fatalf("accepted descendant not persisted after restart = %+v", st.AcceptedDescendant)
	}
}

func TestObserverRestartSiblingDescendantRejectedAsConflict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(7300, "tok-7300", true)
	reader.set(7400, "tok-7400", true)
	reader.set(7401, "tok-7401", true)
	parentOf := func(pid int) (int, error) {
		switch pid {
		case 7400, 7401:
			return 7350, nil
		case 7350:
			return 7300, nil
		default:
			return 1, nil
		}
	}
	sup, scanStarted, releaseScan := blockingLaunchdSupervisor(7300, parentOf)
	agentID := "agent-desc-restart-sibling"
	const persistedGeneration int64 = 4
	rec, stateDir := startTestObserverWithState(t, ep, agentID, reader, ObserverStateFile{
		ObserverID: "observer-restart-sibling",
		Generation: persistedGeneration,
		LastIdentity: &PersistedIdentity{
			PID: 7300, StartToken: "tok-7300", StartedAt: "2026-01-01T00:00:00Z",
		},
		AcceptedDescendant: &PersistedIdentity{PID: 7400, StartToken: "tok-7400"},
	}, func(c *AttachConfig) {
		c.HarnessRef = "com.example.harness"
		c.Corroborate = CorroborateRequired
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 7401, UID: os.Getuid()}, nil
		}
	})
	select {
	case <-scanStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial supervisor scan did not start")
	}
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, 7401, testShimTokenA)
	close(releaseScan)
	line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
	if err != nil {
		t.Fatalf("reading sibling rejection: %v", err)
	}
	var rej map[string]any
	if err := json.Unmarshal([]byte(line), &rej); err != nil {
		t.Fatal(err)
	}
	if rej["type"] != "shim_reject" || rej["reason"] != "conflict" {
		t.Fatalf("sibling descendant rejection = %s", line)
	}
	waitForAtt(t, 3*time.Second, "supervisor-bound hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(7300) &&
				m["generation"] == float64(persistedGeneration) {
				return true
			}
		}
		return false
	})
	time.Sleep(80 * time.Millisecond)
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" && m["agent_pid"] != float64(7300) {
			t.Fatalf("sibling descendant bound as reported identity: %v", m)
		}
		if m["type"] == "runtime" && m["identity_source"] == "peer_cred" {
			t.Fatalf("rejected sibling descendant published peer_cred runtime: %v", m)
		}
	}
	st, err := readObserverState(attachStatePath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation != persistedGeneration || st.LastIdentity == nil ||
		st.LastIdentity.PID != 7300 || st.AcceptedDescendant == nil ||
		st.AcceptedDescendant.PID != 7400 || st.AcceptedDescendant.StartToken != "tok-7400" {
		t.Fatalf("state after sibling rejection = %+v", st)
	}
}

func TestObserverRestartCorroborationOffBindsShimDirectly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	reader.set(7500, "tok-7500", true)
	reader.set(7600, "tok-7600", true)
	var resolveCalls int32
	sup := &LaunchdSupervisorReader{
		RunCommand: func(name string, args ...string) ([]byte, error) {
			atomic.AddInt32(&resolveCalls, 1)
			return []byte("{\n\"Label\" = \"com.example.harness\";\n\"PID\" = 7500;\n}\n"), nil
		},
		ParentOf: func(pid int) (int, error) {
			if pid == 7600 {
				return 7500, nil
			}
			return 1, nil
		},
	}
	agentID := "agent-desc-restart-off"
	const persistedGeneration int64 = 2
	rec, stateDir := startTestObserverWithState(t, ep, agentID, reader, ObserverStateFile{
		ObserverID: "observer-restart-off",
		Generation: persistedGeneration,
		LastIdentity: &PersistedIdentity{
			PID: 7500, StartToken: "tok-7500", StartedAt: "2026-01-01T00:00:00Z",
		},
	}, func(c *AttachConfig) {
		c.HarnessRef = "com.example.harness"
		c.Corroborate = CorroborateOff
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
		c.PeerCredentials = func(net.Conn) (adapter.Peer, error) {
			return adapter.Peer{PID: 7600, UID: os.Getuid()}, nil
		}
	})
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, 7600, testShimTokenA)
	line, err := readShimLineWithDeadline(t, bufio.NewReader(conn), conn, 2*time.Second)
	if err != nil || !strings.Contains(line, "shim_welcome") {
		t.Fatalf("shim welcome = %q err=%v", line, err)
	}
	waitForAtt(t, 3*time.Second, "direct descendant binding hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(7600) &&
				m["identity_source"] == "peer_cred" &&
				m["generation"] == float64(persistedGeneration+1) {
				return true
			}
		}
		return false
	})
	if got := atomic.LoadInt32(&resolveCalls); got != 0 {
		t.Fatalf("corroboration off called supervisor discovery %d times", got)
	}
	st, err := readObserverState(attachStatePath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	if st.Generation != persistedGeneration+1 || st.LastIdentity == nil ||
		st.LastIdentity.PID != 7600 || st.LastIdentity.StartToken != "tok-7600" ||
		st.AcceptedDescendant != nil {
		t.Fatalf("state after direct binding = %+v", st)
	}
}

func TestPersistedAcceptedDescendantRestoredAcrossRestart(t *testing.T) {
	now := time.Unix(17900, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	r.set(201, "tok-201", true)
	parentOf := func(pid int) (int, error) {
		switch pid {
		case 200, 201:
			return 100, nil
		default:
			return 1, nil
		}
	}
	core1, statePath := newTestCore(t, r, &now)
	core1.parentOf = parentOf
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core1.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core1.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
		t.Fatalf("first descendant admission = %v, want bindUpgrade", out)
	}
	st, err := readObserverState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.AcceptedDescendant == nil || st.AcceptedDescendant.PID != 200 ||
		st.AcceptedDescendant.StartToken != "tok-200" {
		t.Fatalf("accepted descendant not persisted = %+v", st.AcceptedDescendant)
	}
	stateDir := filepath.Dir(filepath.Dir(filepath.Dir(statePath)))

	core2 := newTestCoreFromState(t, r, &now, stateDir, st)
	core2.parentOf = parentOf
	if out := core2.bindSupervisor(bound); out != bindNew {
		t.Fatalf("restart supervisor rebind = %v", out)
	}
	snap := core2.snapshot()
	if snap.Generation != 1 || snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "supervisor" {
		t.Fatalf("after restart rebind: %+v", snap)
	}
	sibling := AttachIdentity{PID: 201, StartToken: "tok-201", StartedAt: now.Add(2 * time.Second)}
	if out, _, _ := core2.admitShimConnectionCorroborated(sibling, "peer_cred", 8, "sess-sibling", now.Add(2*time.Second), true, nil, nil); out != bindConflict {
		t.Fatalf("restored sibling descendant admission = %v, want bindConflict", out)
	}
	snap = core2.snapshot()
	if !snap.Conflict || snap.ShimConnected || snap.Generation != 1 ||
		snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "supervisor" {
		t.Fatalf("after restored sibling conflict: %+v", snap)
	}
	if out, _, _ := core2.admitShimConnectionCorroborated(q, "peer_cred", 9, "sess-q-restarted", now.Add(3*time.Second), true, nil, nil); out != bindReconnect && out != bindUpgrade {
		t.Fatalf("restored accepted descendant reconnect = %v", out)
	}
	snap = core2.snapshot()
	if snap.Generation != 1 || !snap.ShimConnected || snap.ShimSession != "sess-q-restarted" ||
		snap.Bound == nil || !snap.Bound.Identity.sameProcess(bound) ||
		snap.Bound.Source != "peer_cred" || !snap.Bound.Corroborated ||
		snap.Bound.supervisorDerived || attachObservation(snap) != "full" {
		t.Fatalf("after restored accepted descendant reconnect: %+v", snap)
	}
	if st2, err := readObserverState(statePath); err != nil {
		t.Fatal(err)
	} else if st2.AcceptedDescendant == nil || st2.AcceptedDescendant.PID != 200 ||
		st2.AcceptedDescendant.StartToken != "tok-200" {
		t.Fatalf("persisted accepted descendant changed on reconnect = %+v", st2.AcceptedDescendant)
	}
}

func TestPersistedAcceptedDescendantClearedOnExitAndReplacement(t *testing.T) {
	now := time.Unix(18000, 0)
	t.Run("exit clears", func(t *testing.T) {
		r := newFakeReader()
		r.set(100, "tok-100", true)
		r.set(200, "tok-200", true)
		core, statePath := newTestCore(t, r, &now)
		core.parentOf = func(pid int) (int, error) {
			if pid == 200 {
				return 100, nil
			}
			return 1, nil
		}
		bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
		if out := core.bindSupervisor(bound); out != bindNew {
			t.Fatalf("supervisor bind = %v", out)
		}
		q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
		if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
			t.Fatalf("descendant admission = %v", out)
		}
		r.setAlive(100, false)
		if !core.pollExit(now.Add(2 * time.Second)) {
			t.Fatal("wrapper exit not observed")
		}
		st, err := readObserverState(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if st.AcceptedDescendant != nil {
			t.Fatalf("accepted descendant survived wrapper exit: %+v", st.AcceptedDescendant)
		}
		if st.LastIdentity == nil || st.LastIdentity.PID != 100 || st.Generation != 2 {
			t.Fatalf("state after wrapper exit = %+v", st)
		}
	})

	t.Run("replacement clears", func(t *testing.T) {
		r := newFakeReader()
		r.set(100, "tok-100", true)
		r.set(200, "tok-200", true)
		r.set(300, "tok-300", true)
		core, statePath := newTestCore(t, r, &now)
		core.parentOf = func(pid int) (int, error) {
			if pid == 200 {
				return 100, nil
			}
			return 1, nil
		}
		bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
		if out := core.bindSupervisor(bound); out != bindNew {
			t.Fatalf("supervisor bind = %v", out)
		}
		q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
		if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindUpgrade {
			t.Fatalf("descendant admission = %v", out)
		}
		r.setAlive(100, false)
		other := AttachIdentity{PID: 300, StartToken: "tok-300", StartedAt: now.Add(2 * time.Second)}
		if out, _, _ := core.admitShimConnectionCorroborated(other, "peer_cred", 8, "sess-other", now.Add(2*time.Second), true, nil, nil); out != bindReplaced {
			t.Fatalf("replacement admission = %v, want bindReplaced", out)
		}
		st, err := readObserverState(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if st.AcceptedDescendant != nil {
			t.Fatalf("accepted descendant survived replacement: %+v", st.AcceptedDescendant)
		}
		if st.LastIdentity == nil || st.LastIdentity.PID != 300 || st.Generation != 3 {
			t.Fatalf("state after replacement = %+v", st)
		}
	})
}

func TestDescendantAcceptancePersistFailureDoesNotPublishBinding(t *testing.T) {
	now := time.Unix(18100, 0)
	r := newFakeReader()
	r.set(100, "tok-100", true)
	r.set(200, "tok-200", true)
	core, _ := newTestCore(t, r, &now)
	core.parentOf = func(pid int) (int, error) {
		if pid == 200 {
			return 100, nil
		}
		return 1, nil
	}
	bound := AttachIdentity{PID: 100, StartToken: "tok-100", StartedAt: now}
	if out := core.bindSupervisor(bound); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	core.persist = func(ObserverStateFile) error { return errors.New("disk full") }
	q := AttachIdentity{PID: 200, StartToken: "tok-200", StartedAt: now.Add(time.Second)}
	if out, _, _ := core.admitShimConnectionCorroborated(q, "peer_cred", 7, "sess-q", now.Add(time.Second), true, nil, nil); out != bindPersistFailed {
		t.Fatalf("descendant admission with failed persist = %v, want bindPersistFailed", out)
	}
	snap := core.snapshot()
	if snap.ShimConnected || snap.Generation != 1 || snap.Bound == nil ||
		!snap.Bound.Identity.sameProcess(bound) || snap.Bound.Source != "supervisor" ||
		snap.Bound.acceptedDescendant != nil {
		t.Fatalf("failed persist published descendant acceptance: %+v", snap)
	}
}
