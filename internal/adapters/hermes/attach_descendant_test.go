package hermes

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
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
