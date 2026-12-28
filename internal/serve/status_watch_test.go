package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func TestStatusSocketWatchAndRemoteStoreKeys(t *testing.T) {
	dir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-watch",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           dir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
		PersistInterval:      Duration(50 * time.Millisecond),
	}
	ep, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ep.Stop()
		_ = ep.Wait()
	})
	ep.Store().SetProgress(endpoint.Progress{Phase: "watch-a"})
	socket := cfg.StatusSocket
	if socket == "" {
		socket = LayoutFor(dir, cfg.AgentID).StatusSocket
	}

	// Direct watch protocol.
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatalf("dial status socket: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("watch\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	readLine := func() statusWatchLine {
		t.Helper()
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read watch line: %v", err)
		}
		var wl statusWatchLine
		if err := json.Unmarshal(line, &wl); err != nil {
			t.Fatalf("decode watch line %q: %v", line, err)
		}
		if len(wl.Keys) != 4 {
			t.Fatalf("watch line keys = %v", wl.Keys)
		}
		return wl
	}
	first := readLine()
	ep.Store().SetProgress(endpoint.Progress{Phase: "watch-b"})
	deadline := time.Now().Add(2 * time.Second)
	for {
		next := readLine()
		if next.Version != first.Version {
			different := false
			for i := range first.Keys {
				if first.Keys[i] != next.Keys[i] {
					different = true
				}
			}
			if !different {
				t.Fatalf("version changed but keys did not: %+v -> %+v", first, next)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch did not emit changed keys")
		}
	}
	_ = conn.Close()

	// remoteStore watches the same socket and exposes VersionAndKeys and
	// ChangeNotify for the attach MCP service.
	rs := &remoteStore{agentID: cfg.AgentID, socket: socket, timeout: time.Second}
	watchCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rs.watchLoop(watchCtx)
	rtDeadline := time.Now().Add(2 * time.Second)
	for {
		wantV, wantKeys := ep.Store().VersionAndKeys()
		v, keys := rs.VersionAndKeys()
		if v == wantV && keys == wantKeys {
			break
		}
		if time.Now().After(rtDeadline) {
			t.Fatalf("remoteStore did not observe endpoint version %d keys", wantV)
		}
		time.Sleep(10 * time.Millisecond)
	}
	ch := rs.ChangeNotify()
	ep.Store().SetProgress(endpoint.Progress{Phase: "watch-c"})
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("remoteStore ChangeNotify not closed on endpoint change")
	}
	rtDeadline = time.Now().Add(2 * time.Second)
	for {
		wantV, wantKeys := ep.Store().VersionAndKeys()
		v, keys := rs.VersionAndKeys()
		if v == wantV && keys == wantKeys {
			break
		}
		if time.Now().After(rtDeadline) {
			t.Fatal("remoteStore did not observe changed keys")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRemoteStoreWaitWatchReadyBlocksUntilBaseline(t *testing.T) {
	dir := shortRuntimeDir(t)
	socket := dir + "/status.sock"
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(socket)
	}()
	var keys [5][32]byte
	for i := 1; i < 5; i++ {
		keys[i][0] = byte(i)
	}
	line, err := json.Marshal(watchLineFor(7, keys))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		time.Sleep(200 * time.Millisecond)
		_, _ = conn.Write(append(line, '\n'))
		time.Sleep(500 * time.Millisecond)
	}()
	rs := &remoteStore{agentID: "agent-watch-wait", socket: socket, timeout: time.Second, ready: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rs.watchLoop(ctx)
	start := time.Now()
	if err := rs.waitWatchReady(ctx, 2*time.Second); err != nil {
		t.Fatalf("waitWatchReady: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("watch baseline accepted before initial line arrived: %v", elapsed)
	}
	if v, got := rs.VersionAndKeys(); v != 7 || got != keys {
		t.Fatalf("baseline = (%d,%x), want (7,%x)", v, got, keys)
	}
}

func TestRemoteStoreWatchRejectsReplacedEndpointSocket(t *testing.T) {
	dir := shortRuntimeDir(t)
	cfg := Config{
		AgentID:              "agent-watch-replace",
		Listen:               "127.0.0.1:0",
		RuntimeDir:           dir,
		Retention:            Duration(time.Hour),
		ProcessCheckInterval: Duration(50 * time.Millisecond),
		PersistInterval:      Duration(50 * time.Millisecond),
	}
	epA, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("Start A: %v", err)
	}
	epA.Store().SetProgress(endpoint.Progress{Phase: "endpoint-a"})
	socket := LayoutFor(dir, cfg.AgentID).StatusSocket
	rs := &remoteStore{agentID: cfg.AgentID, socket: socket, timeout: time.Second, ready: make(chan struct{})}
	rs.bindSocket()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rs.watchLoop(ctx)
	if err := rs.waitWatchReady(ctx, 2*time.Second); err != nil {
		t.Fatalf("initial watch baseline: %v", err)
	}
	vA, keysA := rs.VersionAndKeys()
	if vA == 0 {
		t.Fatal("initial watch baseline had zero version")
	}
	epA.Stop()
	_ = epA.Wait()

	epB, err := Start(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer func() { epB.Stop(); _ = epB.Wait() }()
	epB.Store().SetProgress(endpoint.Progress{Phase: "endpoint-b"})
	vB, keysB := epB.Store().VersionAndKeys()
	time.Sleep(350 * time.Millisecond)
	vNow, keysNow := rs.VersionAndKeys()
	if vNow == vB && keysNow == keysB {
		t.Fatalf("watch crossed to replacement endpoint: (%d,%x)", vNow, keysNow)
	}
	if vNow != vA || keysNow != keysA {
		t.Fatalf("watch keys changed from old endpoint: got (%d,%x), want (%d,%x)", vNow, keysNow, vA, keysA)
	}
	if snap := rs.Snapshot(); snap.Availability.Effective != endpoint.StateUnknown {
		t.Fatalf("snapshot crossed to replacement endpoint: %+v", snap)
	}
}
