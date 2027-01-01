package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

func TestTCPOwnerTableLookup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ca := server.RemoteAddr().(*net.TCPAddr)
	sa := server.LocalAddr().(*net.TCPAddr)

	row := tcpOwnerRow{
		State:      5,
		LocalIP:    ca.IP,
		LocalPort:  ca.Port,
		RemoteIP:   sa.IP,
		RemotePort: sa.Port,
		OwningPID:  4242,
	}
	table := buildTCPOwnerTable([]tcpOwnerRow{row})
	pid, err := lookupTCPPeerPIDFromConn(server, table)
	if err != nil || pid != 4242 {
		t.Fatalf("lookup = (%d, %v), want 4242", pid, err)
	}

	other := row
	other.OwningPID = 5252
	ambiguous := buildTCPOwnerTable([]tcpOwnerRow{row, other})
	if _, err := lookupTCPPeerPIDFromConn(server, ambiguous); !errors.Is(err, errPeerLookupAmbiguous) {
		t.Fatalf("ambiguous lookup error = %v", err)
	}

	none := buildTCPOwnerTable([]tcpOwnerRow{{
		LocalIP: ca.IP, LocalPort: ca.Port + 1, RemoteIP: sa.IP, RemotePort: sa.Port, OwningPID: 9,
	}})
	if _, err := lookupTCPPeerPIDFromConn(server, none); !errors.Is(err, errPeerLookupNotFound) {
		t.Fatalf("missing lookup error = %v", err)
	}
	if _, err := lookupTCPPeerPIDFromConn(server, []byte{1, 0, 0, 0}); !errors.Is(err, errPeerLookupUnavailable) {
		t.Fatalf("truncated lookup error = %v", err)
	}
	if _, err := lookupTCPPeerPIDFromConn(server, []byte{1}); !errors.Is(err, errPeerLookupUnavailable) {
		t.Fatalf("short lookup error = %v", err)
	}
}

type tcpTestObserver struct {
	recordPath string
	record     ObserverRecord
	tokenFile  string
	cancel     context.CancelFunc
	done       chan struct{}
	runErr     error
	stateDir   string
}

func startTCPTestObserver(t *testing.T, ep *attRecordServer, agentID string, reader IdentityReader, tune func(*AttachConfig)) *tcpTestObserver {
	t.Helper()
	stateDir := t.TempDir()
	runtimeDir := t.TempDir()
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
		PollInterval:        40 * time.Millisecond,
		ShimHelloTimeout:    time.Second,
		ReconnectBase:       30 * time.Millisecond,
		ReconnectMax:        100 * time.Millisecond,
		DialTimeout:         300 * time.Millisecond,
		ProgressMinInterval: 20 * time.Millisecond,
		EventsStaleAfter:    500 * time.Millisecond,
		testTransport:       "tcp",
	}
	if tune != nil {
		tune(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	obs := &tcpTestObserver{
		cancel:   cancel,
		done:     done,
		stateDir: stateDir,
	}
	go func() {
		obs.runErr = RunAttach(ctx, cfg)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	recordPath := attachRecordPath(stateDir, agentID)
	waitForAtt(t, 3*time.Second, "tcp discovery record", func() bool {
		_, err := os.Lstat(recordPath)
		return err == nil
	})
	rec, err := ReadObserverRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if rec.TokenFile == nil {
		t.Fatal("tcp discovery record has no token_file")
	}
	obs.recordPath = recordPath
	obs.record = rec
	obs.tokenFile = *rec.TokenFile
	return obs
}

func tcpDialAndHello(t *testing.T, rec ObserverRecord, transportToken string, hello map[string]any) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", rec.Address, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	if _, err := conn.Write([]byte(transportToken + "\n")); err != nil {
		_ = conn.Close()
		t.Fatalf("write transport token: %v", err)
	}
	pid := os.Getpid()
	if hello != nil {
		if v, ok := hello["pid"].(int); ok {
			pid = v
		}
	}
	prelude, _ := json.Marshal(map[string]any{"type": "shim_pid", "v": 1, "pid": pid})
	if _, err := conn.Write(append(prelude, '\n')); err != nil {
		_ = conn.Close()
		t.Fatalf("write shim pid prelude: %v", err)
	}
	if hello != nil {
		line, _ := json.Marshal(hello)
		if _, err := conn.Write(append(line, '\n')); err != nil {
			_ = conn.Close()
			t.Fatalf("write shim hello: %v", err)
		}
	}
	return conn, bufio.NewReader(conn)
}

func writeTCPShimPrelude(t *testing.T, conn net.Conn, pid int) {
	t.Helper()
	prelude, _ := json.Marshal(map[string]any{"type": "shim_pid", "v": 1, "pid": pid})
	if _, err := conn.Write(append(prelude, '\n')); err != nil {
		t.Fatalf("write shim pid prelude: %v", err)
	}
}

// dialObserverShim connects a test shim to the observer using the transport
// recorded by the observer: a Unix socket on Unix or the token-guarded
// loopback TCP listener on Windows.
func dialObserverShim(t *testing.T, rec ObserverRecord, agentID string, pid int) (net.Conn, *bufio.Reader) {
	t.Helper()
	if rec.Transport == "tcp" {
		if rec.TokenFile == nil || strings.TrimSpace(*rec.TokenFile) == "" {
			t.Fatal("TCP discovery record has no token_file")
		}
		raw, err := os.ReadFile(*rec.TokenFile)
		if err != nil {
			t.Fatalf("read event token: %v", err)
		}
		conn, err := net.DialTimeout("tcp", rec.Address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte(strings.TrimSpace(string(raw)) + "\n")); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		writeTCPShimPrelude(t, conn, pid)
		writeShimHello(t, conn, agentID, pid, testShimTokenA)
		return conn, bufio.NewReader(conn)
	}
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	writeShimHello(t, conn, agentID, pid, testShimTokenA)
	return conn, bufio.NewReader(conn)
}

func TestTCPAttachListenerAndShimHandshake(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	myPID := os.Getpid()
	reader.set(myPID, "tok-tcp-proc", true)
	var peerHookCalls int32
	obs := startTCPTestObserver(t, ep, "agent-tcp", reader, func(c *AttachConfig) {
		c.testTCPPeerPID = func(net.Conn) (int, error) {
			atomic.AddInt32(&peerHookCalls, 1)
			return myPID, nil
		}
	})
	rec := obs.record
	if rec.Transport != "tcp" || rec.Address == "" || !strings.HasPrefix(rec.Address, "127.0.0.1:") {
		t.Fatalf("tcp record = %+v", rec)
	}
	if err := validateAttachTCPAddress(rec.Address); err != nil {
		t.Fatal(err)
	}
	tokRaw, err := os.ReadFile(obs.tokenFile)
	if err != nil {
		t.Fatalf("read event token: %v", err)
	}
	transportToken := strings.TrimSpace(string(tokRaw))
	if !validShimToken(transportToken) {
		t.Fatalf("transport token = %q", transportToken)
	}
	assertPrivateFile(t, obs.tokenFile)

	// Wrong transport token is rejected before any shim_hello is read.
	bad, err := net.DialTimeout("tcp", rec.Address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = bad.Write([]byte("deadbeef\n"))
	_ = bad.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := bad.Read(buf); err == nil {
		t.Fatal("wrong transport token connection was not closed")
	}
	_ = bad.Close()

	// Valid transport token but wrong shim token gets a shim_reject token.
	hello := map[string]any{
		"type": "shim_hello", "v": 1, "agent_id": "agent-tcp", "pid": myPID,
		"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": testShimTokenA,
	}
	badHello := map[string]any{
		"type": "shim_hello", "v": 1, "agent_id": "agent-tcp", "pid": myPID,
		"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": strings.Repeat("0", 64),
	}
	badTokConn, badTokReader := tcpDialAndHello(t, rec, transportToken, badHello)
	_ = badTokConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := badTokReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read token rejection: %v", err)
	}
	var rej map[string]any
	_ = json.Unmarshal([]byte(line), &rej)
	if rej["type"] != "shim_reject" || rej["reason"] != "token" {
		t.Fatalf("wrong shim token rejection = %s", line)
	}
	_ = badTokConn.Close()

	// Correct transport token plus shim hello binds and publishes peer_cred.
	conn, r := tcpDialAndHello(t, rec, transportToken, hello)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	welcomeLine, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if !strings.Contains(welcomeLine, `"shim_welcome"`) {
		t.Fatalf("welcome = %s", welcomeLine)
	}
	waitForAtt(t, 3*time.Second, "tcp attach endpoint hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				return true
			}
		}
		return false
	})
	var helloMsg map[string]any
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			helloMsg = m
			break
		}
	}
	if helloMsg["supervision"] != "external" || helloMsg["identity_source"] != "peer_cred" {
		t.Fatalf("tcp attach hello = %v", helloMsg)
	}
	if helloMsg["agent_pid"] != float64(myPID) || helloMsg["agent_start"] != "tok-tcp-proc" {
		t.Fatalf("tcp attach identity = %v", helloMsg)
	}
	if atomic.LoadInt32(&peerHookCalls) == 0 {
		t.Fatal("injected TCP peer pid lookup was not called")
	}
	if _, err := conn.Write([]byte(`{"type":"shim_ping","seq":3}` + "\n")); err != nil {
		t.Fatal(err)
	}
	waitForAtt(t, 3*time.Second, "tcp shim ping heartbeat", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "heartbeat" && m["shim_seq"] == float64(3) {
				return true
			}
		}
		return false
	})

	obs.cancel()
	select {
	case <-obs.done:
		if obs.runErr != nil {
			t.Fatalf("RunAttach: %v", obs.runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunAttach did not stop")
	}
	if _, err := os.Lstat(obs.recordPath); !os.IsNotExist(err) {
		t.Fatalf("tcp record still exists after shutdown: %v", err)
	}
	if _, err := os.Lstat(obs.tokenFile); !os.IsNotExist(err) {
		t.Fatalf("event token still exists after shutdown: %v", err)
	}
}

func TestTCPAttachLookupFailureAndTokenSource(t *testing.T) {
	t.Run("lookup failure fails closed without token source", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		myPID := os.Getpid()
		reader.set(myPID, "tok-lookup", true)
		obs := startTCPTestObserver(t, ep, "agent-lookup-fail", reader, func(c *AttachConfig) {
			c.testTCPPeerPID = func(net.Conn) (int, error) {
				return 0, errPeerLookupUnavailable
			}
		})
		tokRaw, _ := os.ReadFile(obs.tokenFile)
		conn, err := net.DialTimeout("tcp", obs.record.Address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		line := []byte(strings.TrimSpace(string(tokRaw)) + "\n")
		_, _ = conn.Write(line)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("lookup failure did not close the connection")
		}
		time.Sleep(80 * time.Millisecond)
		if len(ep.snapshot()) != 0 {
			t.Fatalf("lookup failure published adapter messages: %+v", ep.snapshot())
		}
	})

	t.Run("token source requires corroboration and reports token", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		myPID := os.Getpid()
		reader.set(myPID, "tok-token-src", true)
		var allow int32
		var lookupCalls int32
		var supervisorCalls int32
		var gotPID int32
		obs := startTCPTestObserver(t, ep, "agent-token-src", reader, func(c *AttachConfig) {
			c.IdentitySource = "token"
			c.Corroborate = CorroborateOff
			c.HarnessRef = "hermes"
			c.testTCPPeerPID = func(net.Conn) (int, error) {
				atomic.AddInt32(&lookupCalls, 1)
				return 0, errPeerLookupUnavailable
			}
			c.Supervisor = SupervisorReaderFunc(func(pid int, ref string) (bool, error) {
				atomic.AddInt32(&supervisorCalls, 1)
				atomic.StoreInt32(&gotPID, int32(pid))
				return atomic.LoadInt32(&allow) == 1, nil
			})
		})
		tokRaw, _ := os.ReadFile(obs.tokenFile)
		transportToken := strings.TrimSpace(string(tokRaw))
		hello := map[string]any{
			"type": "shim_hello", "v": 1, "agent_id": "agent-token-src", "pid": myPID,
			"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": testShimTokenA,
		}
		conn, r := tcpDialAndHello(t, obs.record, transportToken, hello)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read token-source rejection: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
			t.Fatalf("uncorroborated token source rejection = %s", line)
		}
		_ = conn.Close()

		atomic.StoreInt32(&allow, 1)
		conn2, r2 := tcpDialAndHello(t, obs.record, transportToken, hello)
		defer conn2.Close()
		_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
		welcome, err := r2.ReadString('\n')
		if err != nil || !strings.Contains(welcome, `"shim_welcome"`) {
			t.Fatalf("welcome = %q err=%v", welcome, err)
		}
		waitForAtt(t, 3*time.Second, "token source endpoint hello", func() bool {
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" {
					return true
				}
			}
			return false
		})
		var helloMsg map[string]any
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" {
				helloMsg = m
				break
			}
		}
		if helloMsg["identity_source"] != "token" || helloMsg["identity_corroborated"] != true {
			t.Fatalf("token source hello = %v", helloMsg)
		}
		if atomic.LoadInt32(&lookupCalls) != 0 {
			t.Fatalf("token source used TCP peer lookup %d times", lookupCalls)
		}
		if atomic.LoadInt32(&supervisorCalls) < 2 {
			t.Fatalf("supervisor calls = %d, want at least 2", supervisorCalls)
		}
		if atomic.LoadInt32(&gotPID) != int32(myPID) {
			t.Fatalf("supervisor corroborate pid = %d, want %d", gotPID, myPID)
		}
	})

	t.Run("T0 T1 bracket mismatch rejects", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		myPID := os.Getpid()
		reader.script(myPID, "tok-first", "tok-second")
		obs := startTCPTestObserver(t, ep, "agent-tcp-bracket", reader, func(c *AttachConfig) {
			c.testTCPPeerPID = func(net.Conn) (int, error) { return myPID, nil }
		})
		tokRaw, _ := os.ReadFile(obs.tokenFile)
		hello := map[string]any{
			"type": "shim_hello", "v": 1, "agent_id": "agent-tcp-bracket", "pid": myPID,
			"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": testShimTokenA,
		}
		conn, r := tcpDialAndHello(t, obs.record, strings.TrimSpace(string(tokRaw)), hello)
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read bracket rejection: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
			t.Fatalf("T0/T1 mismatch rejection = %s", line)
		}
		time.Sleep(60 * time.Millisecond)
		if len(ep.snapshot()) != 0 {
			t.Fatalf("T0/T1 mismatch published adapter messages: %+v", ep.snapshot())
		}
	})

	t.Run("token source captures T0 before hello bytes and T1 after", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := &signalingIdentityReader{
			fakeIdentityReader: newFakeReader(),
			first:              make(chan struct{}),
		}
		myPID := os.Getpid()
		reader.script(myPID, "tok-token-bracket")
		obs := startTCPTestObserver(t, ep, "agent-tcp-token-bracket", reader, func(c *AttachConfig) {
			c.IdentitySource = "token"
			c.HarnessRef = "hermes"
			c.Supervisor = SupervisorReaderFunc(func(int, string) (bool, error) { return true, nil })
		})
		tokRaw, _ := os.ReadFile(obs.tokenFile)
		conn, err := net.DialTimeout("tcp", obs.record.Address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(strings.TrimSpace(string(tokRaw)) + "\n")); err != nil {
			t.Fatal(err)
		}
		writeTCPShimPrelude(t, conn, myPID)
		// T0 must be captured before any shim_hello bytes are sent.
		select {
		case <-reader.first:
		case <-time.After(time.Second):
			t.Fatal("token mode did not read T0 before shim_hello bytes")
		}
		hello := map[string]any{
			"type": "shim_hello", "v": 1, "agent_id": "agent-tcp-token-bracket", "pid": myPID,
			"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": testShimTokenA,
		}
		line, _ := json.Marshal(hello)
		if _, err := conn.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(conn)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		welcome, err := r.ReadString('\n')
		if err != nil || !strings.Contains(welcome, `"shim_welcome"`) {
			t.Fatalf("token bracket welcome = %q err=%v", welcome, err)
		}
		if atomic.LoadInt32(&reader.calls) < 2 {
			t.Fatalf("token bracket identity reads = %d, want at least 2", atomic.LoadInt32(&reader.calls))
		}
	})

	t.Run("token source rejects prelude and hello pid disagreement", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		myPID := os.Getpid()
		reader.set(myPID, "tok-prelude-mismatch", true)
		obs := startTCPTestObserver(t, ep, "agent-tcp-prelude", reader, func(c *AttachConfig) {
			c.IdentitySource = "token"
			c.HarnessRef = "hermes"
			c.Supervisor = SupervisorReaderFunc(func(int, string) (bool, error) { return true, nil })
		})
		tokRaw, _ := os.ReadFile(obs.tokenFile)
		conn, err := net.DialTimeout("tcp", obs.record.Address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(strings.TrimSpace(string(tokRaw)) + "\n")); err != nil {
			t.Fatal(err)
		}
		writeTCPShimPrelude(t, conn, myPID+1)
		hello := map[string]any{
			"type": "shim_hello", "v": 1, "agent_id": "agent-tcp-prelude", "pid": myPID,
			"harness_version": "1.0.6", "plugin_version": "0.1.0", "shim_token": testShimTokenA,
		}
		line, _ := json.Marshal(hello)
		if _, err := conn.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(conn)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rejLine, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read prelude mismatch rejection: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(rejLine), &rej)
		if rej["type"] != "shim_reject" {
			t.Fatalf("prelude mismatch response = %s", rejLine)
		}
	})
}

func TestWindowsGlobAndSupervisorReader(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{`C:\Hermes\python.exe`, `c:\hermes\python.exe`, true},
		{`C:\Hermes\*.exe`, `C:\Hermes\python.exe`, true},
		{`C:\Hermes\py?hon.exe`, `C:\Hermes\python.exe`, true},
		{`C:\Hermes\*.exe`, `C:\Other\python.exe`, false},
		{`*python.exe`, `C:\Hermes\Python.EXE`, true},
	}
	for _, tc := range cases {
		if got := windowsGlobMatch(tc.pattern, tc.name); got != tc.want {
			t.Errorf("windowsGlobMatch(%q, %q) = %v, want %v", tc.pattern, tc.name, got, tc.want)
		}
	}
	reader := &WindowsSupervisorReader{ImageGlob: `C:\Hermes\*.exe`}
	reader.ProcessImage = func(pid int) (string, error) {
		if pid != 77 {
			t.Fatalf("pid = %d, want 77", pid)
		}
		return `c:\hermes\python.exe`, nil
	}
	reader.CheckUser = func(pid int) error { return nil }
	ok, err := reader.Corroborate(77, "hermes")
	if err != nil || !ok {
		t.Fatalf("Corroborate = (%v, %v)", ok, err)
	}
	reader.ImageGlob = ""
	if _, err := reader.Corroborate(77, "hermes"); err == nil {
		t.Fatal("Corroborate without harness image succeeded")
	}
}

func windowsTestConfig(base string) ObserverServiceConfig {
	return ObserverServiceConfig{
		AgentID:       "agent-build",
		ServiceName:   "agentstatus",
		RuntimeDir:    filepath.Join(base, "runtime"),
		AdapterSocket: filepath.Join(base, "runtime", "agents", "agent-build", "adapter.sock"),
		ShimTokenFile: filepath.Join(base, "state", "agents", "agent-build", "shim-token"),
		HarnessRef:    "hermes",
		HarnessImage:  `C:\Hermes\python.exe`,
		StateDir:      filepath.Join(base, "state"),
		Binary:        `C:\Users\ops\AppData\Local\Programs\agentstatus\agentstatus.exe`,
		HomeDir:       filepath.Join(base, "home"),
		WindowsUser:   `DOMAIN\ops`,
		LocalAppData:  filepath.Join(base, "localappdata"),
		Platform:      "windows",
	}
}

func logonTriggerChildOrder(t *testing.T, xmlText string) []string {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(xmlText))
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToUpper(charset) {
		case "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-8":
			// xmlText is already decoded Go text; the declaration only
			// describes the on-disk Task Scheduler file encoding.
			return input, nil
		default:
			return nil, errors.New("unsupported XML charset " + charset)
		}
	}
	var stack []string
	var order []string
	inLogon := false
	logonDepth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("task XML is not well-formed: %v\n%s", err, xmlText)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			stack = append(stack, v.Name.Local)
			if len(stack) >= 2 && stack[len(stack)-2] == "Triggers" && v.Name.Local == "LogonTrigger" {
				inLogon = true
				logonDepth = len(stack)
			} else if inLogon && len(stack) == logonDepth+1 {
				order = append(order, v.Name.Local)
			}
		case xml.EndElement:
			if inLogon && len(stack) == logonDepth && stack[len(stack)-1] == "LogonTrigger" {
				inLogon = false
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return order
}

func TestRenderWindowsTaskXML(t *testing.T) {
	base := t.TempDir()
	cfg := windowsTestConfig(base)
	xmlText, err := RenderWindowsTaskXML(cfg)
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML: %v", err)
	}
	for _, want := range []string{
		`<?xml version="1.0" encoding="UTF-16"?>`,
		"<LogonTrigger>",
		"<UserId>DOMAIN\\ops</UserId>",
		"<Repetition>",
		"<Interval>PT1M</Interval>",
		"<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		"<RestartOnFailure>",
		"<Count>999</Count>",
		"<Command>C:\\Users\\ops\\AppData\\Local\\Programs\\agentstatus\\agentstatus.exe</Command>",
		"--agent-id agent-build",
		"--harness-image",
		"--corroborate preferred",
	} {
		if !strings.Contains(xmlText, want) {
			t.Fatalf("task XML missing %q:\n%s", want, xmlText)
		}
	}
	if strings.Contains(xmlText, "--identity-source") {
		t.Fatalf("default task XML unexpectedly contains --identity-source:\n%s", xmlText)
	}
	if got := logonTriggerChildOrder(t, xmlText); strings.Join(got, ",") != "Enabled,Repetition,UserId" {
		t.Fatalf("LogonTrigger child order = %v, want [Enabled Repetition UserId]\n%s", got, xmlText)
	}
	tokenCfg := windowsTestConfig(base)
	tokenCfg.IdentitySource = "token"
	tokenXML, err := RenderWindowsTaskXML(tokenCfg)
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML explicit token: %v", err)
	}
	if !strings.Contains(tokenXML, "--identity-source token") {
		t.Fatalf("explicit token task XML missing --identity-source token:\n%s", tokenXML)
	}
	if got := logonTriggerChildOrder(t, tokenXML); strings.Join(got, ",") != "Enabled,Repetition,UserId" {
		t.Fatalf("explicit token LogonTrigger child order = %v", got)
	}
	if strings.Contains(xmlText, "cmd.exe") || strings.Contains(xmlText, "powershell") {
		t.Fatalf("task XML uses a wrapper:\n%s", xmlText)
	}
	if cfg.WindowsTaskName() != `\agentstatus\observer-agent-build` {
		t.Fatalf("task name = %q", cfg.WindowsTaskName())
	}
	if cfg.WindowsTaskXMLPath() != filepath.Join(base, "state", "agents", "agent-build", "observer-task.xml") {
		t.Fatalf("task XML path = %q", cfg.WindowsTaskXMLPath())
	}
	// Default platform Windows values: preferred corroboration, binary under
	// LOCALAPPDATA, and default state/runtime under LOCALAPPDATA.
	local := filepath.Join(base, "localappdata")
	cfg2 := ObserverServiceConfig{
		AgentID:       "agent-default",
		ServiceName:   "agentstatus",
		RuntimeDir:    filepath.Join(local, "agentstatus", "runtime"),
		AdapterSocket: filepath.Join(local, "agentstatus", "runtime", "agents", "agent-default", "adapter.sock"),
		ShimTokenFile: filepath.Join(local, "agentstatus", "agents", "agent-default", "shim-token"),
		HarnessRef:    "hermes",
		HomeDir:       filepath.Join(base, "home"),
		LocalAppData:  local,
		Platform:      "windows",
	}
	if err := cfg2.withDefaults(); err != nil {
		t.Fatal(err)
	}
	if cfg2.Corroborate != CorroboratePreferred {
		t.Fatalf("Windows default corroborate = %q", cfg2.Corroborate)
	}
	if cfg2.Binary != WindowsDefaultBinaryPath(local) {
		t.Fatalf("Windows default binary = %q, want %q", cfg2.Binary, WindowsDefaultBinaryPath(local))
	}
	if !strings.HasPrefix(cfg2.Binary, filepath.Join(local, "Programs", "agentstatus")) {
		t.Fatalf("Windows default binary not under LOCALAPPDATA: %q", cfg2.Binary)
	}
}

func TestInstallObserverWindowsPlanInstallAndSystemScope(t *testing.T) {
	base := t.TempDir()
	cfg := windowsTestConfig(base)
	var out strings.Builder
	var cmds []string
	res, err := InstallObserverService(InstallObserverOptions{
		Config: cfg, Plan: true, Start: true, Out: &out,
		Runner: makeRunner(&cmds, ""),
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("plan ran commands: %v", cmds)
	}
	if res.TargetPath != cfg.WindowsTaskXMLPath() {
		t.Fatalf("plan target = %q", res.TargetPath)
	}
	if _, err := os.Lstat(filepath.Dir(res.TargetPath)); !os.IsNotExist(err) {
		t.Fatalf("plan wrote XML directory: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"file: " + res.TargetPath,
		"<Task version=\"1.4\"",
		"command: schtasks /Create /TN \\agentstatus\\observer-agent-build /XML " + res.TargetPath,
		"command: schtasks /Run /TN \\agentstatus\\observer-agent-build",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan output missing %q:\n%s", want, text)
		}
	}

	// Actual install writes the XML and registers/starts with schtasks.
	cmds = nil
	out.Reset()
	res, err = InstallObserverService(InstallObserverOptions{
		Config: cfg, Start: true, Out: &out,
		Runner: makeRunner(&cmds, ""),
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if !res.Changed {
		t.Fatal("first install did not report changed")
	}
	data, err := os.ReadFile(res.TargetPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xFE {
		t.Fatalf("installed XML is not UTF-16LE with BOM: %x", data[:min(len(data), 4)])
	}
	installedXML, err := decodeWindowsTaskXML(data)
	if err != nil {
		t.Fatalf("decoding installed XML: %v", err)
	}
	if !strings.Contains(installedXML, "<LogonTrigger>") {
		t.Fatalf("installed XML = %s", installedXML)
	}
	if len(cmds) != 2 ||
		!strings.HasPrefix(cmds[0], "schtasks /Create /TN \\agentstatus\\observer-agent-build /XML ") ||
		cmds[1] != "schtasks /Run /TN \\agentstatus\\observer-agent-build" {
		t.Fatalf("install commands = %v", cmds)
	}
	if strings.Contains(cmds[0], " /F") {
		t.Fatalf("non-force install used /F: %v", cmds[0])
	}

	// Idempotent rerun probes task existence and skips create/run.
	cmds = nil
	res, err = InstallObserverService(InstallObserverOptions{
		Config: cfg, Start: true, Out: &out,
		Runner: makeRunner(&cmds, ""),
	})
	if err != nil {
		t.Fatalf("repeat install: %v", err)
	}
	if res.Changed {
		t.Fatal("repeat install reported changed")
	}
	if len(cmds) != 1 || !strings.HasPrefix(cmds[0], "schtasks /Query /TN \\agentstatus\\observer-agent-build") {
		t.Fatalf("repeat commands = %v", cmds)
	}

	// A faulty existing definition requires --force, which uses /F.
	if err := os.WriteFile(res.TargetPath, []byte("<Task>foreign</Task>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallObserverService(InstallObserverOptions{
		Config: cfg, Start: true, Out: &out, Runner: makeRunner(&cmds, ""),
	}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("conflicting definition error = %v", err)
	}
	cmds = nil
	if _, err := InstallObserverService(InstallObserverOptions{
		Config: cfg, Start: true, Force: true, Out: &out, Runner: makeRunner(&cmds, ""),
	}); err != nil {
		t.Fatalf("force install: %v", err)
	}
	if len(cmds) != 2 || !strings.Contains(cmds[0], " /F") {
		t.Fatalf("force commands = %v", cmds)
	}

	// schtasks failure is reported with the task name.
	baseFail := t.TempDir()
	cfgFail := windowsTestConfig(baseFail)
	cmds = nil
	_, err = InstallObserverService(InstallObserverOptions{
		Config: cfgFail, Start: true, Out: &out,
		Runner: makeRunner(&cmds, "schtasks /Create"),
	})
	if err == nil || !strings.Contains(err.Error(), "scheduled task") || !strings.Contains(err.Error(), "schtasks") {
		t.Fatalf("schtasks failure error = %v", err)
	}

	// System scope writes and runs nothing, printing the XML and commands.
	baseSys := t.TempDir()
	cfgSys := windowsTestConfig(baseSys)
	cfgSys.Scope = ObserverServiceScopeSystem
	cmds = nil
	out.Reset()
	res, err = InstallObserverService(InstallObserverOptions{
		Config: cfgSys, Start: true, Out: &out,
		Runner: makeRunner(&cmds, ""),
	})
	if err != nil {
		t.Fatalf("system scope: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("system scope ran commands: %v", cmds)
	}
	if _, err := os.Lstat(cfgSys.WindowsTaskXMLPath()); !os.IsNotExist(err) {
		t.Fatalf("system scope wrote task XML: %v", err)
	}
	for _, want := range []string{
		"file: " + cfgSys.WindowsTaskXMLPath(),
		"<LogonTrigger>",
		"schtasks /Create /TN \\agentstatus\\observer-agent-build",
		"schtasks /Run /TN \\agentstatus\\observer-agent-build",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("system scope output missing %q:\n%s", want, out.String())
		}
	}
	if len(res.Commands) != 2 {
		t.Fatalf("system scope result commands = %v", res.Commands)
	}
}

func TestMigrateWindowsPathsAndRunsSchtasksOnlyWhenStarting(t *testing.T) {
	base := t.TempDir()
	local := filepath.Join(base, "localappdata")
	pluginDir := filepath.Join(local, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "__init__.py"), []byte("# shim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	var out strings.Builder
	var cmds []string
	opts := MigrateOptions{
		AgentID:      "agent-win-mig",
		Plan:         true,
		PluginDir:    "",
		HarnessRef:   "hermes",
		ServiceName:  "agentstatus",
		WindowsUser:  `DOMAIN\ops`,
		HomeDir:      home,
		LocalAppData: local,
		Platform:     "windows",
		Out:          &out,
		Runner:       makeRunner(&cmds, ""),
	}
	res, err := RunMigrate(opts)
	if err != nil {
		t.Fatalf("plan migrate: %v", err)
	}
	if res.PluginConfigPath != filepath.Join(pluginDir, "observer-shim.json") {
		t.Fatalf("Windows plugin config path = %q", res.PluginConfigPath)
	}
	if res.ServicePath != filepath.Join(local, "agentstatus", "agents", "agent-win-mig", "observer-task.xml") {
		t.Fatalf("Windows service path = %q", res.ServicePath)
	}
	if res.TokenPath != filepath.Join(local, "agentstatus", "agents", "agent-win-mig", "shim-token") {
		t.Fatalf("Windows token path = %q", res.TokenPath)
	}
	if len(cmds) != 0 {
		t.Fatalf("plan ran commands: %v", cmds)
	}
	if strings.Contains(out.String(), "schtasks /Run") {
		t.Fatalf("plan without --start-observer listed run:\n%s", out.String())
	}
	for _, want := range []string{
		"target file: " + filepath.Join(pluginDir, "observer-shim.json"),
		`--harness-ref hermes`,
		"schtasks /Create /TN \\agentstatus\\observer-agent-win-mig",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("plan output missing %q:\n%s", want, out.String())
		}
	}
	for _, p := range []string{filepath.Join(pluginDir, "observer-shim.json"), filepath.Join(local, "agentstatus")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("plan created %s: %v", p, err)
		}
	}

	// Actual migration without start writes plugin config, token and XML, and
	// runs no schtasks command.
	cmds = nil
	out.Reset()
	opts.Plan = false
	res, err = RunMigrate(opts)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("migrate without --start-observer ran: %v", cmds)
	}
	if !res.Changed {
		t.Fatal("first migrate reported unchanged")
	}
	xmlData, err := os.ReadFile(res.ServicePath)
	if err != nil {
		t.Fatal(err)
	}
	migratedXML, err := decodeWindowsTaskXML(xmlData)
	if err != nil {
		t.Fatalf("decoding migrated XML: %v", err)
	}
	if !strings.Contains(migratedXML, "<Command>"+WindowsDefaultBinaryPath(local)+"</Command>") {
		t.Fatalf("migrated XML has wrong binary:\n%s", migratedXML)
	}
	if !strings.Contains(migratedXML, "--corroborate preferred") {
		t.Fatalf("migrated XML missing Windows default corroborate:\n%s", migratedXML)
	}
	if _, err := os.Lstat(filepath.Join(pluginDir, "observer-shim.json")); err != nil {
		t.Fatalf("plugin config not written beside shim: %v", err)
	}
	if _, err := os.Lstat(res.TokenPath); err != nil {
		t.Fatalf("shim token not written: %v", err)
	}

	// Starting on a fresh platform install runs schtasks /Create and /Run.
	base2 := t.TempDir()
	local2 := filepath.Join(base2, "localappdata")
	pluginDir2 := filepath.Join(local2, "hermes", "plugins", "agentstatus")
	if err := os.MkdirAll(pluginDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	cmds = nil
	out.Reset()
	opts2 := MigrateOptions{
		AgentID:       "agent-win-start",
		StartObserver: true,
		HarnessRef:    "hermes",
		ServiceName:   "agentstatus",
		WindowsUser:   `DOMAIN\ops`,
		HomeDir:       filepath.Join(base2, "home"),
		LocalAppData:  local2,
		Platform:      "windows",
		Out:           &out,
		Runner:        makeRunner(&cmds, ""),
	}
	if _, err := RunMigrate(opts2); err != nil {
		t.Fatalf("start migrate: %v", err)
	}
	if len(cmds) != 2 ||
		!strings.Contains(cmds[0], "schtasks /Create /TN \\agentstatus\\observer-agent-win-start") ||
		cmds[1] != "schtasks /Run /TN \\agentstatus\\observer-agent-win-start" {
		t.Fatalf("start migrate commands = %v", cmds)
	}
}

func TestDoctorWindowsTCPRecordAndTaskProbe(t *testing.T) {
	agentID := "agent-win-doctor"
	stateDir := t.TempDir()
	if err := ensureAttachStateRoot(stateDir); err != nil {
		t.Fatal(err)
	}
	agentDir := attachAgentDir(stateDir, agentID)
	if err := ensurePrivateDir(agentDir); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	token, err := adapter.ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeObserverState(attachStatePath(stateDir, agentID), ObserverStateFile{
		ObserverID: strings.Repeat("a", 32), Generation: 1,
		LastIdentity: &PersistedIdentity{PID: pid, StartToken: token},
	}); err != nil {
		t.Fatal(err)
	}
	lock, ok, err := acquireObserverLock(attachLockPath(stateDir, agentID))
	if err != nil || !ok {
		t.Fatalf("acquire lock: %v %v", ok, err)
	}
	defer lock.Close()
	cred, err := socketauth.NewServerCredential(filepath.Join(agentDir, "event"))
	if err != nil {
		t.Fatal(err)
	}
	defer cred.Close()
	tokenFile := socketauth.TokenPath(filepath.Join(agentDir, "event"))
	rec := newObserverRecordTCP(agentID, "127.0.0.1:53122", tokenFile, strings.Repeat("b", 32), "tok", time.Now())
	if err := writeObserverRecord(attachRecordPath(stateDir, agentID), rec); err != nil {
		t.Fatal(err)
	}
	conf := ObserverConf{
		V: 1, AgentID: agentID, ServiceName: "agentstatus", HarnessRef: "hermes",
		HarnessImage: `C:\Hermes\python.exe`, Corroborate: CorroborateOff, IdentitySource: "token",
	}
	if err := writeObserverConf(attachConfPath(stateDir, agentID), conf); err != nil {
		t.Fatal(err)
	}
	snap := map[string]any{
		"supervision": "external", "observation": "full", "identity_source": "token",
		"identity_corroborated": true, "observer_connected": true, "shim_connected": true,
	}
	var taskName string
	supOK := SupervisorReaderFunc(func(pid int, ref string) (bool, error) {
		if pid != os.Getpid() || ref != "hermes" {
			t.Errorf("doctor supervisor corroborate(%d, %q)", pid, ref)
		}
		return true, nil
	})
	report := RunDoctor(DoctorOptions{
		AgentID: agentID, StateDir: stateDir, Platform: "windows", Supervisor: supOK,
		EndpointSnapshot: func() (map[string]any, error) { return snap, nil },
		TaskExists: func(name string) (bool, error) {
			taskName = name
			return true, nil
		},
	})
	if !report.Pass {
		t.Fatalf("windows doctor failed: %+v", report)
	}
	if taskName != `\agentstatus\observer-`+agentID {
		t.Fatalf("task probe name = %q", taskName)
	}
	if !doctorCheck(report, "event_socket").Pass || !doctorCheck(report, "scheduled_task").Pass {
		t.Fatalf("windows doctor checks = %+v", report.Checks)
	}
	// Token identity requires identity_corroborated true; missing, false, or
	// source disagreement must fail the endpoint check.
	for name, badSnap := range map[string]map[string]any{
		"missing corroborated": {
			"supervision": "external", "observation": "full", "identity_source": "token",
			"observer_connected": true, "shim_connected": true,
		},
		"false corroborated": {
			"supervision": "external", "observation": "full", "identity_source": "token",
			"identity_corroborated": false, "observer_connected": true, "shim_connected": true,
		},
		"source disagreement": {
			"supervision": "external", "observation": "full", "identity_source": "peer_cred",
			"identity_corroborated": true, "observer_connected": true, "shim_connected": true,
		},
	} {
		report = RunDoctor(DoctorOptions{
			AgentID: agentID, StateDir: stateDir, Platform: "windows", Supervisor: supOK,
			EndpointSnapshot: func() (map[string]any, error) { return badSnap, nil },
			TaskExists:       func(string) (bool, error) { return true, nil },
		})
		if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
			t.Fatalf("doctor accepted %s token snapshot: %+v", name, report)
		}
	}
	// A peer_cred configuration also rejects a token snapshot.
	peerConf := conf
	peerConf.IdentitySource = "peer_cred"
	if err := writeObserverConf(attachConfPath(stateDir, agentID), peerConf); err != nil {
		t.Fatal(err)
	}
	report = RunDoctor(DoctorOptions{
		AgentID: agentID, StateDir: stateDir, Platform: "windows", Supervisor: supOK,
		EndpointSnapshot: func() (map[string]any, error) { return snap, nil },
		TaskExists:       func(string) (bool, error) { return true, nil },
	})
	if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
		t.Fatalf("doctor accepted snapshot source disagreeing with configured peer_cred: %+v", report)
	}
	if err := writeObserverConf(attachConfPath(stateDir, agentID), conf); err != nil {
		t.Fatal(err)
	}
	report = RunDoctor(DoctorOptions{
		AgentID: agentID, StateDir: stateDir, Platform: "windows", Supervisor: supOK,
		EndpointSnapshot: func() (map[string]any, error) { return snap, nil },
		TaskExists:       func(string) (bool, error) { return false, nil },
	})
	if report.Pass || doctorCheck(report, "scheduled_task").Pass {
		t.Fatalf("doctor passed without scheduled task: %+v", report)
	}
	// Token identity_source is only accepted for Windows.
	report = RunDoctor(DoctorOptions{
		AgentID: agentID, StateDir: stateDir, Platform: "linux",
		EndpointSnapshot: func() (map[string]any, error) { return snap, nil },
	})
	if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
		t.Fatalf("non-Windows doctor accepted token identity source: %+v", report)
	}
	// A loose event token file fails the event_socket check.
	makeFileWorldReadable(t, tokenFile)
	report = RunDoctor(DoctorOptions{
		AgentID: agentID, StateDir: stateDir, Platform: "windows", Supervisor: supOK,
		EndpointSnapshot: func() (map[string]any, error) { return snap, nil },
		TaskExists:       func(string) (bool, error) { return true, nil },
	})
	if report.Pass || doctorCheck(report, "event_socket").Pass {
		t.Fatalf("doctor passed loose event token file: %+v", report)
	}
}

func makeFileWorldReadable(t *testing.T, path string) {
	t.Helper()
	makePathWorldReadable(t, path, 0o644)
}

func makePathWorldReadable(t *testing.T, path string, unixMode os.FileMode) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, unixMode); err != nil {
			t.Fatal(err)
		}
		return
	}
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if _, err := os.Stat(icacls); err != nil {
		var lerr error
		icacls, lerr = exec.LookPath("icacls")
		if lerr != nil {
			t.Skipf("icacls unavailable: %v", lerr)
		}
	}
	if out, err := exec.Command(icacls, path, "/grant", "*S-1-1-0:R").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant failed: %v: %s", err, out)
	}
}

// assertPrivateFile checks owner-only protection using the platform's real
// mechanism: the Windows DACL verifier on Windows (Go file modes do not carry
// Windows ACLs) and the Unix permission bits elsewhere.
func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateFile(path); err != nil {
			t.Fatalf("%s lacks owner-only Windows ACL: %v", path, err)
		}
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %04o, want 0600", path, info.Mode().Perm())
	}
}

// assertPrivateDir checks owner-only directory protection with the Windows
// ACL verifier on Windows and the 0700 mode assertion elsewhere.
func assertPrivateDir(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := socketauth.VerifyPrivateDir(path); err != nil {
			t.Fatalf("%s lacks owner-only Windows directory ACL: %v", path, err)
		}
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("%s mode = %04o, want 0700", path, info.Mode().Perm())
	}
}

type fakeWatcherReader struct {
	*fakeIdentityReader
	exit   chan struct{}
	called int32
	gotPID int32
}

func (f *fakeWatcherReader) WaitExit(pid int, startToken string, stop <-chan struct{}) bool {
	atomic.AddInt32(&f.called, 1)
	atomic.StoreInt32(&f.gotPID, int32(pid))
	select {
	case <-f.exit:
		return true
	case <-stop:
		return false
	}
}

func TestAttachExitWatcherWakesPollLoop(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := &fakeWatcherReader{
		fakeIdentityReader: newFakeReader(),
		exit:               make(chan struct{}),
	}
	myPID := os.Getpid()
	reader.set(myPID, "tok-watch", true)
	rec := startTestObserver(t, ep, "agent-watch", reader, func(c *AttachConfig) {
		c.PollInterval = 10 * time.Second
	})
	conn, r := dialObserverShim(t, rec, "agent-watch", myPID)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"shim_welcome"`) {
		t.Fatalf("welcome = %q err=%v", line, err)
	}
	waitForAtt(t, 2*time.Second, "exit watcher start", func() bool {
		return atomic.LoadInt32(&reader.called) > 0 && atomic.LoadInt32(&reader.gotPID) == int32(myPID)
	})
	reader.setAlive(myPID, false)
	close(reader.exit)
	// The watcher wakes the poll loop well before its 10 s polling interval.
	waitForAtt(t, 2*time.Second, "watcher-triggered exit", func() bool {
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := conn.Read(make([]byte, 16))
		return err != nil
	})
}
