package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/roster"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

type m7RosterFixture struct {
	dir        string
	rosterPath string
	anchorPath string
	certPath   string
	keyPath    string
	pin        string
	coordPriv  ed25519.PrivateKey
	coordPub   ed25519.PublicKey
	nodeAPriv  ed25519.PrivateKey
	nodeAPub   ed25519.PublicKey
	nodeBPriv  ed25519.PrivateKey
	nodeBPub   ed25519.PublicKey
	nodeCPriv  ed25519.PrivateKey
	nodeCPub   ed25519.PublicKey
}

func m7KeyPair(t *testing.T, label string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	sum := sha256.Sum256([]byte("agentstatus-m7-supervisor-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp.Private, kp.Public
}

func m7WriteCert(t *testing.T, dir, prefix string) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentstatus-m7-synthetic"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+"-cert.pem")
	keyPath := filepath.Join(dir, prefix+"-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, pinning.SPKISHA256(cert)
}

func m7NewRosterFixture(t *testing.T, agentIDs []string) *m7RosterFixture {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath, pin := m7WriteCert(t, dir, "m7")
	fx := &m7RosterFixture{
		dir:        dir,
		rosterPath: filepath.Join(dir, "roster.json"),
		anchorPath: filepath.Join(dir, "anchor.json"),
		certPath:   certPath,
		keyPath:    keyPath,
		pin:        pin,
	}
	fx.coordPriv, fx.coordPub = m7KeyPair(t, "coord")
	fx.nodeAPriv, fx.nodeAPub = m7KeyPair(t, "node-a")
	fx.nodeBPriv, fx.nodeBPub = m7KeyPair(t, "node-b")
	fx.nodeCPriv, fx.nodeCPub = m7KeyPair(t, "node-c")
	anchorBytes, err := roster.CanonicalAnchorBytes(&roster.Anchor{
		Version: 1, Threshold: 1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(fx.coordPub), Key: roster.PublicKeyText(fx.coordPub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	fx.writeRoster(t, 1, now.Add(-24*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour), m7Agents(agentIDs, "node-a"), nil)
	return fx
}

func m7Agents(ids []string, node string) []roster.Agent {
	out := make([]roster.Agent, 0, len(ids))
	for _, id := range ids {
		out = append(out, roster.Agent{ID: id, Node: node, Holders: []string{}})
	}
	return out
}

func (fx *m7RosterFixture) writeRoster(t *testing.T, seq int64, issued, notBefore, notAfter time.Time, agents []roster.Agent, creds []roster.Credential) {
	t.Helper()
	if creds == nil {
		ids := make([]string, 0, len(agents))
		for _, a := range agents {
			ids = append(ids, a.ID)
		}
		if len(ids) > 0 {
			creds = []roster.Credential{{
				ID: "cred-read", Node: "node-c", Scope: "read",
				Agents: ids, HolderFor: []string{}, NotBefore: notBefore, NotAfter: notAfter,
			}}
		} else {
			creds = []roster.Credential{}
		}
	}
	r := &roster.Roster{
		Version: 1, Seq: seq, IssuedAt: issued, NotBefore: notBefore, NotAfter: notAfter,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: roster.KeyID(fx.coordPub), Key: roster.PublicKeyText(fx.coordPub),
		}},
		Nodes: []roster.Node{
			{ID: "node-a", Key: roster.PublicKeyText(fx.nodeAPub), Roles: []string{"agent-host"}, Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: []string{fx.pin}},
			{ID: "node-b", Key: roster.PublicKeyText(fx.nodeBPub), Roles: []string{"operator"}, Listen: "node-b.example.net:9443", HasListen: true, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(fx.nodeCPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents:             agents,
		Credentials:        creds,
		RevokedKeys:        []roster.RevokedKey{},
		RevokedCredentials: []roster.RevokedCredential{},
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, fx.coordPriv); err != nil {
		t.Fatal(err)
	}
	data, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.rosterPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(fx.rosterPath, now, now)
}

func m7RosterSupervisor(t *testing.T, fx *m7RosterFixture) (*Supervisor, Options) {
	t.Helper()
	opts := Options{
		ConfigDir:            t.TempDir(),
		RuntimeDir:           shortRuntimeDir(t),
		ServeBinary:          supTestBin,
		TLSCertFile:          fx.certPath,
		TLSKeyFile:           fx.keyPath,
		RosterFile:           fx.rosterPath,
		AnchorFile:           fx.anchorPath,
		NodeID:               "node-a",
		ScopeTable:           map[string]int{"read": 3},
		RoleBaseline:         map[string]int{"operator": 3},
		RosterSkew:           serve.Duration(60 * time.Second),
		NonceCapacity:        4096,
		NoncePerNodeCapacity: 512,
		RequestBodyLimit:     1 << 20,
		BackoffBase:          50 * time.Millisecond,
		BackoffMax:           200 * time.Millisecond,
		FailureWindow:        5 * time.Second,
		FailureThreshold:     10,
		ReadyTimeout:         4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, opts
}

func TestM7G1_4SupervisorAdoptAndRespawnPreserveGoneRetention(t *testing.T) {
	t.Run("adopt", func(t *testing.T) {
		configDir := t.TempDir()
		runtimeDir := shortRuntimeDir(t)
		const agentID = "agent-m7-adopt"
		writeStaticConfig(t, configDir, map[string]any{
			"agent_id":  agentID,
			"harness":   "generic-wrapper",
			"retention": "1h",
		})
		opts := Options{
			ConfigDir:        configDir,
			RuntimeDir:       runtimeDir,
			ServeBinary:      supTestBin,
			BackoffBase:      50 * time.Millisecond,
			BackoffMax:       200 * time.Millisecond,
			FailureWindow:    5 * time.Second,
			FailureThreshold: 10,
			ReadyTimeout:     4 * time.Second,
		}
		s1, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		h1 := startSupervisor(t, s1)
		waitUntil(t, 5*time.Second, "elastic static endpoint running", func() bool {
			e, ok := s1.Index()[agentID]
			return ok && e.Status == StatusRunning && e.PID > 0
		})
		layout := serve.LayoutFor(runtimeDir, agentID)
		cfg, err := serve.LoadConfig(layout.ConfigFile)
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		if !cfg.ReattachOnGone {
			t.Fatal("elastic static config.json did not set reattach_on_gone")
		}
		endpointPID, endpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
		t.Cleanup(func() { killEndpointGroup(endpointPID) })
		oldChild := startSleepChild(t)
		oldStart, _ := adapter.ProcessStartTime(oldChild.Process.Pid)
		oldClient := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-old", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: oldChild.Process.Pid, AgentStart: oldStart,
			},
		})
		if err := oldClient.Connect(); err != nil {
			t.Fatalf("old adapter connect: %v", err)
		}
		oldClient.Close()
		_ = oldChild.Process.Kill()
		_, _ = oldChild.Process.Wait()
		waitUntil(t, 5*time.Second, "old child gone persisted", func() bool {
			data, err := os.ReadFile(layout.StateFile)
			return err == nil && strings.Contains(string(data), `"gone": true`)
		})
		h1.stop()
		if !adapter.ProcessAlive(endpointPID, endpointStart) {
			t.Fatal("endpoint died with first supervisor")
		}

		s2, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s2)
		waitUntil(t, 5*time.Second, "second supervisor adopts gone endpoint", func() bool {
			e, ok := s2.Index()[agentID]
			return ok && e.Status == StatusRunning && e.PID == endpointPID
		})
		newChild := startSleepChild(t)
		newStart, _ := adapter.ProcessStartTime(newChild.Process.Pid)
		newClient := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-new", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: newChild.Process.Pid, AgentStart: newStart,
			},
		})
		if err := newClient.Connect(); err != nil {
			t.Fatalf("reattach after supervisor adopt: %v", err)
		}
		newClient.Close()
		waitUntil(t, 3*time.Second, "adopted endpoint persisted new identity", func() bool {
			data, err := os.ReadFile(layout.StateFile)
			if err != nil {
				return false
			}
			return strings.Contains(string(data), fmt.Sprintf(`"pid": %d`, newChild.Process.Pid)) &&
				strings.Contains(string(data), `"expected_start": "`+newStart+`"`) &&
				!strings.Contains(string(data), `"gone": true`)
		})
	})

	t.Run("respawn", func(t *testing.T) {
		configDir := t.TempDir()
		runtimeDir := shortRuntimeDir(t)
		const agentID = "agent-m7-respawn"
		writeStaticConfig(t, configDir, map[string]any{
			"agent_id":  agentID,
			"harness":   "generic-wrapper",
			"retention": "1h",
		})
		opts := Options{
			ConfigDir:        configDir,
			RuntimeDir:       runtimeDir,
			ServeBinary:      supTestBin,
			BackoffBase:      50 * time.Millisecond,
			BackoffMax:       200 * time.Millisecond,
			FailureWindow:    5 * time.Second,
			FailureThreshold: 10,
			ReadyTimeout:     4 * time.Second,
		}
		s, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		h := startSupervisor(t, s)
		waitUntil(t, 5*time.Second, "elastic static endpoint running", func() bool {
			e, ok := s.Index()[agentID]
			return ok && e.Status == StatusRunning && e.PID > 0
		})
		layout := serve.LayoutFor(runtimeDir, agentID)
		oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
		t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })
		oldChild := startSleepChild(t)
		oldStart, _ := adapter.ProcessStartTime(oldChild.Process.Pid)
		client := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-old", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: oldChild.Process.Pid, AgentStart: oldStart,
			},
		})
		if err := client.Connect(); err != nil {
			t.Fatalf("adapter connect: %v", err)
		}
		client.Close()
		_ = oldChild.Process.Kill()
		_, _ = oldChild.Process.Wait()
		waitUntil(t, 5*time.Second, "gone state persisted", func() bool {
			data, err := os.ReadFile(layout.StateFile)
			return err == nil && strings.Contains(string(data), `"gone": true`)
		})
		raw, err := os.ReadFile(layout.StateFile)
		if err != nil {
			t.Fatal(err)
		}
		var ps endpoint.PersistedState
		if err := json.Unmarshal(raw, &ps); err != nil {
			t.Fatal(err)
		}
		originalGoneAt := ps.GoneAt
		if originalGoneAt.IsZero() || !ps.Gone {
			t.Fatalf("persisted state missing gone metadata: %+v", ps)
		}
		// Restart both processes: stop the supervisor, kill the endpoint, then
		// start a new supervisor which must recover the same generation.
		h.stop()
		killEndpointGroup(oldEndpointPID)
		waitUntil(t, 3*time.Second, "restarted endpoint process dead", func() bool {
			return !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart)
		})
		s2, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s2)
		waitUntil(t, 8*time.Second, "supervisor restarts endpoint after both stopped", func() bool {
			e, ok := s2.Index()[agentID]
			return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldEndpointPID
		})
		idx := s2.Index()[agentID]
		newEndpointPID := idx.PID
		t.Cleanup(func() { killEndpointGroup(newEndpointPID) })
		waitUntil(t, 4*time.Second, "restarted endpoint restores gone state", func() bool {
			data, err := os.ReadFile(layout.StateFile)
			if err != nil {
				return false
			}
			var restored endpoint.PersistedState
			return json.Unmarshal(data, &restored) == nil && restored.Gone && restored.GoneAt.Equal(originalGoneAt)
		})
		newChild := startSleepChild(t)
		newStart, _ := adapter.ProcessStartTime(newChild.Process.Pid)
		reattach := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-new", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: newChild.Process.Pid, AgentStart: newStart,
			},
		})
		if err := reattach.Connect(); err != nil {
			t.Fatalf("reattach after supervisor respawn: %v", err)
		}
		reattach.Close()
		waitUntil(t, 3*time.Second, "respawned endpoint persists new identity", func() bool {
			data, err := os.ReadFile(layout.StateFile)
			if err != nil {
				return false
			}
			return strings.Contains(string(data), fmt.Sprintf(`"pid": %d`, newChild.Process.Pid)) &&
				!strings.Contains(string(data), `"gone": true`)
		})
	})
}

func TestM7G1_6StaticRetentionRespawnsFreshEndpointDynamicRetires(t *testing.T) {
	t.Run("static respawn", func(t *testing.T) {
		configDir := t.TempDir()
		runtimeDir := shortRuntimeDir(t)
		const agentID = "agent-m7-static-retire"
		const token = "tok_m7_static_respawn"
		now := time.Now().UTC().Truncate(time.Second)
		entry := policy.NewEntry("m7-sub", policy.LevelProgress, token, []string{agentID}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
		tokenData, err := json.MarshalIndent([]policy.Entry{entry}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		tokenPath := filepath.Join(t.TempDir(), "tokens.json")
		if err := os.WriteFile(tokenPath, tokenData, 0o600); err != nil {
			t.Fatal(err)
		}
		writeStaticConfig(t, configDir, map[string]any{
			"agent_id":   agentID,
			"harness":    "generic-wrapper",
			"retention":  "300ms",
			"token_file": tokenPath,
		})
		opts := Options{
			ConfigDir:        configDir,
			RuntimeDir:       runtimeDir,
			ServeBinary:      supTestBin,
			BackoffBase:      50 * time.Millisecond,
			BackoffMax:       200 * time.Millisecond,
			FailureWindow:    5 * time.Second,
			FailureThreshold: 10,
			ReadyTimeout:     4 * time.Second,
		}
		s, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s)
		waitUntil(t, 5*time.Second, "static endpoint running", func() bool {
			e, ok := s.Index()[agentID]
			return ok && e.Status == StatusRunning && e.PID > 0 && e.Address != ""
		})
		first := s.Index()[agentID]
		layout := serve.LayoutFor(runtimeDir, agentID)
		oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
		t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })

		// Open a status://self subscription/SSE stream on the old endpoint so
		// the static respawn must close it.
		streamClient := &http.Client{}
		postMCP := func(sessionID, body string) ([]byte, *http.Response) {
			req, err := http.NewRequest(http.MethodPost, first.URL, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("MCP-Protocol-Version", "2025-11-25")
			if sessionID != "" {
				req.Header.Set("Mcp-Session-Id", sessionID)
			}
			resp, err := streamClient.Do(req)
			if err != nil {
				t.Fatalf("MCP POST: %v", err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return raw, resp
		}
		initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-sup-sub","version":"1"}}}`
		initData, initResp := postMCP("", initBody)
		if initResp.StatusCode != http.StatusOK {
			t.Fatalf("old endpoint initialize status=%d body=%s", initResp.StatusCode, initData)
		}
		sessionID := initResp.Header.Get("Mcp-Session-Id")
		if sessionID == "" {
			t.Fatal("old endpoint initialize returned no session id")
		}
		_, _ = postMCP(sessionID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		subData, subResp := postMCP(sessionID, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
		if subResp.StatusCode != http.StatusOK || strings.Contains(string(subData), `"error"`) {
			t.Fatalf("old endpoint subscribe status=%d body=%s", subResp.StatusCode, subData)
		}
		streamCtx, cancelStream := context.WithCancel(context.Background())
		defer cancelStream()
		getReq, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, first.URL, nil)
		getReq.Header.Set("Authorization", "Bearer "+token)
		getReq.Header.Set("Accept", "text/event-stream")
		getReq.Header.Set("Mcp-Session-Id", sessionID)
		getReq.Header.Set("MCP-Protocol-Version", "2025-11-25")
		getResp, err := streamClient.Do(getReq)
		if err != nil {
			t.Fatalf("old endpoint GET stream: %v", err)
		}
		streamReader := bufio.NewReader(getResp.Body)
		if line, err := streamReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
			t.Fatalf("old endpoint initial SSE line = %q err=%v", line, err)
		}
		streamClosed := make(chan struct{})
		go func() {
			defer close(streamClosed)
			_, _ = io.Copy(io.Discard, streamReader)
			_ = getResp.Body.Close()
		}()

		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		c := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-retire", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: child.Process.Pid, AgentStart: start,
			},
		})
		if err := c.Connect(); err != nil {
			t.Fatalf("adapter connect: %v", err)
		}
		c.Close()
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		waitUntil(t, 10*time.Second, "static endpoint respawned fresh same listen", func() bool {
			e, ok := s.Index()[agentID]
			if !ok || e.Status != StatusRunning || e.PID <= 0 || e.PID == oldEndpointPID {
				return false
			}
			return e.Address == first.Address && e.URL == first.URL
		})
		second := s.Index()[agentID]
		t.Cleanup(func() { killEndpointGroup(second.PID) })
		if adapter.ProcessAlive(oldEndpointPID, oldEndpointStart) {
			t.Fatal("old static endpoint process still alive after respawn")
		}
		select {
		case <-streamClosed:
		case <-time.After(3 * time.Second):
			t.Fatal("old endpoint subscription stream stayed open after static respawn")
		}
		if _, err := os.Stat(layout.RetentionMarker); !os.IsNotExist(err) {
			t.Fatalf("retention marker survived static respawn: %v", err)
		}
		data, err := os.ReadFile(layout.StateFile)
		if err != nil {
			t.Fatalf("fresh static state file missing: %v", err)
		}
		state := string(data)
		if strings.Contains(state, `"gone": true`) || strings.Contains(state, fmt.Sprintf(`"pid": %d`, child.Process.Pid)) {
			t.Fatalf("fresh static endpoint retained old state: %s", state)
		}
		newChild := startSleepChild(t)
		newStart, _ := adapter.ProcessStartTime(newChild.Process.Pid)
		nc := adapter.NewClient(adapter.ClientConfig{
			SocketPath: layout.AdapterSocket,
			Hello: adapter.Hello{
				Adapter: "m7-fresh", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
				AgentPID: newChild.Process.Pid, AgentStart: newStart,
			},
		})
		if err := nc.Connect(); err != nil {
			t.Fatalf("fresh static endpoint did not accept new identity: %v", err)
		}
		nc.Close()
	})

	t.Run("dynamic retires", func(t *testing.T) {
		runtimeDir := shortRuntimeDir(t)
		opts := Options{
			ConfigDir:        t.TempDir(),
			RuntimeDir:       runtimeDir,
			ServeBinary:      supTestBin,
			BackoffBase:      50 * time.Millisecond,
			BackoffMax:       200 * time.Millisecond,
			FailureWindow:    5 * time.Second,
			FailureThreshold: 10,
			ReadyTimeout:     4 * time.Second,
		}
		s, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s)
		controlPath := waitControlSocket(t, runtimeDir)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-m7-dyn-retire", AgentPID: child.Process.Pid, AgentStart: start,
			Retention: serve.Duration(300 * time.Millisecond),
		})
		if !resp.OK {
			t.Fatalf("register: %+v", resp)
		}
		layout := serve.LayoutFor(runtimeDir, "agent-m7-dyn-retire")
		pid, _ := readPIDFiles(layout.PidFile, layout.PidStartFile)
		t.Cleanup(func() { killEndpointGroup(pid) })
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		waitUntil(t, 10*time.Second, "dynamic registration retired", func() bool {
			_, ok := s.Index()["agent-m7-dyn-retire"]
			if ok {
				return false
			}
			_, err := os.Stat(layout.AgentDir)
			return os.IsNotExist(err)
		})
	})
}

func TestM7G2_1RosterDefaultsMergeOverridesConflictAndStartupValidation(t *testing.T) {
	fx := m7NewRosterFixture(t, []string{"agent-static"})
	s, _ := m7RosterSupervisor(t, fx)

	reg := Registration{AgentID: "agent-static"}
	if err := s.defaultRegistration(&reg); err != nil {
		t.Fatalf("defaultRegistration: %v", err)
	}
	if reg.RosterFile != fx.rosterPath || reg.AnchorFile != fx.anchorPath || reg.NodeID != "node-a" {
		t.Fatalf("roster defaults not merged: %+v", reg)
	}
	if reg.RosterSkew.Std() != 60*time.Second || reg.NonceCapacity != 4096 ||
		reg.NoncePerNodeCapacity != 512 || reg.RequestBodyLimit != 1<<20 {
		t.Fatalf("roster scalar defaults not merged: %+v", reg)
	}
	if reg.ScopeTable["read"] != 3 || reg.RoleBaseline["operator"] != 3 {
		t.Fatalf("roster map defaults not merged: %+v", reg)
	}
	if reg.TLSCertFile != fx.certPath || reg.TLSKeyFile != fx.keyPath {
		t.Fatalf("TLS defaults not merged: %+v", reg)
	}
	layout := serve.LayoutFor(s.opts.RuntimeDir, reg.AgentID)
	cfg := s.buildServeConfig(reg, layout, "127.0.0.1:8443")
	if cfg.RosterFile != fx.rosterPath || cfg.AnchorFile != fx.anchorPath || cfg.NodeID != "node-a" ||
		cfg.ScopeTable["read"] != 3 || cfg.RoleBaseline["operator"] != 3 ||
		cfg.RosterSkew.Std() != 60*time.Second || cfg.NonceCapacity != 4096 ||
		cfg.NoncePerNodeCapacity != 512 || cfg.RequestBodyLimit != 1<<20 ||
		cfg.TLSCertFile != fx.certPath || cfg.TLSKeyFile != fx.keyPath {
		t.Fatalf("buildServeConfig missed merged roster fields: %+v", cfg)
	}
	if !cfg.ReattachOnGone {
		t.Fatal("elastic static registration did not derive ReattachOnGone")
	}
	pinned := reg
	pinned.AgentPID = 12345
	if pinnedCfg := s.buildServeConfig(pinned, layout, "127.0.0.1:8443"); pinnedCfg.ReattachOnGone {
		t.Fatal("pinned static registration got ReattachOnGone")
	}
	dynamic := reg
	dynamic.Dynamic = true
	if dynamicCfg := s.buildServeConfig(dynamic, layout, "127.0.0.1:8443"); dynamicCfg.ReattachOnGone {
		t.Fatal("dynamic registration got ReattachOnGone")
	}
	if !sameEndpointConfig(reg, reg) {
		t.Fatal("identical registrations compare unequal")
	}
	changed := reg
	changed.ScopeTable = map[string]int{"read": 2}
	if sameEndpointConfig(reg, changed) {
		t.Fatal("changed roster map compares equal")
	}
	changed = reg
	changed.RosterSkew = serve.Duration(30 * time.Second)
	if sameEndpointConfig(reg, changed) {
		t.Fatal("changed roster skew compares equal")
	}

	override := Registration{
		AgentID:              "agent-override",
		RosterFile:           "/other/roster.json",
		AnchorFile:           "/other/anchor.json",
		NodeID:               "node-b",
		ScopeTable:           map[string]int{"observe": 4},
		RoleBaseline:         map[string]int{"agent-host": 2},
		RosterSkew:           serve.Duration(30 * time.Second),
		NonceCapacity:        111,
		NoncePerNodeCapacity: 22,
		RequestBodyLimit:     3333,
		SuppressErrorCodes:   true,
	}
	if err := s.defaultRegistration(&override); err != nil {
		t.Fatalf("override defaultRegistration: %v", err)
	}
	if override.RosterFile != "/other/roster.json" || override.AnchorFile != "/other/anchor.json" ||
		override.NodeID != "node-b" || override.RosterSkew.Std() != 30*time.Second ||
		override.NonceCapacity != 111 || override.NoncePerNodeCapacity != 22 ||
		override.RequestBodyLimit != 3333 || !override.SuppressErrorCodes {
		t.Fatalf("per-registration overrides not applied: %+v", override)
	}
	if len(override.ScopeTable) != 1 || override.ScopeTable["observe"] != 4 || override.ScopeTable["read"] != 0 {
		t.Fatalf("non-nil override map did not replace default map: %+v", override.ScopeTable)
	}
	if len(override.RoleBaseline) != 1 || override.RoleBaseline["agent-host"] != 2 {
		t.Fatalf("role baseline override map did not replace default: %+v", override.RoleBaseline)
	}

	tokenReg := Registration{AgentID: "agent-token", TokenFile: "/etc/agentstatus/tokens.json"}
	if err := s.defaultRegistration(&tokenReg); err != nil {
		t.Fatalf("static token defaultRegistration: %v", err)
	}
	if tokenReg.RosterFile != "" || tokenReg.AnchorFile != "" || tokenReg.NodeID != "" ||
		tokenReg.ScopeTable != nil || tokenReg.RoleBaseline != nil || tokenReg.RosterSkew != 0 ||
		tokenReg.NonceCapacity != 0 || tokenReg.NoncePerNodeCapacity != 0 || tokenReg.RequestBodyLimit != 0 {
		t.Fatalf("explicit TokenFile did not suppress inherited roster defaults: %+v", tokenReg)
	}
	policyToken := Registration{AgentID: "agent-policy-token", Policy: &serve.PolicyRef{Backend: "static-token", Path: "/etc/agentstatus/tokens.json"}}
	if err := s.defaultRegistration(&policyToken); err != nil {
		t.Fatalf("policy token defaultRegistration: %v", err)
	}
	if policyToken.RosterFile != "" || policyToken.AnchorFile != "" || policyToken.NodeID != "" {
		t.Fatalf("explicit token Policy did not suppress inherited roster defaults: %+v", policyToken)
	}

	conflict := Registration{AgentID: "agent-conflict", TokenFile: "/tmp/tokens.json", RosterFile: fx.rosterPath}
	if err := s.defaultRegistration(&conflict); err == nil {
		t.Fatal("token+roster conflict was not rejected")
	}
	conflict2 := Registration{AgentID: "agent-conflict-2", TokenFile: "/tmp/tokens.json", Policy: &serve.PolicyRef{Backend: "roster", RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath, NodeID: "node-a"}}
	if err := s.defaultRegistration(&conflict2); err == nil {
		t.Fatal("policy roster + token conflict was not rejected")
	}

	// Simultaneous token and roster defaults are rejected at startup.
	tokenDefaultOpts := s.opts
	tokenDefaultOpts.TokenFile = "/etc/agentstatus/default-tokens.json"
	if _, err := New(tokenDefaultOpts); err == nil {
		t.Fatal("supervisor accepted simultaneous token and roster defaults")
	}
	// A token default is not inherited by an explicitly roster-selected
	// registration when only the token default is configured.
	tokenDefaultSupervisor, err := New(Options{
		ConfigDir: t.TempDir(), RuntimeDir: shortRuntimeDir(t), ServeBinary: supTestBin,
		TokenFile: "/etc/agentstatus/default-tokens.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	rosterReg := Registration{
		AgentID: "agent-roster-no-token",
		Policy: &serve.PolicyRef{
			Backend: "roster", RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath,
			NodeID: "node-a",
		},
		TLSCertFile: fx.certPath, TLSKeyFile: fx.keyPath,
	}
	if err := tokenDefaultSupervisor.defaultRegistration(&rosterReg); err != nil {
		t.Fatal(err)
	}
	if rosterReg.TokenFile != "" {
		t.Fatalf("roster registration inherited token default: %+v", rosterReg)
	}

	// Incomplete roster defaults fail startup.
	badCases := []struct {
		name string
		mod  func(*Options)
	}{
		{"missing roster file", func(o *Options) { o.RosterFile = "" }},
		{"missing anchor file", func(o *Options) { o.AnchorFile = "" }},
		{"missing node id", func(o *Options) { o.NodeID = "" }},
		{"invalid node id", func(o *Options) { o.NodeID = "bad node" }},
		{"missing tls cert", func(o *Options) { o.TLSCertFile = "" }},
		{"missing tls key", func(o *Options) { o.TLSKeyFile = "" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				ConfigDir: t.TempDir(), RuntimeDir: shortRuntimeDir(t), ServeBinary: supTestBin,
				RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath, NodeID: "node-a",
				TLSCertFile: fx.certPath, TLSKeyFile: fx.keyPath,
			}
			tc.mod(&opts)
			if _, err := New(opts); err == nil {
				t.Fatalf("New accepted incomplete roster defaults (%s)", tc.name)
			}
		})
	}
}

func (fx *m7RosterFixture) signer(node string, priv ed25519.PrivateKey, cred, aud string) *m7Signer {
	return &m7Signer{priv: priv, node: node, cred: cred, aud: aud, counter: new(uint64)}
}

type m7Signer struct {
	priv    ed25519.PrivateKey
	node    string
	cred    string
	aud     string
	counter *uint64
}

func (sg *m7Signer) request(t *testing.T, client *http.Client, method, url, body, sessionID string) (*http.Response, []byte) {
	t.Helper()
	payload := []byte(body)
	var reader io.Reader
	if body != "" {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	ts := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	sum := sha256.Sum256(payload)
	nonce := fmt.Sprintf("%032x", atomic.AddUint64(sg.counter, 1))
	hdr, err := roster.SignRequestHeader(sg.priv, roster.RequestInput{
		Method: method, Path: req.URL.EscapedPath(), Query: req.URL.RawQuery,
		Audience: sg.aud, Node: sg.node, Credential: sg.cred,
		Timestamp: roster.FormatTimestamp(ts), Nonce: nonce, BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("AgentStatus-Auth", hdr)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("signed %s %s: %v", method, url, err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, data
}

func m7StartRosterSupervisor(t *testing.T, fx *m7RosterFixture) (*Supervisor, string) {
	t.Helper()
	s, opts := m7RosterSupervisor(t, fx)
	startSupervisor(t, s)
	controlPath := waitControlSocket(t, opts.RuntimeDir)
	return s, controlPath
}

func m7RosterHistoryOnly(layout serve.Layout) bool {
	entries, err := os.ReadDir(layout.AgentDir)
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if entry.Name() != "roster-fork.json" && entry.Name() != "roster-fork.json.state" {
			return false
		}
	}
	return true
}

func TestM7G2_2DynamicOwnedAgentUsesRosterTLSSettings(t *testing.T) {
	const agentID = "agent-m7-dyn"
	fx := m7NewRosterFixture(t, []string{agentID})
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child := startSleepChild(t)
	start, _ := adapter.ProcessStartTime(child.Process.Pid)
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
		Retention: serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("dynamic roster registration failed: %+v", resp)
	}
	if !strings.HasPrefix(resp.URL, "https://") {
		t.Fatalf("dynamic roster endpoint URL = %q, want https", resp.URL)
	}
	layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
	idx := s.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	cfg, err := serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatalf("load dynamic config: %v", err)
	}
	if cfg.RosterFile != fx.rosterPath || cfg.AnchorFile != fx.anchorPath || cfg.NodeID != "node-a" ||
		cfg.TLSCertFile != fx.certPath || cfg.TLSKeyFile != fx.keyPath ||
		cfg.ScopeTable["read"] != 3 || cfg.RoleBaseline["operator"] != 3 ||
		cfg.RosterSkew.Std() != 60*time.Second || cfg.NonceCapacity != 4096 ||
		cfg.NoncePerNodeCapacity != 512 || cfg.RequestBodyLimit != 1<<20 {
		t.Fatalf("dynamic config.json missed merged roster defaults: %+v", cfg)
	}
	if cfg.ReattachOnGone {
		t.Fatal("dynamic registration config set reattach_on_gone")
	}
	regData, err := os.ReadFile(layout.RegistrationFile)
	if err != nil {
		t.Fatal(err)
	}
	var persisted Registration
	if err := json.Unmarshal(regData, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.RosterFile != fx.rosterPath || persisted.NodeID != "node-a" ||
		persisted.ScopeTable["read"] != 3 || persisted.TLSKeyFile != fx.keyPath {
		t.Fatalf("persisted dynamic registration did not retain roster fields: %+v", persisted)
	}

	tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	// Missing auth fails with roster missing_auth.
	rawResp, err := client.Get(resp.URL)
	if err != nil {
		t.Fatalf("unsigned GET: %v", err)
	}
	_, _ = io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusUnauthorized || rawResp.Header.Get("AgentStatus-Error") != "missing_auth" {
		t.Fatalf("missing auth: status=%d code=%q", rawResp.StatusCode, rawResp.Header.Get("AgentStatus-Error"))
	}
	sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-roster","version":"1"}}}`
	initResp, initData := sg.request(t, client, http.MethodPost, resp.URL, initBody, "")
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("signed initialize status=%d code=%q body=%s", initResp.StatusCode, initResp.Header.Get("AgentStatus-Error"), initData)
	}
	sessionID := initResp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		t.Fatalf("initialize returned no session id: %s", initData)
	}
	_, _ = sg.request(t, client, http.MethodPost, resp.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, sessionID)
	readResp, readData := sg.request(t, client, http.MethodPost, resp.URL,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"status://self"}}`, sessionID)
	if readResp.StatusCode != http.StatusOK || readResp.Header.Get("AgentStatus-Error") != "" {
		t.Fatalf("signed resources/read status=%d code=%q body=%s", readResp.StatusCode, readResp.Header.Get("AgentStatus-Error"), readData)
	}
	if strings.Contains(string(readData), `"error"`) {
		t.Fatalf("signed resources/read returned RPC error: %s", readData)
	}
	if !strings.Contains(string(readData), fmt.Sprintf(`"pid":%d`, child.Process.Pid)) &&
		!strings.Contains(string(readData), fmt.Sprintf(`\"pid\":%d`, child.Process.Pid)) {
		t.Fatalf("level-3 snapshot missing dynamic runtime pid %d: %s", child.Process.Pid, readData)
	}
}

func TestM7G2_3RegisterRosterOwnershipFailuresLeaveNoOrphan(t *testing.T) {
	newSupervisor := func(t *testing.T, fx *m7RosterFixture) (*Supervisor, string) {
		t.Helper()
		s, opts := m7RosterSupervisor(t, fx)
		startSupervisor(t, s)
		return s, waitControlSocket(t, opts.RuntimeDir)
	}
	checkNoOrphan := func(t *testing.T, s *Supervisor, agentID string) {
		t.Helper()
		if e, ok := s.Index()[agentID]; ok {
			t.Fatalf("failed registration left index entry: %+v", e)
		}
		layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
		if _, err := os.Stat(layout.AgentDir); err == nil {
			if !m7RosterHistoryOnly(layout) {
				entries, _ := os.ReadDir(layout.AgentDir)
				t.Fatalf("failed registration left runtime files: %v", entries)
			}
		} else if !os.IsNotExist(err) {
			t.Fatalf("failed registration left runtime dir: %v", err)
		}
	}

	t.Run("missing agent", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{"agent-other"})
		s, controlPath := newSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-missing", AgentPID: child.Process.Pid, AgentStart: start,
		})
		if resp.OK || resp.Reason != "roster_agent_not_owned" {
			t.Fatalf("missing agent reply = %+v", resp)
		}
		checkNoOrphan(t, s, "agent-missing")
	})

	t.Run("other owner", func(t *testing.T) {
		fx := m7NewRosterFixture(t, nil)
		now := time.Now().UTC().Truncate(time.Second)
		fx.writeRoster(t, 1, now.Add(-24*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
			[]roster.Agent{{ID: "agent-owned-other", Node: "node-b", Holders: []string{}}}, nil)
		s, controlPath := newSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-owned-other", AgentPID: child.Process.Pid, AgentStart: start,
		})
		if resp.OK || resp.Reason != "roster_agent_not_owned" {
			t.Fatalf("other owner reply = %+v", resp)
		}
		checkNoOrphan(t, s, "agent-owned-other")
	})

	t.Run("invalid roster", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{"agent-owned"})
		if err := os.WriteFile(fx.rosterPath, []byte("not a roster"), 0o600); err != nil {
			t.Fatal(err)
		}
		s, controlPath := newSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-owned", AgentPID: child.Process.Pid, AgentStart: start,
		})
		if resp.OK || resp.Reason != "roster_unavailable" {
			t.Fatalf("invalid roster reply = %+v", resp)
		}
		checkNoOrphan(t, s, "agent-owned")
	})

	t.Run("expired roster", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{"agent-owned"})
		now := time.Now().UTC().Truncate(time.Second)
		fx.writeRoster(t, 1, now.Add(-48*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour), m7Agents([]string{"agent-owned"}, "node-a"), nil)
		s, controlPath := newSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-owned", AgentPID: child.Process.Pid, AgentStart: start,
		})
		if resp.OK || resp.Reason != "roster_unavailable" {
			t.Fatalf("expired roster reply = %+v", resp)
		}
		checkNoOrphan(t, s, "agent-owned")
	})

	t.Run("missing node id and tls rejected before spawn", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{"agent-owned"})
		runtimeDir := shortRuntimeDir(t)
		opts := Options{
			ConfigDir: t.TempDir(), RuntimeDir: runtimeDir, ServeBinary: supTestBin,
			BackoffBase: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
			FailureWindow: 5 * time.Second, FailureThreshold: 10, ReadyTimeout: 4 * time.Second,
		}
		s, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s)
		controlPath := waitControlSocket(t, runtimeDir)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		missingNode := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-owned", AgentPID: child.Process.Pid, AgentStart: start,
			RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath,
			TLSCertFile: fx.certPath, TLSKeyFile: fx.keyPath,
		})
		if missingNode.OK || !strings.Contains(missingNode.Reason, "node_id") {
			t.Fatalf("missing node id reply = %+v", missingNode)
		}
		checkNoOrphan(t, s, "agent-owned")
		missingTLS := registerRequest(t, controlPath, RegisterRequest{
			AgentID: "agent-owned", AgentPID: child.Process.Pid, AgentStart: start,
			RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath, NodeID: "node-a",
		})
		if missingTLS.OK || !strings.Contains(missingTLS.Reason, "tls") {
			t.Fatalf("missing TLS reply = %+v", missingTLS)
		}
		checkNoOrphan(t, s, "agent-owned")
	})
}

func TestM7G2_4RosterChangeFailsClosedAndRejectsNewRegister(t *testing.T) {
	const agentID = "agent-m7-dyn-change"
	fx := m7NewRosterFixture(t, []string{agentID})
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child := startSleepChild(t)
	start, _ := adapter.ProcessStartTime(child.Process.Pid)
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
		Retention: serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("register: %+v", resp)
	}
	idx := s.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-roster-change","version":"1"}}}`
	initResp, initData := sg.request(t, client, http.MethodPost, resp.URL, initBody, "")
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("initial signed initialize status=%d code=%q body=%s", initResp.StatusCode, initResp.Header.Get("AgentStatus-Error"), initData)
	}
	oldSession := initResp.Header.Get("Mcp-Session-Id")
	_, _ = sg.request(t, client, http.MethodPost, resp.URL, `{"jsonrpc":"2.0", "method":"notifications/initialized"}`, oldSession)

	// Reassign the agent to node-b in a new signed roster (higher seq).
	now := time.Now().UTC().Truncate(time.Second)
	fx.writeRoster(t, 2, now, now.Add(-time.Hour), now.Add(30*24*time.Hour),
		[]roster.Agent{{ID: agentID, Node: "node-b", Holders: []string{}}}, nil)
	badResp, badData := sg.request(t, client, http.MethodPost, resp.URL,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"status://self"}}`, oldSession)
	if badResp.StatusCode != http.StatusUnauthorized || badResp.Header.Get("AgentStatus-Error") != "bad_audience" {
		t.Fatalf("reassigned roster request: status=%d code=%q body=%s", badResp.StatusCode, badResp.Header.Get("AgentStatus-Error"), badData)
	}

	child2 := startSleepChild(t)
	start2, _ := adapter.ProcessStartTime(child2.Process.Pid)
	rejected := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child2.Process.Pid, AgentStart: start2,
	})
	if rejected.OK || rejected.Reason != "agent already registered" {
		t.Fatalf("new register after reassignment = %+v", rejected)
	}
}

func TestM7G1_4PersistedOnlyStaticSourceRemovedIsNotElastic(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	const agentID = "agent-m7-persisted-only"
	staticPath := filepath.Join(configDir, agentID+".json")
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "elastic static endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, agentID)
	cfg, err := serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ReattachOnGone {
		t.Fatal("fresh static elastic registration did not set reattach_on_gone")
	}
	oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })
	oldChild := startSleepChild(t)
	oldStart, _ := adapter.ProcessStartTime(oldChild.Process.Pid)
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter: "m7-persisted-old", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID: oldChild.Process.Pid, AgentStart: oldStart,
		},
	})
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	client.Close()
	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitUntil(t, 5*time.Second, "old identity gone persisted", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"gone": true`)
	})
	h1.stop()
	killEndpointGroup(oldEndpointPID)
	waitUntil(t, 3*time.Second, "old endpoint process dead", func() bool {
		return !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart)
	})
	if err := os.Remove(staticPath); err != nil {
		t.Fatal(err)
	}
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 8*time.Second, "persisted-only registration recovers endpoint", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldEndpointPID
	})
	idx := s2.Index()[agentID]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	cfg, err = serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReattachOnGone {
		t.Fatal("persisted-only static record acquired elastic behavior after source removal")
	}
	var persisted Registration
	regData, err := os.ReadFile(layout.RegistrationFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(regData, &persisted); err != nil {
		t.Fatal(err)
	}
	if !persisted.Dynamic {
		t.Fatalf("persisted-only static record was not demoted to dynamic: %+v", persisted)
	}
	waitUntil(t, 4*time.Second, "recovered endpoint restores gone state", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		if err != nil {
			return false
		}
		var restored endpoint.PersistedState
		return json.Unmarshal(data, &restored) == nil && restored.Gone &&
			restored.PID == oldChild.Process.Pid && restored.ExpectedStart == oldStart
	})
	newChild := startSleepChild(t)
	newStart, _ := adapter.ProcessStartTime(newChild.Process.Pid)
	bad := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter: "m7-persisted-new", Signals: []string{adapter.SignalHeartbeat},
			AgentPID: newChild.Process.Pid, AgentStart: newStart,
		},
	})
	err = bad.Connect()
	var rej *adapter.RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("persisted-only reattach error = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed for pinned agent identity" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("persisted-only reattach rejection = %+v", rej)
	}
}

func TestM7G1_4StaticSourceRemovedLiveEndpointRestartsPinned(t *testing.T) {
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	const agentID = "agent-m7-live-demote"
	staticPath := filepath.Join(configDir, agentID+".json")
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "elastic static endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, agentID)
	cfg, err := serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ReattachOnGone {
		t.Fatal("fresh static elastic registration did not set reattach_on_gone")
	}
	oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })
	oldChild := startSleepChild(t)
	oldStart, _ := adapter.ProcessStartTime(oldChild.Process.Pid)
	client := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter: "m7-live-old", Signals: []string{adapter.SignalHeartbeat, adapter.SignalRuntime},
			AgentPID: oldChild.Process.Pid, AgentStart: oldStart,
		},
	})
	if err := client.Connect(); err != nil {
		t.Fatalf("adapter connect: %v", err)
	}
	client.Close()
	_ = oldChild.Process.Kill()
	_, _ = oldChild.Process.Wait()
	waitUntil(t, 5*time.Second, "old identity gone persisted", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		return err == nil && strings.Contains(string(data), `"gone": true`)
	})
	raw, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var original endpoint.PersistedState
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	if !original.Gone || original.GoneAt.IsZero() ||
		original.PID != oldChild.Process.Pid || original.ExpectedStart != oldStart {
		t.Fatalf("unexpected original persisted state: %+v", original)
	}

	// Stop only the supervisor; the elastic endpoint keeps running.
	h1.stop()
	if !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart) {
		t.Fatal("endpoint died with first supervisor")
	}
	if err := os.Remove(staticPath); err != nil {
		t.Fatal(err)
	}
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 8*time.Second, "live endpoint replaced with pinned endpoint", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldEndpointPID
	})
	newEndpointPID := s2.Index()[agentID].PID
	t.Cleanup(func() { killEndpointGroup(newEndpointPID) })
	waitUntil(t, 3*time.Second, "old live elastic endpoint stopped", func() bool {
		return !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart)
	})
	cfg, err = serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReattachOnGone {
		t.Fatal("replacement endpoint kept elastic reattach after source removal")
	}
	waitUntil(t, 4*time.Second, "replacement endpoint restores compatible gone state", func() bool {
		data, err := os.ReadFile(layout.StateFile)
		if err != nil {
			return false
		}
		var restored endpoint.PersistedState
		return json.Unmarshal(data, &restored) == nil &&
			restored.Gone && restored.GoneAt.Equal(original.GoneAt) &&
			restored.PID == oldChild.Process.Pid && restored.ExpectedStart == oldStart
	})
	newChild := startSleepChild(t)
	newStart, _ := adapter.ProcessStartTime(newChild.Process.Pid)
	bad := adapter.NewClient(adapter.ClientConfig{
		SocketPath: layout.AdapterSocket,
		Hello: adapter.Hello{
			Adapter: "m7-live-new", Signals: []string{adapter.SignalHeartbeat},
			AgentPID: newChild.Process.Pid, AgentStart: newStart,
		},
	})
	err = bad.Connect()
	var rej *adapter.RejectError
	if !errors.As(err, &rej) {
		t.Fatalf("post-demotion reattach error = %v, want RejectError", err)
	}
	if rej.Reason != "re-attach not allowed for pinned agent identity" ||
		len(rej.Rejected) != 1 || rej.Rejected[0] != "hello.agent_pid" {
		t.Fatalf("post-demotion reattach rejection = %+v", rej)
	}
	data, err := os.ReadFile(layout.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var after endpoint.PersistedState
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	if !after.Gone || !after.GoneAt.Equal(original.GoneAt) ||
		after.PID != oldChild.Process.Pid || after.ExpectedStart != oldStart {
		t.Fatalf("rejected hello changed persisted gone state: %+v", after)
	}
}

func TestM7G1_IdentityFieldPresenceRejectsExplicitZeroAndEmpty(t *testing.T) {
	invalid := []string{
		`{"agent_id":"agent-a","agent_pid":0}`,
		`{"agent_id":"agent-a","agent_pid":-5}`,
		`{"agent_id":"agent-a","agent_start":""}`,
		`{"agent_id":"agent-a","agent_start":"   "}`,
		`{"agent_id":"agent-a","agent_pid":0,"agent_start":""}`,
		`{"agent_id":"agent-a","agent_start":"12345"}`,
		`{"agent_id":"agent-a","pid":0}`,
		`{"agent_id":"agent-a","start":""}`,
	}
	for _, raw := range invalid {
		var reg Registration
		if err := json.Unmarshal([]byte(raw), &reg); err == nil {
			t.Errorf("registration %s was accepted: %+v", raw, reg)
		}
	}
	valid := []string{
		`{"agent_id":"agent-a"}`,
		`{"agent_id":"agent-a","agent_pid":123,"agent_start":"12345"}`,
		`{"agent_id":"agent-a","agent_pid":123}`,
	}
	for _, raw := range valid {
		var reg Registration
		if err := json.Unmarshal([]byte(raw), &reg); err != nil {
			t.Errorf("registration %s was rejected: %v", raw, err)
		}
	}
	if !(Registration{AgentID: "agent-literal"}).elasticStaticEligible() {
		t.Fatal("programmatic static registration literal lost elastic eligibility")
	}
	var persisted Registration
	if err := json.Unmarshal([]byte(`{"agent_id":"agent-persisted"}`), &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.elasticStaticEligible() {
		t.Fatal("decoded persisted-only registration gained elastic eligibility")
	}
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "bad.json"), []byte(invalid[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadStaticRegistrations(configDir); err == nil {
		t.Fatal("loadStaticRegistrations accepted explicit zero identity")
	}
	sup, err := New(Options{ConfigDir: t.TempDir(), RuntimeDir: shortRuntimeDir(t), ServeBinary: supTestBin})
	if err != nil {
		t.Fatal(err)
	}
	programmatic := Registration{AgentID: "agent-invalid-start", AgentStart: "tok"}
	if err := sup.defaultRegistration(&programmatic); err == nil {
		t.Fatal("defaultRegistration accepted agent_start without agent_pid")
	}
}

func TestM7G2_5PolicyValidationAndMixedConfigurationThroughControlSocket(t *testing.T) {
	fx := m7NewRosterFixture(t, []string{"agent-m7-policy-owned"})
	s, controlPath := m7StartRosterSupervisor(t, fx)
	child := startSleepChild(t)
	start, err := adapter.ProcessStartTime(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	checkNoOrphan := func(t *testing.T, agentID string) {
		t.Helper()
		if e, ok := s.Index()[agentID]; ok {
			t.Fatalf("rejected policy request left index entry: %+v", e)
		}
		layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
		if _, err := os.Stat(layout.AgentDir); !os.IsNotExist(err) {
			t.Fatalf("rejected policy request left runtime dir: %v", err)
		}
	}
	invalid := []struct {
		name     string
		agentID  string
		policy   *serve.PolicyRef
		token    string
		roster   string
		contains string
	}{
		{
			name: "empty policy", agentID: "agent-m7-policy-empty",
			policy: &serve.PolicyRef{}, contains: "policy backend",
		},
		{
			name: "unknown backend", agentID: "agent-m7-policy-unknown",
			policy: &serve.PolicyRef{Backend: "mystery"}, contains: "unknown policy backend",
		},
		{
			name: "roster policy token file", agentID: "agent-m7-policy-roster-token",
			policy: &serve.PolicyRef{
				Backend: "roster", RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath,
				NodeID: "node-a", TokenFile: "/tmp/tokens.json",
			},
			contains: "token_file",
		},
		{
			name: "roster policy invalid nested scope", agentID: "agent-m7-policy-bad-scope",
			policy: &serve.PolicyRef{
				Backend: "roster", RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath,
				NodeID: "node-a", ScopeTable: map[string]int{"bad scope": 1},
			},
			contains: "invalid scope name",
		},
		{
			name: "static policy roster fields", agentID: "agent-m7-policy-static-roster",
			policy: &serve.PolicyRef{
				Backend: "static-token", Path: "/tmp/tokens.json", RosterFile: fx.rosterPath,
			},
			contains: "roster fields",
		},
		{
			name: "flat token and roster", agentID: "agent-m7-policy-flat-mixed",
			token: "/tmp/tokens.json", roster: fx.rosterPath, contains: "both roster and static-token",
		},
		{
			name: "roster policy and flat token", agentID: "agent-m7-policy-policy-mixed",
			policy: &serve.PolicyRef{
				Backend: "roster", RosterFile: fx.rosterPath, AnchorFile: fx.anchorPath, NodeID: "node-a",
			},
			token: "/tmp/tokens.json", contains: "both roster and static-token",
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			resp := registerRequest(t, controlPath, RegisterRequest{
				AgentID: tc.agentID, AgentPID: child.Process.Pid, AgentStart: start,
				Policy: tc.policy, TokenFile: tc.token, RosterFile: tc.roster,
				Retention: serve.Duration(time.Hour),
			})
			if resp.OK {
				t.Fatalf("invalid policy configuration was accepted: %+v", resp)
			}
			if !strings.Contains(resp.Reason, tc.contains) {
				t.Fatalf("reply reason = %q, want substring %q", resp.Reason, tc.contains)
			}
			checkNoOrphan(t, tc.agentID)
		})
	}

	// A valid explicit static-token policy suppresses inherited roster defaults.
	now := time.Now().UTC().Truncate(time.Second)
	entry := policy.NewEntry("m7-policy-token", policy.LevelRuntime, "tok_m7_policy_suppress",
		[]string{"agent-m7-policy-suppress"}, nil, now.Add(-time.Hour), now.Add(2*time.Hour))
	tokenData, err := json.MarshalIndent([]policy.Entry{entry}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(tokenPath, tokenData, 0o600); err != nil {
		t.Fatal(err)
	}
	const tokenAgent = "agent-m7-policy-suppress"
	resp := registerRequest(t, controlPath, RegisterRequest{
		AgentID: tokenAgent, AgentPID: child.Process.Pid, AgentStart: start,
		Policy:    &serve.PolicyRef{Backend: "static-token", TokenFile: tokenPath},
		Retention: serve.Duration(time.Hour),
	})
	if !resp.OK {
		t.Fatalf("valid explicit static-token registration failed: %+v", resp)
	}
	layout := serve.LayoutFor(s.opts.RuntimeDir, tokenAgent)
	idx := s.Index()[tokenAgent]
	t.Cleanup(func() { killEndpointGroup(idx.PID) })
	cfg, err := serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		t.Fatalf("load static-token config: %v", err)
	}
	if cfg.RosterFile != "" || cfg.AnchorFile != "" || cfg.NodeID != "" ||
		cfg.ScopeTable != nil || cfg.RoleBaseline != nil {
		t.Fatalf("static-token policy inherited roster defaults: %+v", cfg)
	}
	if cfg.Policy == nil || !cfg.Policy.IsStaticToken() || cfg.Policy.TokenFilePath() != tokenPath {
		t.Fatalf("static-token policy not preserved in config: %+v", cfg.Policy)
	}
	regData, err := os.ReadFile(layout.RegistrationFile)
	if err != nil {
		t.Fatal(err)
	}
	var persisted Registration
	if err := json.Unmarshal(regData, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.ScopeTable != nil || persisted.RoleBaseline != nil || persisted.RosterFile != "" || persisted.NodeID != "" {
		t.Fatalf("static-token registration.json inherited roster defaults: %+v", persisted)
	}
}

func TestM7G2_4RosterRetirementPreservesSequenceAndForkHistory(t *testing.T) {
	const agentID = "agent-m7-roster-history"
	waitRetired := func(t *testing.T, s *Supervisor, layout serve.Layout) {
		t.Helper()
		waitUntil(t, 12*time.Second, "dynamic agent retired", func() bool {
			if _, ok := s.Index()[agentID]; ok {
				return false
			}
			return m7RosterHistoryOnly(layout)
		})
	}
	t.Run("older roster and revoked credential rejected after retirement and re-registration", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{agentID})
		seq1, err := os.ReadFile(fx.rosterPath)
		if err != nil {
			t.Fatal(err)
		}
		seq2Roster, err := roster.ParseRoster(seq1)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		seq2Roster.Seq = 2
		seq2Roster.IssuedAt = now.Add(-23 * time.Hour)
		kept := make([]roster.Credential, 0, len(seq2Roster.Credentials))
		for _, c := range seq2Roster.Credentials {
			if c.ID != "cred-read" {
				kept = append(kept, c)
			}
		}
		seq2Roster.Credentials = kept
		seq2Roster.RevokedCredentials = append(seq2Roster.RevokedCredentials,
			roster.RevokedCredential{ID: "cred-read", Seq: 2})
		seq2Roster.Signatures = nil
		roster.CanonicalizeRoster(seq2Roster)
		if err := roster.SignRoster(seq2Roster, fx.coordPriv); err != nil {
			t.Fatal(err)
		}
		seq2, err := roster.CanonicalRosterBytes(seq2Roster)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.rosterPath, seq2, 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		_ = os.Chtimes(fx.rosterPath, future, future)
		s, controlPath := m7StartRosterSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
			Retention: serve.Duration(250 * time.Millisecond),
		})
		if !resp.OK {
			t.Fatalf("initial registration: %+v", resp)
		}
		layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
		idx := s.Index()[agentID]
		t.Cleanup(func() { killEndpointGroup(idx.PID) })
		stateBase := serve.RosterStateFile(s.opts.RuntimeDir, agentID)
		if stateBase != filepath.Join(layout.AgentDir, "roster-fork.json") {
			t.Fatalf("roster state path = %s, want per-agent legacy path", stateBase)
		}
		if _, err := os.Stat(stateBase + ".state"); err != nil {
			t.Fatalf("per-agent accepted roster state missing: %v", err)
		}
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		waitRetired(t, s, layout)
		if _, err := os.Stat(stateBase + ".state"); err != nil {
			t.Fatalf("retirement removed roster state: %v", err)
		}
		if err := os.WriteFile(fx.rosterPath, seq1, 0o600); err != nil {
			t.Fatal(err)
		}
		future = time.Now().Add(2 * time.Second)
		_ = os.Chtimes(fx.rosterPath, future, future)
		child2 := startSleepChild(t)
		start2, _ := adapter.ProcessStartTime(child2.Process.Pid)
		rejected := registerRequest(t, controlPath, RegisterRequest{
			AgentID: agentID, AgentPID: child2.Process.Pid, AgentStart: start2,
			Retention: serve.Duration(time.Hour),
		})
		if rejected.OK || rejected.Reason != "roster_unavailable" {
			t.Fatalf("rollback registration after retirement = %+v, want roster_unavailable", rejected)
		}
		if !m7RosterHistoryOnly(layout) {
			t.Fatal("rejected rollback registration disturbed preserved roster history")
		}

		// Re-register with the newest roster, then roll the file back to seq1.
		// The revoked credential must still be rejected by the new endpoint.
		if err := os.WriteFile(fx.rosterPath, seq2, 0o600); err != nil {
			t.Fatal(err)
		}
		future = time.Now().Add(4 * time.Second)
		_ = os.Chtimes(fx.rosterPath, future, future)
		child3 := startSleepChild(t)
		start3, _ := adapter.ProcessStartTime(child3.Process.Pid)
		reregistered := registerRequest(t, controlPath, RegisterRequest{
			AgentID: agentID, AgentPID: child3.Process.Pid, AgentStart: start3,
			Retention: serve.Duration(time.Hour),
		})
		if !reregistered.OK {
			t.Fatalf("re-registration with current roster = %+v", reregistered)
		}
		idx2 := s.Index()[agentID]
		t.Cleanup(func() { killEndpointGroup(idx2.PID) })
		if err := os.WriteFile(fx.rosterPath, seq1, 0o600); err != nil {
			t.Fatal(err)
		}
		future = time.Now().Add(6 * time.Second)
		_ = os.Chtimes(fx.rosterPath, future, future)
		tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
		initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-roster-history","version":"1"}}}`
		httpResp, body := sg.request(t, client, http.MethodPost, reregistered.URL, initBody, "")
		if httpResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked credential after re-registration: status=%d body=%s", httpResp.StatusCode, body)
		}
	})

	t.Run("fork history after retirement and re-registration", func(t *testing.T) {
		fx := m7NewRosterFixture(t, []string{agentID})
		now := time.Now().UTC().Truncate(time.Second)
		fx.writeRoster(t, 2, now.Add(-23*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
			m7Agents([]string{agentID}, "node-a"), nil)
		seq2, err := os.ReadFile(fx.rosterPath)
		if err != nil {
			t.Fatal(err)
		}
		s, controlPath := m7StartRosterSupervisor(t, fx)
		child := startSleepChild(t)
		start, _ := adapter.ProcessStartTime(child.Process.Pid)
		resp := registerRequest(t, controlPath, RegisterRequest{
			AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
			Retention: serve.Duration(250 * time.Millisecond),
		})
		if !resp.OK {
			t.Fatalf("initial registration: %+v", resp)
		}
		layout := serve.LayoutFor(s.opts.RuntimeDir, agentID)
		idx := s.Index()[agentID]
		t.Cleanup(func() { killEndpointGroup(idx.PID) })
		fx.writeRoster(t, 2, now.Add(-23*time.Hour), now.Add(-24*time.Hour), now.Add(30*24*time.Hour),
			[]roster.Agent{{ID: agentID, Node: "node-a", Holders: []string{"node-b"}}}, nil)
		tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		httpResp, err := httpClient.Get(resp.URL)
		if err != nil {
			t.Fatalf("request to trigger roster reload: %v", err)
		}
		_, _ = io.Copy(io.Discard, httpResp.Body)
		_ = httpResp.Body.Close()
		if httpResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("fork candidate request status = %d, want 401", httpResp.StatusCode)
		}
		forkPath := serve.RosterStateFile(s.opts.RuntimeDir, agentID)
		waitUntil(t, 4*time.Second, "durable fork state persisted", func() bool {
			_, err := os.Stat(forkPath)
			return err == nil
		})
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		waitRetired(t, s, layout)
		if _, err := os.Stat(forkPath); err != nil {
			t.Fatalf("retirement removed durable fork state: %v", err)
		}
		if err := os.WriteFile(fx.rosterPath, seq2, 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		_ = os.Chtimes(fx.rosterPath, future, future)
		child2 := startSleepChild(t)
		start2, _ := adapter.ProcessStartTime(child2.Process.Pid)
		rejected := registerRequest(t, controlPath, RegisterRequest{
			AgentID: agentID, AgentPID: child2.Process.Pid, AgentStart: start2,
			Retention: serve.Duration(time.Hour),
		})
		if rejected.OK || rejected.Reason != "roster_unavailable" {
			t.Fatalf("re-registration with preserved fork state = %+v, want roster_unavailable", rejected)
		}
		if !m7RosterHistoryOnly(layout) {
			t.Fatal("rejected fork registration disturbed preserved roster history")
		}
		if _, err := os.Stat(forkPath); err != nil {
			t.Fatalf("rejected fork registration removed fork state: %v", err)
		}
	})
}

func TestM7G2_1EmptyMapOverridesSurviveSerializationAndRestart(t *testing.T) {
	emptyReq := RegisterRequest{
		AgentID: "agent-m7-ser", ScopeTable: map[string]int{}, RoleBaseline: map[string]int{},
	}
	data, err := json.Marshal(emptyReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"scope_table":{}`) || !strings.Contains(string(data), `"role_baseline":{}`) {
		t.Fatalf("empty RegisterRequest maps were not preserved: %s", data)
	}
	var decodedReq RegisterRequest
	if err := json.Unmarshal(data, &decodedReq); err != nil {
		t.Fatal(err)
	}
	if decodedReq.ScopeTable == nil || len(decodedReq.ScopeTable) != 0 ||
		decodedReq.RoleBaseline == nil || len(decodedReq.RoleBaseline) != 0 {
		t.Fatalf("empty RegisterRequest maps did not round-trip: %+v", decodedReq)
	}
	nilReq := RegisterRequest{AgentID: "agent-m7-ser"}
	nilData, err := json.Marshal(nilReq)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(nilData), "scope_table") || strings.Contains(string(nilData), "role_baseline") {
		t.Fatalf("nil RegisterRequest maps were serialized: %s", nilData)
	}

	const agentID = "agent-m7-empty-maps"
	fx := m7NewRosterFixture(t, []string{agentID})
	configDir := t.TempDir()
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":      agentID,
		"harness":       "generic-wrapper",
		"retention":     "1h",
		"scope_table":   map[string]int{},
		"role_baseline": map[string]int{},
	})
	_, opts := m7RosterSupervisor(t, fx)
	opts.ConfigDir = configDir
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 8*time.Second, "empty-map roster endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0
	})
	layout := serve.LayoutFor(s1.opts.RuntimeDir, agentID)
	oldEndpointPID, oldEndpointStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldEndpointPID) })
	assertEmptyMaps := func(label string) {
		t.Helper()
		raw, err := os.ReadFile(layout.ConfigFile)
		if err != nil {
			t.Fatalf("%s config.json: %v", label, err)
		}
		if !strings.Contains(string(raw), `"scope_table": {}`) || !strings.Contains(string(raw), `"role_baseline": {}`) {
			t.Fatalf("%s config.json dropped explicit empty maps: %s", label, raw)
		}
		cfg, err := serve.LoadConfig(layout.ConfigFile)
		if err != nil {
			t.Fatalf("%s load config: %v", label, err)
		}
		if cfg.ScopeTable == nil || len(cfg.ScopeTable) != 0 || cfg.RoleBaseline == nil || len(cfg.RoleBaseline) != 0 {
			t.Fatalf("%s config maps = %#v %#v, want non-nil empty", label, cfg.ScopeTable, cfg.RoleBaseline)
		}
		regRaw, err := os.ReadFile(layout.RegistrationFile)
		if err != nil {
			t.Fatalf("%s registration.json: %v", label, err)
		}
		if !strings.Contains(string(regRaw), `"scope_table": {}`) || !strings.Contains(string(regRaw), `"role_baseline": {}`) {
			t.Fatalf("%s registration.json dropped explicit empty maps: %s", label, regRaw)
		}
		var reg Registration
		if err := json.Unmarshal(regRaw, &reg); err != nil {
			t.Fatalf("%s parse registration.json: %v", label, err)
		}
		if reg.ScopeTable == nil || len(reg.ScopeTable) != 0 || reg.RoleBaseline == nil || len(reg.RoleBaseline) != 0 {
			t.Fatalf("%s registration maps = %#v %#v, want non-nil empty", label, reg.ScopeTable, reg.RoleBaseline)
		}
	}
	assertEmptyMaps("initial")
	checkUnknownScope := func(label string) {
		t.Helper()
		tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
		initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-empty-maps","version":"1"}}}`
		resp, body := sg.request(t, client, http.MethodPost, "https://"+s1.Index()[agentID].Address+"/mcp", initBody, "")
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "unknown_scope" {
			t.Fatalf("%s empty scope map was not effective: status=%d code=%q body=%s",
				label, resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
		}
	}
	checkUnknownScope("initial")
	h1.stop()
	killEndpointGroup(oldEndpointPID)
	waitUntil(t, 3*time.Second, "empty-map endpoint dead", func() bool {
		return !adapter.ProcessAlive(oldEndpointPID, oldEndpointStart)
	})
	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	waitUntil(t, 8*time.Second, "empty-map endpoint restarted", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldEndpointPID
	})
	newPID, _ := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(newPID) })
	assertEmptyMaps("restart")
	// Update the closure's supervisor index by reusing the same URL shape.
	tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-empty-maps-restart","version":"1"}}}`
	resp, body := sg.request(t, client, http.MethodPost, "https://"+s2.Index()[agentID].Address+"/mcp", initBody, "")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "unknown_scope" {
		t.Fatalf("restart empty scope map was not effective: status=%d code=%q body=%s",
			resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}
}

func TestM7G1_4SupervisorRecoversStaticRegistrationAfterTransientBindFailure(t *testing.T) {
	const agentID = "agent-m7-transient-bind"
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"listen":    addr,
		"retention": "1h",
	})
	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      50 * time.Millisecond,
		BackoffMax:       200 * time.Millisecond,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 5*time.Second, "initial static endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.Address == addr && e.PID > 0
	})
	layout := serve.LayoutFor(runtimeDir, agentID)
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	h1.stop()
	killEndpointGroup(oldPID)
	waitUntil(t, 3*time.Second, "old endpoint process dead", func() bool {
		return !adapter.ProcessAlive(oldPID, oldStart)
	})

	var blocker net.Listener
	waitUntil(t, 3*time.Second, "hold persisted listen address", func() bool {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		blocker = ln
		return true
	})
	t.Cleanup(func() {
		if blocker != nil {
			_ = blocker.Close()
		}
	})

	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s2)
	// Let recovery encounter the transient bind failure across retries while
	// the persisted address is held by the blocker.
	time.Sleep(250 * time.Millisecond)
	if e, ok := s2.Index()[agentID]; ok && e.Status == StatusRunning {
		t.Fatalf("endpoint started while persisted listen address was blocked: %+v", e)
	}
	_ = blocker.Close()
	blocker = nil
	waitUntil(t, 5*time.Second, "static registration recovered on same listen", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 &&
			e.Address == addr && e.Listen == addr && e.URL == "http://"+addr+"/mcp"
	})
	idx := s2.Index()[agentID]
	newPID, newStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	if newPID != idx.PID || !adapter.ProcessAlive(newPID, newStart) {
		t.Fatalf("recovered endpoint invalid: new=(%d,%s) idx=%+v", newPID, newStart, idx)
	}
	t.Cleanup(func() { killEndpointGroup(newPID) })
	identity, err := serve.ReadIdentityFile(layout)
	if err != nil {
		t.Fatalf("read recovered identity: %v", err)
	}
	if identity.Address != addr || identity.PID != newPID {
		t.Fatalf("recovered identity = %+v, want address %s pid %d", identity, addr, newPID)
	}
}

func TestM7G1_5PendingRecoveryReservesAgentIDAndListenAddress(t *testing.T) {
	const agentID = "agent-m7-pending-reserve"
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"listen":    addr,
		"retention": "1h",
	})
	blocker, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })

	opts := Options{
		ConfigDir:        configDir,
		RuntimeDir:       runtimeDir,
		ServeBinary:      supTestBin,
		BackoffBase:      time.Second,
		BackoffMax:       time.Second,
		FailureWindow:    5 * time.Second,
		FailureThreshold: 10,
		ReadyTimeout:     4 * time.Second,
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	startSupervisor(t, s)
	waitUntil(t, 3*time.Second, "pending recovery reservation", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		p, ok := s.pending[agentID]
		return ok && p.listen == addr
	})
	controlPath := waitControlSocket(t, runtimeDir)
	child := startSleepChild(t)
	start, _ := adapter.ProcessStartTime(child.Process.Pid)

	sameID := registerRequest(t, controlPath, RegisterRequest{
		AgentID: agentID, AgentPID: child.Process.Pid, AgentStart: start,
		Retention: serve.Duration(time.Hour),
	})
	if sameID.OK || !strings.Contains(sameID.Reason, "already registered") {
		t.Fatalf("registration during pending recovery = %+v, want refusal", sameID)
	}

	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	const otherID = "agent-m7-pending-other"
	sameListen := registerRequest(t, controlPath, RegisterRequest{
		AgentID: otherID, AgentPID: child.Process.Pid, AgentStart: start,
		Listen: addr, Retention: serve.Duration(time.Hour),
	})
	if sameListen.OK || !strings.Contains(sameListen.Reason, "already reserved") {
		t.Fatalf("registration claiming pending listen = %+v, want refusal", sameListen)
	}
	if _, ok := s.Index()[otherID]; ok {
		t.Fatalf("conflicting registration %s appeared in index", otherID)
	}

	waitUntil(t, 6*time.Second, "pending static registration recovered on reserved address", func() bool {
		e, ok := s.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.Address == addr
	})
	pid, _ := readPIDFiles(serve.LayoutFor(runtimeDir, agentID).PidFile,
		serve.LayoutFor(runtimeDir, agentID).PidStartFile)
	t.Cleanup(func() { killEndpointGroup(pid) })
	if pid <= 0 {
		t.Fatal("recovered endpoint has no pid file")
	}
}

func TestM7G1_5PendingRecoveryReleasesReservationOnCancel(t *testing.T) {
	const agentID = "agent-m7-pending-cancel"
	configDir := t.TempDir()
	runtimeDir := shortRuntimeDir(t)
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"listen":    addr,
		"retention": "1h",
	})
	blocker, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })
	s, err := New(Options{
		ConfigDir:   configDir,
		RuntimeDir:  runtimeDir,
		ServeBinary: supTestBin,
		BackoffBase: time.Hour,
		BackoffMax:  time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.loadAndAdopt(ctx); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, reserved := s.pending[agentID]
	s.mu.Unlock()
	if !reserved {
		t.Fatal("pending recovery did not reserve agent ID and listen address")
	}
	cancel()
	waitUntil(t, 3*time.Second, "pending recovery reservation released on cancel", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, ok := s.pending[agentID]
		return !ok
	})
}

func m7AcceptedSeq(t *testing.T, path string) int64 {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read accepted roster state %s: %v", path, err)
	}
	var st struct {
		Version int    `json:"version"`
		Current []byte `json:"current_roster"`
	}
	if err := json.Unmarshal(data, &st); err != nil || st.Version != 1 {
		t.Fatalf("parse accepted roster state %s: st=%+v err=%v", path, st, err)
	}
	snap, err := roster.SnapshotFromBytes(st.Current)
	if err != nil {
		t.Fatalf("parse accepted roster %s: %v", path, err)
	}
	return snap.Seq()
}

func TestM7RosterCleanupPreservesHistoryAndDeletesRest(t *testing.T) {
	t.Run("fresh generation cleanup", func(t *testing.T) {
		const agentID = "agent-m7-cleanup"
		layout := serve.LayoutFor(shortRuntimeDir(t), agentID)
		if err := os.MkdirAll(filepath.Join(layout.AgentDir, "nested"), 0o700); err != nil {
			t.Fatal(err)
		}
		historyBase := serve.RosterStateFile(layout.RuntimeDir, agentID)
		if historyBase != filepath.Join(layout.AgentDir, "roster-fork.json") {
			t.Fatalf("roster history base = %s, want per-agent legacy path", historyBase)
		}
		const forkHistory = "fork-history"
		const acceptedHistory = "accepted-history"
		files := map[string]string{
			historyBase:             forkHistory,
			historyBase + ".state":  acceptedHistory,
			layout.ConfigFile:       "config",
			layout.RegistrationFile: "registration",
			layout.StateFile:        "state",
			layout.RetentionMarker:  "expired",
			layout.IdentityFile:     "identity",
			layout.PidFile:          "123",
			layout.PidStartFile:     "start",
			layout.AdapterSocket:    "adapter",
			layout.StatusSocket:     "status",
			layout.EndpointLogFile:  "log",
			filepath.Join(layout.AgentDir, "roster-backend"): "roster",
			filepath.Join(layout.AgentDir, "stray"):          "stray",
			filepath.Join(layout.AgentDir, "nested", "file"): "nested",
		}
		for path, content := range files {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cleanupEndpointDirForRestart(layout)
		for path, want := range map[string]string{
			historyBase:            forkHistory,
			historyBase + ".state": acceptedHistory,
		} {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("roster history %s missing after cleanup: %v", path, err)
			}
			if string(data) != want {
				t.Fatalf("roster history %s = %q, want %q", path, data, want)
			}
		}
		entries, err := os.ReadDir(layout.AgentDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("agent dir entries after cleanup = %v, want only roster history files", entries)
		}
		for _, entry := range entries {
			if entry.Name() != "roster-fork.json" && entry.Name() != "roster-fork.json.state" {
				t.Fatalf("cleanup left unexpected entry %s", entry.Name())
			}
		}
	})

	t.Run("no roster history removes directory", func(t *testing.T) {
		layout := serve.LayoutFor(shortRuntimeDir(t), "agent-m7-cleanup-empty")
		if err := os.MkdirAll(layout.AgentDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{layout.ConfigFile, layout.StateFile} {
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cleanupEndpointDirForRestart(layout)
		if _, err := os.Stat(layout.AgentDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty agent dir survived cleanup: %v", err)
		}
	})

	t.Run("retirement cleanup via persisted marker", func(t *testing.T) {
		const agentID = "agent-m7-retired-history"
		runtimeDir := shortRuntimeDir(t)
		layout := serve.LayoutFor(runtimeDir, agentID)
		if err := os.MkdirAll(layout.AgentDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeJSONAtomic(layout.RegistrationFile, Registration{
			AgentID:   agentID,
			Harness:   "generic-wrapper",
			Retention: serve.Duration(time.Hour),
			Dynamic:   true,
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		historyBase := serve.RosterStateFile(runtimeDir, agentID)
		const forkData = `{"version":1,"fork_seq":7}`
		const acceptedData = `{"version":1,"current_roster":"kept"}`
		extra := map[string]string{
			layout.RetentionMarker:                  "expired\n",
			layout.ConfigFile:                       "config",
			layout.StateFile:                        "state",
			layout.PidFile:                          "123",
			layout.AdapterSocket:                    "adapter",
			filepath.Join(layout.AgentDir, "stray"): "stray",
			historyBase:                             forkData,
			historyBase + ".state":                  acceptedData,
		}
		for path, content := range extra {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		s, err := New(Options{
			ConfigDir:    t.TempDir(),
			RuntimeDir:   runtimeDir,
			ServeBinary:  supTestBin,
			BackoffBase:  50 * time.Millisecond,
			BackoffMax:   200 * time.Millisecond,
			ReadyTimeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		startSupervisor(t, s)
		waitUntil(t, 3*time.Second, "retired dynamic agent cleanup", func() bool {
			return m7RosterHistoryOnly(layout)
		})
		for path, want := range map[string]string{
			historyBase:            forkData,
			historyBase + ".state": acceptedData,
		} {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("roster history %s missing after retirement cleanup: %v", path, err)
			}
			if string(data) != want {
				t.Fatalf("roster history %s = %q, want %q", path, data, want)
			}
		}
	})
}

func TestM7FreshEndpointGenerationPreservesRosterState(t *testing.T) {
	const agentID = "agent-m7-fresh-roster"
	fx := m7NewRosterFixture(t, []string{agentID})
	seq1, err := os.ReadFile(fx.rosterPath)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	writeStaticConfig(t, configDir, map[string]any{
		"agent_id":  agentID,
		"harness":   "generic-wrapper",
		"retention": "1h",
	})
	_, opts := m7RosterSupervisor(t, fx)
	opts.ConfigDir = configDir
	s1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h1 := startSupervisor(t, s1)
	waitUntil(t, 8*time.Second, "initial roster endpoint running", func() bool {
		e, ok := s1.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.Address != ""
	})
	layout := serve.LayoutFor(opts.RuntimeDir, agentID)
	oldPID, oldStart := readPIDFiles(layout.PidFile, layout.PidStartFile)
	t.Cleanup(func() { killEndpointGroup(oldPID) })
	historyBase := serve.RosterStateFile(opts.RuntimeDir, agentID)
	waitUntil(t, 4*time.Second, "initial accepted roster state", func() bool {
		_, err := os.Stat(historyBase + ".state")
		return err == nil
	})

	seq2Roster, err := roster.ParseRoster(seq1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seq2Roster.Seq = 2
	seq2Roster.IssuedAt = now.Add(-23 * time.Hour)
	kept := make([]roster.Credential, 0, len(seq2Roster.Credentials))
	for _, c := range seq2Roster.Credentials {
		if c.ID != "cred-read" {
			kept = append(kept, c)
		}
	}
	seq2Roster.Credentials = kept
	seq2Roster.RevokedCredentials = append(seq2Roster.RevokedCredentials,
		roster.RevokedCredential{ID: "cred-read", Seq: 2})
	seq2Roster.Signatures = nil
	roster.CanonicalizeRoster(seq2Roster)
	if err := roster.SignRoster(seq2Roster, fx.coordPriv); err != nil {
		t.Fatal(err)
	}
	seq2, err := roster.CanonicalRosterBytes(seq2Roster)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.rosterPath, seq2, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(fx.rosterPath, future, future)

	tlsCfg, err := pinning.BuildTLSConfig([]string{fx.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	sg := fx.signer("node-c", fx.nodeCPriv, "cred-read", agentID+"@node-a.example.net")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-fresh-roster","version":"1"}}}`
	resp, body := sg.request(t, client, http.MethodPost,
		"https://"+s1.Index()[agentID].Address+"/mcp", initBody, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked credential on initial endpoint: status=%d body=%s", resp.StatusCode, body)
	}
	waitUntil(t, 4*time.Second, "seq2 roster state persisted", func() bool {
		return m7AcceptedSeq(t, historyBase+".state") == 2
	})

	h1.stop()
	killEndpointGroup(oldPID)
	waitUntil(t, 3*time.Second, "old endpoint process dead", func() bool {
		return !adapter.ProcessAlive(oldPID, oldStart)
	})
	if err := os.WriteFile(layout.RetentionMarker, []byte("expired\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	s2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h2 := startSupervisor(t, s2)
	waitUntil(t, 8*time.Second, "fresh endpoint generation running", func() bool {
		e, ok := s2.Index()[agentID]
		return ok && e.Status == StatusRunning && e.PID > 0 && e.PID != oldPID
	})
	newPID := s2.Index()[agentID].PID
	t.Cleanup(func() { killEndpointGroup(newPID) })
	if got := m7AcceptedSeq(t, historyBase+".state"); got != 2 {
		t.Fatalf("fresh generation accepted roster seq = %d, want 2", got)
	}

	if err := os.WriteFile(fx.rosterPath, seq1, 0o600); err != nil {
		t.Fatal(err)
	}
	future = time.Now().Add(4 * time.Second)
	_ = os.Chtimes(fx.rosterPath, future, future)
	resp, body = sg.request(t, client, http.MethodPost,
		"https://"+s2.Index()[agentID].Address+"/mcp",
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-fresh-rollback","version":"1"}}}`, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rolled-back roster accepted by fresh generation: status=%d body=%s", resp.StatusCode, body)
	}
	if got := m7AcceptedSeq(t, historyBase+".state"); got != 2 {
		t.Fatalf("fresh generation lost accepted roster seq: got %d, want 2", got)
	}
	h2.stop()
}
