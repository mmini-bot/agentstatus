package serve

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/roster"
)

func serveSyntheticKey(t *testing.T, label string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	sum := sha256.Sum256([]byte("agentstatus-serve-synthetic-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp.Private, kp.Public
}

func writeServeRosterFixture(t *testing.T, dir string, pins ...string) (rosterPath, anchorPath string, nodeCPriv ed25519.PrivateKey) {
	t.Helper()
	rosterPath, anchorPath, _, nodeCPriv = writeServeRosterFixtureWithCoord(t, dir, pins...)
	return rosterPath, anchorPath, nodeCPriv
}

func writeServeRosterFixtureWithCoord(t *testing.T, dir string, pins ...string) (rosterPath, anchorPath string, coordPriv, nodeCPriv ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-24 * time.Hour)
	na := now.Add(30 * 24 * time.Hour)
	issued := now.Add(-24 * time.Hour)
	coordPriv, coordPub := serveSyntheticKey(t, "coord")
	nodeAPriv, nodeAPub := serveSyntheticKey(t, "node-a")
	_, nodeBPub := serveSyntheticKey(t, "node-b")
	nodeCPriv, nodeCPub := serveSyntheticKey(t, "node-c")
	_ = nodeAPriv
	r := &roster.Roster{
		Version: 1, Seq: 1, IssuedAt: issued, NotBefore: nb, NotAfter: na,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub),
		}},
		Nodes: []roster.Node{
			{ID: "node-a", Key: roster.PublicKeyText(nodeAPub), Roles: []string{"agent-host"}, Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: append([]string(nil), pins...)},
			{ID: "node-b", Key: roster.PublicKeyText(nodeBPub), Roles: []string{"operator"}, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(nodeCPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents: []roster.Agent{{ID: "agent-build", Node: "node-a", Holders: []string{"node-b"}}},
		Credentials: []roster.Credential{{
			ID: "cred-read", Node: "node-c", Scope: "read",
			Agents: []string{"agent-build"}, HolderFor: []string{},
			NotBefore: nb, NotAfter: na,
		}},
		RevokedKeys: []roster.RevokedKey{}, RevokedCredentials: []roster.RevokedCredential{},
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, coordPriv); err != nil {
		t.Fatal(err)
	}
	rosterBytes, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	anchorBytes, err := roster.CanonicalAnchorBytes(&roster.Anchor{
		Version: 1, Threshold: 1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rosterPath = filepath.Join(dir, "roster.json")
	anchorPath = filepath.Join(dir, "anchor.json")
	if err := os.WriteFile(rosterPath, rosterBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return rosterPath, anchorPath, coordPriv, nodeCPriv
}

func TestServeRosterBackendRefusesNonLoopbackAndBadConfig(t *testing.T) {
	dir := t.TempDir()
	rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir)
	cfg := Config{
		AgentID: "agent-build", Listen: "0.0.0.0:0", RuntimeDir: filepath.Join(dir, "run"),
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}
	if ep, err := Start(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		ep.Stop()
		_ = ep.Wait()
		t.Fatalf("roster backend with non-loopback listener started")
	} else if !strings.Contains(err.Error(), "TLS") && !strings.Contains(err.Error(), "loopback") {
		t.Errorf("unexpected non-loopback error: %v", err)
	}

	// Role mapped to level 4 is a fatal bad_config at startup.
	certPath, keyPath, _ := writeServeSyntheticCert(t, dir, "badcfg")
	badCfg := Config{
		AgentID: "agent-build", Listen: "127.0.0.1:0", RuntimeDir: filepath.Join(dir, "run2"),
		TLSCertFile: certPath, TLSKeyFile: keyPath,
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			RoleBaseline: map[string]int{"operator": 4},
		},
	}
	if ep, err := Start(context.Background(), badCfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		ep.Stop()
		_ = ep.Wait()
		t.Fatalf("role level 4 config started")
	} else if roster.ErrorCode(err) != roster.CodeBadConfig {
		t.Errorf("bad config error code = %q, want bad_config (%v)", roster.ErrorCode(err), err)
	}
}

func TestServeRosterBackendStartsAndUsesHeader(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "serve")
	rosterPath, anchorPath, nodeCPriv := writeServeRosterFixture(t, dir, pin)
	cfgPath := filepath.Join(dir, "config.json")
	runtimeDir := shortRuntimeDir(t)
	cfgJSON := fmt.Sprintf(`{
  "agent_id": "agent-build",
  "listen": "127.0.0.1:0",
  "tls_cert_file": %q,
  "tls_key_file": %q,
  "runtime_dir": %q,
  "policy": {
    "backend": "roster",
    "roster_file": %q,
    "anchor_file": %q,
    "node_id": "node-a",
    "scope_table": {"read": 2},
    "role_baseline": {"operator": 3},
    "skew": "60s",
    "nonce_per_node_capacity": 16
  }
}`, certPath, keyPath, runtimeDir, rosterPath, anchorPath)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResolveTokenFile() != "" {
		t.Fatalf("roster backend resolved a token file: %q", cfg.ResolveTokenFile())
	}
	if cfg.ResolveRosterFile() != rosterPath || cfg.ResolveAnchorFile() != anchorPath || cfg.ResolveNodeID() != "node-a" {
		t.Fatalf("roster resolution failed: %+v", cfg.Policy)
	}
	if cfg.ResolveRosterSkew().Std() != 60*time.Second {
		t.Fatalf("roster skew = %v", cfg.ResolveRosterSkew().Std())
	}
	if cfg.TLSCertFile != certPath || cfg.TLSKeyFile != keyPath {
		t.Fatalf("TLS config = %q, %q", cfg.TLSCertFile, cfg.TLSKeyFile)
	}
	if err := cfg.DefaultConfig(); err != nil {
		t.Fatal(err)
	}
	ep, err := Start(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()

	tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}

	// Missing header is refused with missing_auth and no body.
	req, _ := http.NewRequest(http.MethodGet, "https://"+ep.Addr()+"/mcp", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "missing_auth" || len(body) != 0 {
		t.Fatalf("missing header: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}

	// A valid AgentStatus-Auth request passes authentication (using a
	// timestamp after process start to avoid the startup guard).
	ts := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	sum := sha256.Sum256(nil)
	hdr, err := roster.SignRequestHeader(nodeCPriv, roster.RequestInput{
		Method: "GET", Path: "/mcp", Query: "", Audience: "agent-build@node-a.example.net",
		Node: "node-c", Credential: "cred-read", Timestamp: roster.FormatTimestamp(ts),
		Nonce: strings.Repeat("ab", 16), BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, "https://"+ep.Addr()+"/mcp", nil)
	req.Header.Set("AgentStatus-Auth", hdr)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Fatalf("valid roster request refused: code=%q", resp.Header.Get("AgentStatus-Error"))
	}
}

func TestServeRosterStdioAndAttachRejected(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "stdio")
	rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir, pin)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stdioCfg := Config{
		AgentID: "agent-build", Listen: "127.0.0.1:0", RuntimeDir: filepath.Join(dir, "run"),
		StdioOnly: true, StdioLevel: 3, StdioLevelSet: true,
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}
	if ep, err := Start(context.Background(), stdioCfg, logger); err == nil {
		ep.Stop()
		_ = ep.Wait()
		t.Fatal("roster backend with stdio-only mode started")
	}

	runtimeDir := shortRuntimeDir(t)
	httpCfg := Config{
		AgentID: "agent-build", Listen: "127.0.0.1:0", RuntimeDir: runtimeDir,
		TLSCertFile: certPath, TLSKeyFile: keyPath,
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}
	ep, err := Start(context.Background(), httpCfg, logger)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	if err := RunStdioAttach(context.Background(), "agent-build", runtimeDir, policy.LevelRuntime, logger); err == nil {
		t.Fatal("attach to roster-backed endpoint was allowed")
	} else if !strings.Contains(err.Error(), "roster") {
		t.Fatalf("unexpected attach error: %v", err)
	}
}

func TestServeRosterOptionsStarRequiresAuthAndTargetChecks(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "options")
	rosterPath, anchorPath, nodeCPriv := writeServeRosterFixture(t, dir, pin)
	runtimeDir := shortRuntimeDir(t)
	cfg := Config{
		AgentID: "agent-build", Listen: "127.0.0.1:0", RuntimeDir: runtimeDir,
		TLSCertFile: certPath, TLSKeyFile: keyPath,
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}
	ep, err := Start(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()
	addr := ep.Addr()
	tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}

	send := func(extra string) *http.Response {
		t.Helper()
		conn, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", addr, extra); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodOptions})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := send("")
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "missing_auth" || len(body) != 0 {
		t.Fatalf("unauthenticated OPTIONS *: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}

	ts := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	sum := sha256.Sum256(nil)
	hdr, err := roster.SignRequestHeader(nodeCPriv, roster.RequestInput{
		Method: "OPTIONS", Path: "/", Query: "", Audience: "agent-build@node-a.example.net",
		Node: "node-c", Credential: "cred-read", Timestamp: roster.FormatTimestamp(ts),
		Nonce: strings.Repeat("cd", 16), BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp = send("AgentStatus-Auth: " + hdr + "\r\n")
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "malformed_request" || len(body) != 0 {
		t.Fatalf("signed OPTIONS *: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}
}

func TestServeStaticAttachCannotCrossToRosterRestart(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "cross")
	rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir, pin)
	runtimeDir := shortRuntimeDir(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const agentID = "agent-attach-cross"

	staticEp, err := Start(context.Background(), Config{
		AgentID:    agentID,
		Listen:     "127.0.0.1:0",
		RuntimeDir: runtimeDir,
		Harness:    "static-harness",
		Retention:  Duration(time.Hour),
	}, logger)
	if err != nil {
		t.Fatalf("start static endpoint: %v", err)
	}
	layout := LayoutFor(runtimeDir, agentID)
	store := &remoteStore{agentID: agentID, socket: layout.StatusSocket, timeout: time.Second}
	before := store.Snapshot()
	if before.Runtime.Harness != "static-harness" {
		t.Fatalf("static snapshot before restart: %+v", before)
	}
	staticEp.Stop()
	if err := staticEp.Wait(); err != nil {
		t.Fatalf("stop static endpoint: %v", err)
	}

	rosterEp, err := Start(context.Background(), Config{
		AgentID:     agentID,
		Listen:      "127.0.0.1:0",
		RuntimeDir:  runtimeDir,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
		Harness:     "roster-harness",
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}, logger)
	if err != nil {
		t.Fatalf("start roster endpoint: %v", err)
	}
	defer func() { rosterEp.Stop(); _ = rosterEp.Wait() }()

	after := store.Snapshot()
	if after.Availability.Effective != endpoint.StateUnknown {
		t.Fatalf("existing attachment received post-restart snapshot: %+v", after)
	}
	if after.Runtime.Harness == "roster-harness" {
		t.Fatalf("existing attachment crossed to roster backend: %+v", after)
	}
	// A fresh same-user remote store receives only the non-sensitive snapshot
	// from the roster-backed status socket; the sensitive block stays absent.
	unbound := &remoteStore{agentID: agentID, socket: layout.StatusSocket, timeout: time.Second}
	if snap := unbound.Snapshot(); snap.Runtime.Harness != "roster-harness" {
		t.Fatalf("unbound same-user status connection missed roster snapshot: %+v", snap)
	} else if snap.Sensitive != nil {
		t.Fatalf("unbound roster status snapshot included sensitive block: %+v", snap.Sensitive)
	}
	if err := RunStdioAttach(context.Background(), agentID, runtimeDir, policy.LevelRuntime, logger); err == nil {
		t.Fatal("fresh attach to roster-backed endpoint was allowed")
	}
}
