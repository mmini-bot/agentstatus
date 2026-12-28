package serve

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/roster"
)

func freeTCPAddr(t *testing.T, host string) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func dialTargetFor(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

func assertNotListening(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", dialTargetFor(addr), 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("a listener is still accepting connections on %s after refusal", addr)
	}
}

func startServingCheck(t *testing.T, ep *Endpoint, pin, hostHeader string) {
	t.Helper()
	tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	url := "https://" + dialTargetFor(ep.Addr()) + "/mcp"
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request to %s: %v", url, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(body), "forbidden:") {
		t.Fatalf("TLS endpoint rejected request as forbidden: status=%d body=%q", resp.StatusCode, body)
	}
}

func TestServeTransportStartupMatrix(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "matrix")
	rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir, pin)

	t.Run("static loopback plain HTTP allowed", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-static-plain", Listen: addr, RuntimeDir: shortRuntimeDir(t),
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if ep.TLSEnabled() {
			t.Fatal("plain HTTP endpoint reports TLS enabled")
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial plain HTTP listener: %v", err)
		}
		_ = conn.Close()
	})

	t.Run("static loopback TLS allowed", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-static-tls", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if !ep.TLSEnabled() {
			t.Fatal("TLS endpoint reports TLS disabled")
		}
		startServingCheck(t, ep, pin, "")
	})

	t.Run("static non-loopback TLS allowed", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-static-nonloop-tls", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			AllowedHosts: []string{"node.example.test:8443"},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		startServingCheck(t, ep, pin, "node.example.test:8443")
	})

	t.Run("roster loopback TLS allowed", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			Policy: &PolicyRef{
				Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		startServingCheck(t, ep, pin, "")
	})

	t.Run("roster non-loopback TLS allowed", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			Policy: &PolicyRef{
				Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		startServingCheck(t, ep, pin, "node-a.example.net:8443")
	})

	t.Run("roster loopback plain HTTP refused", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			Policy: &PolicyRef{
				Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			},
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("roster backend started with plain HTTP on loopback")
		}
		if !strings.Contains(strings.ToUpper(err.Error()), "TLS") {
			t.Fatalf("refusal error does not mention TLS: %v", err)
		}
		assertNotListening(t, addr)
	})

	t.Run("roster non-loopback plain HTTP refused", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			Policy: &PolicyRef{
				Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			},
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("roster backend started with plain HTTP on non-loopback")
		}
		if !strings.Contains(strings.ToUpper(err.Error()), "TLS") {
			t.Fatalf("refusal error does not mention TLS: %v", err)
		}
		assertNotListening(t, addr)
	})

	t.Run("static non-loopback plain HTTP refused", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-static-nonloop-plain", Listen: addr, RuntimeDir: shortRuntimeDir(t),
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("static-token backend started with plain HTTP on non-loopback")
		}
		if !strings.Contains(strings.ToUpper(err.Error()), "TLS") {
			t.Fatalf("refusal error does not mention TLS: %v", err)
		}
		assertNotListening(t, addr)
	})

	t.Run("TLS without listen address refused", func(t *testing.T) {
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-tls-no-listen", RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("TLS endpoint started without a listen address")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "listen") {
			t.Fatalf("refusal error does not mention listen address: %v", err)
		}
	})

	t.Run("TLS partial or unreadable keypair refused", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-tls-partial", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath,
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("TLS endpoint started with only a certificate file")
		}
		assertNotListening(t, addr)

		addr = freeTCPAddr(t, "127.0.0.1")
		ep, err = Start(context.Background(), Config{
			AgentID: "agent-tls-badpair", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: filepath.Join(dir, "missing-cert.pem"), TLSKeyFile: keyPath,
		}, logger)
		if err == nil {
			ep.Stop()
			_ = ep.Wait()
			t.Fatal("TLS endpoint started with an unreadable certificate file")
		}
		assertNotListening(t, addr)
	})

	t.Run("TLS 1.2 refused, TLS 1.3 accepted", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-tls-version", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()

		_, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
		})
		if err == nil {
			t.Fatal("TLS 1.2 connection was accepted")
		}
		tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("TLS 1.3 pinned connection failed: %v", err)
		}
		if conn.ConnectionState().Version != tls.VersionTLS13 {
			t.Fatalf("negotiated TLS version = %x, want TLS 1.3", conn.ConnectionState().Version)
		}
		_ = conn.Close()
	})
}

func TestServeRosterTLSRefusesUnauthorizedSelfSignedCert(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name string
		pins []string
	}{
		{name: "absent pins", pins: nil},
		{name: "mismatched pins", pins: []string{strings.Repeat("f", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath, _ := writeServeSyntheticCert(t, dir, "unauthorized")
			rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir, tc.pins...)
			addr := freeTCPAddr(t, "127.0.0.1")
			ep, err := Start(context.Background(), Config{
				AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
				TLSCertFile: certPath, TLSKeyFile: keyPath,
				Policy: &PolicyRef{
					Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
				},
			}, logger)
			if err == nil {
				ep.Stop()
				_ = ep.Wait()
				t.Fatal("roster endpoint started with a self-signed certificate absent from the roster pins")
			}
			if !strings.Contains(strings.ToLower(err.Error()), "pin") && !strings.Contains(strings.ToLower(err.Error()), "authoriz") {
				t.Fatalf("unexpected refusal error: %v", err)
			}
			assertNotListening(t, addr)
		})
	}
}

func TestServeRosterTLSCertRolloverWithPublishedPins(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	certAPath, keyAPath, pinA := writeServeSyntheticCert(t, dir, "rollover-a")
	certBPath, keyBPath, pinB := writeServeSyntheticCert(t, dir, "rollover-b")
	addr := freeTCPAddr(t, "127.0.0.1")
	rosterPath, anchorPath, _, _, _ := writeServeRosterWithTarget(
		t, dir, "agent-build", "node-a", addr, []string{pinA, pinB}, "node-c-rollover")
	for _, tc := range []struct {
		name     string
		certPath string
		keyPath  string
		pin      string
	}{
		{name: "old certificate with old pin", certPath: certAPath, keyPath: keyAPath, pin: pinA},
		{name: "new certificate with new pin", certPath: certBPath, keyPath: keyBPath, pin: pinB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := Start(context.Background(), Config{
				AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
				TLSCertFile: tc.certPath, TLSKeyFile: tc.keyPath,
				Policy: &PolicyRef{
					Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
				},
			}, logger)
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer func() { ep.Stop(); _ = ep.Wait() }()
			startServingCheck(t, ep, tc.pin, "")
		})
	}
}

func TestTLSTransportHostAndOriginRestrictions(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "hostorigin")
	request := func(t *testing.T, ep *Endpoint, host, origin string) (int, string) {
		t.Helper()
		tlsCfg, err := pinning.BuildTLSConfig([]string{pin}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		req, err := http.NewRequest(http.MethodGet, "https://"+dialTargetFor(ep.Addr())+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTPS request: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	t.Run("loopback TLS preserves external host and origin rejection", func(t *testing.T) {
		addr := freeTCPAddr(t, "127.0.0.1")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-loop-tls-host", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			AllowedHosts: []string{"evil.example.test:8443"},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if status, body := request(t, ep, "evil.example.test:8443", ""); status != http.StatusForbidden || !strings.Contains(body, "Host") {
			t.Fatalf("external Host on loopback TLS listener: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "", "https://evil.example.test:8443"); status != http.StatusForbidden || !strings.Contains(body, "Origin") {
			t.Fatalf("external Origin on loopback TLS listener: status=%d body=%q", status, body)
		}
	})

	t.Run("static non-loopback TLS requires allowlisted authority", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-external-host", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			AllowedHosts:   []string{"node.example.test:8443"},
			AllowedOrigins: []string{"https://operator.example.test"},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if status, body := request(t, ep, "node.example.test:8443", ""); status == http.StatusForbidden {
			t.Fatalf("authorized Host refused: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "other.example.test:8443", ""); status != http.StatusForbidden || !strings.Contains(body, "Host") {
			t.Fatalf("unrelated Host accepted: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "node.example.test:8443", "https://evil.example.test"); status != http.StatusForbidden || !strings.Contains(body, "Origin") {
			t.Fatalf("unrelated Origin accepted: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "node.example.test:8443", "https://operator.example.test"); status == http.StatusForbidden {
			t.Fatalf("configured Origin refused: status=%d body=%q", status, body)
		}
	})

	t.Run("roster non-loopback TLS authorizes roster listen authority only", func(t *testing.T) {
		addr := freeTCPAddr(t, "0.0.0.0")
		rosterPath, anchorPath, _ := writeServeRosterFixture(t, dir, pin)
		ep, err := Start(context.Background(), Config{
			AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
			TLSCertFile: certPath, TLSKeyFile: keyPath,
			Policy: &PolicyRef{
				Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
			},
		}, logger)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { ep.Stop(); _ = ep.Wait() }()
		if status, body := request(t, ep, "node-a.example.net:8443", ""); status == http.StatusForbidden {
			t.Fatalf("roster-authorized Host refused: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "evil.example.test:8443", ""); status != http.StatusForbidden || !strings.Contains(body, "Host") {
			t.Fatalf("unrelated Host on roster TLS listener accepted: status=%d body=%q", status, body)
		}
		if status, body := request(t, ep, "node-a.example.net:8443", "https://evil.example.test"); status != http.StatusForbidden || !strings.Contains(body, "Origin") {
			t.Fatalf("unrelated Origin on roster TLS listener accepted: status=%d body=%q", status, body)
		}
	})
}

func TestServeTLSKeyPairErrorsAreSanitized(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	certAPath, keyAPath, _ := writeServeSyntheticCert(t, dir, "sanitize-a")
	_, keyBPath, _ := writeServeSyntheticCert(t, dir, "sanitize-b")
	missingCertPath := filepath.Join(dir, "secret-dir-missing-cert.pem")
	missingKeyPath := filepath.Join(dir, "secret-dir-missing-key.pem")
	badCertPath := filepath.Join(dir, "secret-dir-bad-cert.pem")
	badKeyPath := filepath.Join(dir, "secret-dir-bad-key.pem")
	if err := os.WriteFile(badCertPath, []byte("not a pem certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badKeyPath, []byte("not a pem key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		certPath  string
		keyPath   string
		wantParts []string
	}{
		{name: "missing certificate", certPath: missingCertPath, keyPath: keyAPath, wantParts: []string{"certificate", "unreadable"}},
		{name: "missing key", certPath: certAPath, keyPath: missingKeyPath, wantParts: []string{"private key", "unreadable"}},
		{name: "invalid certificate PEM", certPath: badCertPath, keyPath: keyAPath, wantParts: []string{"certificate", "PEM"}},
		{name: "invalid key PEM", certPath: certAPath, keyPath: badKeyPath, wantParts: []string{"private key", "PEM"}},
		{name: "mismatched key", certPath: certAPath, keyPath: keyBPath, wantParts: []string{"do not match"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := freeTCPAddr(t, "127.0.0.1")
			ep, err := Start(context.Background(), Config{
				AgentID: "agent-bad-tls", Listen: addr, RuntimeDir: shortRuntimeDir(t),
				TLSCertFile: tc.certPath, TLSKeyFile: tc.keyPath,
			}, logger)
			if err == nil {
				ep.Stop()
				_ = ep.Wait()
				t.Fatal("TLS endpoint started with an invalid key pair")
			}
			assertNotListening(t, addr)
			msg := err.Error()
			for _, want := range tc.wantParts {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q missing %q", msg, want)
				}
			}
			for _, secret := range []string{dir, tc.certPath, tc.keyPath, "PRIVATE KEY"} {
				if strings.Contains(msg, secret) {
					t.Errorf("error %q discloses %q", msg, secret)
				}
			}
		})
	}
}

func writeServeRosterWithTarget(t *testing.T, dir, agentID, nodeID, listen string, pins []string, clientSeed string) (rosterPath, anchorPath string, clientPriv ed25519.PrivateKey, rosterBytes []byte, anchorBytes []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-24 * time.Hour)
	na := now.Add(30 * 24 * time.Hour)
	issued := now.Add(-24 * time.Hour)
	coordPriv, coordPub := serveSyntheticKey(t, "coord")
	_, nodeAPub := serveSyntheticKey(t, "node-a")
	_, nodeBPub := serveSyntheticKey(t, "node-b")
	clientPriv, clientPub := serveSyntheticKey(t, clientSeed)
	r := &roster.Roster{
		Version: 1, Seq: 1, IssuedAt: issued, NotBefore: nb, NotAfter: na,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub),
		}},
		Nodes: []roster.Node{
			{
				ID: nodeID, Key: roster.PublicKeyText(nodeAPub), Roles: []string{"agent-host"},
				Listen: listen, HasListen: true, TLSSPKISHA256: append([]string(nil), pins...),
			},
			{ID: "node-b", Key: roster.PublicKeyText(nodeBPub), Roles: []string{"operator"}, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(clientPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents: []roster.Agent{{ID: agentID, Node: nodeID, Holders: []string{"node-b"}}},
		Credentials: []roster.Credential{{
			ID: "cred-read", Node: "node-c", Scope: "read",
			Agents: []string{agentID}, HolderFor: []string{},
			NotBefore: nb, NotAfter: na,
		}},
		RevokedKeys: []roster.RevokedKey{}, RevokedCredentials: []roster.RevokedCredential{},
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, coordPriv); err != nil {
		t.Fatal(err)
	}
	var err error
	rosterBytes, err = roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	anchorBytes, err = roster.CanonicalAnchorBytes(&roster.Anchor{
		Version: 1, Threshold: 1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rosterPath = filepath.Join(dir, "e2e-roster.json")
	anchorPath = filepath.Join(dir, "e2e-anchor.json")
	if err := os.WriteFile(rosterPath, rosterBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return rosterPath, anchorPath, clientPriv, rosterBytes, anchorBytes
}

func TestServeRosterTLSEndToEndWithPin(t *testing.T) {
	dir := t.TempDir()
	addr := freeTCPAddr(t, "127.0.0.1")
	certPath, keyPath, pin := writeServeSyntheticCert(t, dir, "e2e")
	rosterPath, anchorPath, clientPriv, rosterBytes, anchorBytes := writeServeRosterWithTarget(
		t, dir, "agent-build", "node-a", addr, []string{pin}, "node-c-e2e")

	anchor, err := roster.ParseAnchor(anchorBytes)
	if err != nil {
		t.Fatal(err)
	}
	verifier := roster.NewVerifier(anchor, 60*time.Second, nil)
	snap, err := verifier.Accept(rosterBytes)
	if err != nil {
		t.Fatalf("verified roster snapshot: %v", err)
	}
	target, err := pinning.ResolveAgentNode(snap, "agent-build")
	if err != nil {
		t.Fatalf("ResolveAgentNode: %v", err)
	}
	if target.Listen != addr || len(target.Pins) != 1 || target.Pins[0] != pin {
		t.Fatalf("resolved target = %+v, want listen=%s pin=%s", target, addr, pin)
	}
	tlsCfg, err := target.TLSConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}

	ep, err := Start(context.Background(), Config{
		AgentID: "agent-build", Listen: addr, RuntimeDir: shortRuntimeDir(t),
		TLSCertFile: certPath, TLSKeyFile: keyPath,
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { ep.Stop(); _ = ep.Wait() }()

	// Missing auth is refused over TLS with the roster error code.
	resp, err := client.Get("https://" + target.Listen + "/mcp")
	if err != nil {
		t.Fatalf("TLS GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "missing_auth" || len(body) != 0 {
		t.Fatalf("missing auth over TLS: status=%d code=%q body=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"), body)
	}

	ts := time.Now().UTC().Truncate(time.Second).Add(time.Second)
	sum := sha256.Sum256(nil)
	hdr, err := roster.SignRequestHeader(clientPriv, roster.RequestInput{
		Method: "GET", Path: "/mcp", Query: "", Audience: "agent-build@127.0.0.1",
		Node: "node-c", Credential: "cred-read", Timestamp: roster.FormatTimestamp(ts),
		Nonce: fmt.Sprintf("%032x", time.Now().UnixNano()), BodyDigest: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+target.Listen+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("AgentStatus-Auth", hdr)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("signed TLS GET: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.Header.Get("AgentStatus-Error") != "" {
		t.Fatalf("valid signed request over pinned TLS refused: status=%d code=%q", resp.StatusCode, resp.Header.Get("AgentStatus-Error"))
	}

	// A TLS 1.2 client is refused.
	if _, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", target.Listen, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
	}); err == nil {
		t.Fatal("TLS 1.2 client was accepted by roster endpoint")
	}

	// Plain HTTP on loopback with the roster backend is refused at startup.
	plainAddr := freeTCPAddr(t, "127.0.0.1")
	if ep2, err := Start(context.Background(), Config{
		AgentID: "agent-build", Listen: plainAddr, RuntimeDir: shortRuntimeDir(t),
		Policy: &PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		ep2.Stop()
		_ = ep2.Wait()
		t.Fatal("plain HTTP loopback roster endpoint started")
	} else if !strings.Contains(strings.ToUpper(err.Error()), "TLS") {
		t.Fatalf("plain HTTP roster refusal error: %v", err)
	}
	assertNotListening(t, plainAddr)
}
