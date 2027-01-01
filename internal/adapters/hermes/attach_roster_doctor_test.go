package hermes

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/pinning"
	"github.com/mmini-bot/agentstatus/internal/roster"
	"github.com/mmini-bot/agentstatus/internal/serve"
)

func rosterDoctorKey(t *testing.T, label string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	sum := sha256.Sum256([]byte("agentstatus-roster-doctor-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp.Private, kp.Public
}

func writeRosterDoctorCert(t *testing.T, dir, agentID string) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentstatus-roster-doctor-" + agentID},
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
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, pinning.SPKISHA256(cert)
}

func writeRosterDoctorFixture(t *testing.T, dir, agentID, pin string) (string, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-24 * time.Hour)
	na := now.Add(30 * 24 * time.Hour)
	coordPriv, coordPub := rosterDoctorKey(t, "coord")
	_, nodeAPub := rosterDoctorKey(t, "node-a")
	_, nodeBPub := rosterDoctorKey(t, "node-b")
	_, nodeCPub := rosterDoctorKey(t, "node-c")
	r := &roster.Roster{
		Version: 1, Seq: 1, IssuedAt: now.Add(-24 * time.Hour), NotBefore: nb, NotAfter: na,
		Threshold:   1,
		SigningKeys: []roster.SigningKey{{KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub)}},
		Nodes: []roster.Node{
			{ID: "node-a", Key: roster.PublicKeyText(nodeAPub), Roles: []string{"agent-host"}, Listen: "node-a.example.net:8443", HasListen: true, TLSSPKISHA256: []string{pin}},
			{ID: "node-b", Key: roster.PublicKeyText(nodeBPub), Roles: []string{"operator"}, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(nodeCPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents: []roster.Agent{{ID: agentID, Node: "node-a", Holders: []string{"node-b"}}},
		Credentials: []roster.Credential{{
			ID: "cred-read", Node: "node-c", Scope: "read", Agents: []string{agentID},
			HolderFor: []string{}, NotBefore: nb, NotAfter: na,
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
	rosterPath := filepath.Join(dir, "roster.json")
	anchorPath := filepath.Join(dir, "anchor.json")
	if err := os.WriteFile(rosterPath, rosterBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return rosterPath, anchorPath
}

func TestDoctorEndpointSnapshotPassesOnRosterBackedEndpoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("doctor endpoint snapshot Unix roster status test")
	}
	const agentID = "agent-build"
	stateDir, runtimeDir, _, release := setupDoctorFixture(t, agentID)
	defer release()
	dir := t.TempDir()
	certPath, keyPath, pin := writeRosterDoctorCert(t, dir, agentID)
	rosterPath, anchorPath := writeRosterDoctorFixture(t, dir, agentID, pin)
	ep, err := serve.Start(context.Background(), serve.Config{
		AgentID:              agentID,
		Listen:               "127.0.0.1:0",
		RuntimeDir:           runtimeDir,
		TLSCertFile:          certPath,
		TLSKeyFile:           keyPath,
		Harness:              "roster-harness",
		Retention:            serve.Duration(time.Hour),
		ProcessCheckInterval: serve.Duration(50 * time.Millisecond),
		PersistInterval:      serve.Duration(50 * time.Millisecond),
		Policy: &serve.PolicyRef{
			Backend: "roster", RosterFile: rosterPath, AnchorFile: anchorPath, NodeID: "node-a",
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("start roster endpoint: %v", err)
	}
	now := time.Now()
	start, err := adapter.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	store := ep.Store()
	store.SetProcess(os.Getpid(), start, now)
	store.SetExternalHello("peer_cred", 1, now, 0, "")
	shimConnected := true
	dropped := int64(0)
	store.UpdateExternalHeartbeat(&shimConnected, &dropped, false, false, now)
	shimMissing := false
	store.UpdateExternalRuntime("full", "peer_cred", &shimMissing, now)

	report := RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
	if !report.Pass {
		t.Fatalf("doctor failed on healthy roster endpoint: %+v", report)
	}
	if c := doctorCheck(report, "endpoint_snapshot"); !c.Pass {
		t.Fatalf("endpoint_snapshot check = %+v", c)
	}

	// Degraded observation still fails the roster-backed endpoint check.
	shimMissing = true
	store.UpdateExternalRuntime("liveness_only", "peer_cred", &shimMissing, time.Now())
	report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
	if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
		t.Fatalf("doctor passed degraded roster endpoint: %+v", report)
	}
	if c := doctorCheck(report, "endpoint_snapshot"); !strings.Contains(c.Reason, "observation") && !strings.Contains(c.Reason, "shim_connected") {
		t.Fatalf("degraded roster endpoint check = %+v", c)
	}

	// An unreachable roster-backed endpoint still fails.
	ep.Stop()
	if err := ep.Wait(); err != nil {
		t.Fatalf("roster endpoint wait: %v", err)
	}
	report = RunDoctor(DoctorOptions{AgentID: agentID, StateDir: stateDir, RuntimeDir: runtimeDir})
	if report.Pass || doctorCheck(report, "endpoint_snapshot").Pass {
		t.Fatalf("doctor passed unreachable roster endpoint: %+v", report)
	}
	if c := doctorCheck(report, "endpoint_snapshot"); !strings.Contains(c.Reason, "unreachable") {
		t.Fatalf("unreachable roster endpoint check = %+v", c)
	}
}
