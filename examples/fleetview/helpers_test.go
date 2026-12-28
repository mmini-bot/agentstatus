package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/roster"
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func buildFleetview(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fleetview")
	cmd := exec.Command("go", "build", "-o", bin, "./examples/fleetview")
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build fleetview: %v\n%s", err, out)
	}
	return bin
}

func runFleetview(t *testing.T, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("running fleetview: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return outBuf.String(), errBuf.String(), code
}

func testKey(t *testing.T, label string) *roster.KeyPair {
	t.Helper()
	sum := sha256.Sum256([]byte("fleetview-synthetic-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

type certMaterial struct {
	tlsCert tls.Certificate
	pin     string
	cert    *x509.Certificate
}

func makeCert(t *testing.T, label string) certMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serialSum := sha256.Sum256([]byte("fleetview-cert-" + label))
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serialSum[:8]),
		Subject:               pkix.Name{CommonName: "fleetview-synthetic-" + label},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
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
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certMaterial{
		tlsCert: tlsCert,
		pin:     rosterSPKIPin(cert),
		cert:    cert,
	}
}

func rosterSPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return fmt.Sprintf("%x", sum[:])
}

type rosterSpec struct {
	seq          int64
	coord        *roster.KeyPair
	nodeA        *roster.KeyPair
	nodeB        *roster.KeyPair
	nodeC        *roster.KeyPair
	listenA      string
	listenB      string
	pinA         string
	pinB         string
	notBefore    time.Time
	issuedAt     time.Time
	notAfter     time.Time
	agentHolders []string
	agents       []roster.Agent
	credentials  []roster.Credential
	revokedCreds []roster.RevokedCredential
	revokedKeys  []roster.RevokedKey
}

func (s rosterSpec) roster(t *testing.T) *roster.Roster {
	t.Helper()
	agents := []roster.Agent{
		{ID: "a1", Node: "node-a", Holders: append([]string(nil), s.agentHolders...)},
		{ID: "b1", Node: "node-b", Holders: []string{}},
	}
	if len(s.agents) > 0 {
		agents = make([]roster.Agent, 0, len(s.agents))
		for _, ag := range s.agents {
			ag.Holders = append([]string(nil), ag.Holders...)
			agents = append(agents, ag)
		}
	}
	credentials := make([]roster.Credential, 0, len(s.credentials))
	for _, c := range s.credentials {
		c.Agents = append([]string(nil), c.Agents...)
		c.HolderFor = append([]string(nil), c.HolderFor...)
		credentials = append(credentials, c)
	}
	r := &roster.Roster{
		Version: 1, Seq: s.seq,
		IssuedAt: s.issuedAt, NotBefore: s.notBefore, NotAfter: s.notAfter,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: s.coord.KID, Key: roster.PublicKeyText(s.coord.Public),
		}},
		Nodes: []roster.Node{
			{ID: "node-a", Key: roster.PublicKeyText(s.nodeA.Public), Roles: []string{"agent-host"}, Listen: s.listenA, HasListen: true, TLSSPKISHA256: []string{s.pinA}},
			{ID: "node-b", Key: roster.PublicKeyText(s.nodeB.Public), Roles: []string{"agent-host"}, Listen: s.listenB, HasListen: true, TLSSPKISHA256: []string{s.pinB}},
			{ID: "node-c", Key: roster.PublicKeyText(s.nodeC.Public), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents:             agents,
		Credentials:        credentials,
		RevokedKeys:        append([]roster.RevokedKey(nil), s.revokedKeys...),
		RevokedCredentials: append([]roster.RevokedCredential(nil), s.revokedCreds...),
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, s.coord.Private); err != nil {
		t.Fatal(err)
	}
	return r
}

func writeRosterFiles(t *testing.T, dir, prefix string, spec rosterSpec) (rosterPath, anchorPath string, rosterBytes []byte) {
	t.Helper()
	r := spec.roster(t)
	data, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	anchor := &roster.Anchor{Version: 1, Threshold: 1, SigningKeys: append([]roster.SigningKey(nil), r.SigningKeys...)}
	anchorBytes, err := roster.CanonicalAnchorBytes(anchor)
	if err != nil {
		t.Fatal(err)
	}
	rosterPath = filepath.Join(dir, prefix+"-roster.json")
	anchorPath = filepath.Join(dir, prefix+"-anchor.json")
	if err := os.WriteFile(rosterPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, anchorBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return rosterPath, anchorPath, data
}

func writeKeyFile(t *testing.T, dir, name string, priv ed25519.PrivateKey) string {
	t.Helper()
	text, err := roster.FormatPrivateKeyFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type testEndpoint struct {
	t          *testing.T
	svc        *mcpserver.Service
	store      *endpoint.Store
	ln         net.Listener
	tlsLn      net.Listener
	srv        *http.Server
	addr       string
	counter    *atomic.Int64
	provider   *policy.RosterProvider
	agentID    string
	nodeID     string
	rosterPath string
	anchorPath string

	mu         sync.Mutex
	cert       tls.Certificate
	stopped    bool
	stopOnce   sync.Once
	seenIDs    map[string]int
	deletedIDs map[string]int
	notFound   atomic.Int64
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(data []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(data)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func listenTCP(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func newEndpointStore(agentID string) *endpoint.Store {
	now := time.Now().UTC().Truncate(time.Second)
	store := endpoint.NewStore(endpoint.Config{AgentID: agentID})
	store.SetProcess(4242, "start-1", now)
	store.ObserveProcess(endpoint.ProcessObservationAlive, "start-1", now)
	store.SetRuntimeInfo(endpoint.Runtime{
		Harness: "generic-wrapper", HarnessVersion: "0.1.0",
		Host: "test-host", Model: "model-" + agentID,
	})
	store.Heartbeat(endpoint.Heartbeat{
		At: now, State: endpoint.ReportedBusy,
		LastOutputAt: now, LastCPUChangeAt: now, RSSBytes: 4096,
	})
	phase := "testing"
	step := int64(14)
	total := int64(20)
	age := int64(1200)
	store.SetProgress(endpoint.Progress{Phase: phase, Step: &step, StepsTotal: &total, LastProgressAgeMS: &age})
	store.SetConversationSummary("Synthetic sensitive summary marker.")
	store.SetWorkItems([]string{"issue#123"})
	store.SetOperator("Avery Synthetic Operator")
	return store
}

func startEndpoint(t *testing.T, ln net.Listener, cert tls.Certificate, agentID, nodeID, rosterPath, anchorPath string, counter *atomic.Int64) *testEndpoint {
	t.Helper()
	stateDir := t.TempDir()
	provider, err := policy.NewRosterProvider(policy.RosterConfig{
		Path:          rosterPath,
		AnchorPath:    anchorPath,
		NodeID:        nodeID,
		AgentID:       agentID,
		Skew:          60 * time.Second,
		ScopeTable:    policy.DefaultScopeTable(),
		RoleBaseline:  map[string]policy.Level{},
		StartedAt:     time.Now().UTC().Add(-time.Hour),
		ForkStateFile: filepath.Join(stateDir, "fork.json"),
	})
	if err != nil {
		t.Fatalf("NewRosterProvider(%s): %v", agentID, err)
	}
	store := newEndpointStore(agentID)
	svc, err := mcpserver.New(mcpserver.Config{
		AgentID: agentID, Store: store, Policy: provider,
		StdioLevel: policy.LevelRuntime, MaxLevel: policy.LevelHolder,
	})
	if err != nil {
		t.Fatalf("mcpserver.New(%s): %v", agentID, err)
	}
	e := &testEndpoint{
		t: t, svc: svc, store: store, ln: ln, addr: ln.Addr().String(),
		counter: counter, cert: cert, provider: provider,
		agentID: agentID, nodeID: nodeID, rosterPath: rosterPath, anchorPath: anchorPath,
		seenIDs: map[string]int{}, deletedIDs: map[string]int{},
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			c := e.cert
			return &c, nil
		},
		SessionTicketsDisabled: true,
	}
	e.tlsLn = tls.NewListener(ln, tlsConfig)
	handler := svc.Handler()
	e.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
				e.mu.Lock()
				e.seenIDs[sid]++
				e.mu.Unlock()
			}
			sw := &statusRecorder{ResponseWriter: w}
			handler.ServeHTTP(sw, r)
			if sw.status == http.StatusNotFound {
				e.notFound.Add(1)
			}
			if r.Method == http.MethodDelete && sw.status >= 200 && sw.status < 300 {
				if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
					e.mu.Lock()
					e.deletedIDs[sid]++
					e.mu.Unlock()
				}
			}
		}),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = e.srv.Serve(e.tlsLn) }()
	t.Cleanup(func() {
		e.stop()
	})
	return e
}

func (e *testEndpoint) restart() *testEndpoint {
	e.t.Helper()
	addr := e.addr
	cert := e.cert
	e.stop()
	var ln net.Listener
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for {
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("restart listen on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return startEndpoint(e.t, ln, cert, e.agentID, e.nodeID, e.rosterPath, e.anchorPath, e.counter)
}

func (e *testEndpoint) reloadRoster() error {
	return e.provider.Reload()
}

func (e *testEndpoint) deletedSessions() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int, len(e.deletedIDs))
	for k, v := range e.deletedIDs {
		out[k] = v
	}
	return out
}

func (e *testEndpoint) seenSessions() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int, len(e.seenIDs))
	for k, v := range e.seenIDs {
		out[k] = v
	}
	return out
}

func (e *testEndpoint) setCert(cert tls.Certificate) {
	e.mu.Lock()
	e.cert = cert
	e.mu.Unlock()
}

func (e *testEndpoint) stop() {
	e.stopOnce.Do(func() {
		e.mu.Lock()
		e.stopped = true
		e.mu.Unlock()
		_ = e.srv.Close()
		_ = e.tlsLn.Close()
		_ = e.ln.Close()
		e.svc.Close()
	})
}

type fleetRig struct {
	dir        string
	bin        string
	rosterPath string
	anchorPath string
	keyPath    string
	addrA      string
	addrB      string
	baseSpec   rosterSpec
	endpoints  map[string]*testEndpoint

	mu      sync.Mutex
	counter map[string]*atomic.Int64
}

func (r *fleetRig) counts() (a, b int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counter["a1"].Load(), r.counter["b1"].Load()
}

func startFleetRig(t *testing.T, baseMutator func(*rosterSpec), e2Mutator func(*rosterSpec)) *fleetRig {
	t.Helper()
	dir := t.TempDir()
	coord := testKey(t, "coord")
	nodeA := testKey(t, "node-a")
	nodeB := testKey(t, "node-b")
	nodeC := testKey(t, "node-c")
	lnA := listenTCP(t)
	lnB := listenTCP(t)
	t.Cleanup(func() { _ = lnA.Close(); _ = lnB.Close() })
	certA := makeCert(t, "a")
	certB := makeCert(t, "b")
	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-time.Hour)
	issuedAt := now.Add(-time.Hour)
	notAfter := now.Add(24 * time.Hour)
	base := rosterSpec{
		seq: 1, coord: coord, nodeA: nodeA, nodeB: nodeB, nodeC: nodeC,
		listenA: lnA.Addr().String(), listenB: lnB.Addr().String(),
		pinA: certA.pin, pinB: certB.pin,
		notBefore: notBefore, issuedAt: issuedAt, notAfter: notAfter,
		agentHolders: []string{},
		credentials: []roster.Credential{
			{ID: "cred-read-a1", Node: "node-c", Scope: "read", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: notBefore, NotAfter: notAfter},
			{ID: "cred-operate-b1", Node: "node-c", Scope: "operate", Agents: []string{"b1"}, HolderFor: []string{}, NotBefore: notBefore, NotAfter: notAfter},
		},
	}
	if baseMutator != nil {
		baseMutator(&base)
	}
	rosterPath, anchorPath, rosterBytes := writeRosterFiles(t, dir, "base", base)
	e2Path := rosterPath
	if e2Mutator != nil {
		e2 := base
		e2.credentials = append([]roster.Credential(nil), base.credentials...)
		e2.revokedCreds = append([]roster.RevokedCredential(nil), base.revokedCreds...)
		e2.revokedKeys = append([]roster.RevokedKey(nil), base.revokedKeys...)
		e2Mutator(&e2)
		var e2Bytes []byte
		e2Path, _, e2Bytes = writeRosterFiles(t, dir, "e2", e2)
		_ = e2Bytes
	}
	_ = rosterBytes
	keyPath := writeKeyFile(t, dir, "node-c.key", nodeC.Private)
	counterA := &atomic.Int64{}
	counterB := &atomic.Int64{}
	epA := startEndpoint(t, lnA, certA.tlsCert, "a1", "node-a", rosterPath, anchorPath, counterA)
	epB := startEndpoint(t, lnB, certB.tlsCert, "b1", "node-b", e2Path, anchorPath, counterB)
	return &fleetRig{
		dir: dir, rosterPath: rosterPath, anchorPath: anchorPath, keyPath: keyPath,
		addrA: lnA.Addr().String(), addrB: lnB.Addr().String(),
		baseSpec:  base,
		endpoints: map[string]*testEndpoint{"a1": epA, "b1": epB},
		counter:   map[string]*atomic.Int64{"a1": counterA, "b1": counterB},
	}
}

func (r *fleetRig) baseArgs() []string {
	return []string{
		"--roster", r.rosterPath,
		"--anchor", r.anchorPath,
		"--key", r.keyPath,
		"--node", "node-c",
	}
}
