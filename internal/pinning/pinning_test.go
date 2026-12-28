package pinning

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
)

type syntheticCert struct {
	cert    *x509.Certificate
	tlsCert tls.Certificate
	pin     string
	pemData []byte
}

func makeSyntheticCert(t *testing.T, label string, isCA bool) syntheticCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial := new(big.Int).SetBytes(sha256Sum(label))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "agentstatus-synthetic-" + label},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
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
	tlsCert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return syntheticCert{
		cert:    cert,
		tlsCert: tlsCert,
		pin:     SPKISHA256(cert),
		pemData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func sha256Sum(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

type testTLSServer struct {
	addr   string
	mu     sync.Mutex
	cur    *tls.Certificate
	states chan tls.ConnectionState
	ln     net.Listener
}

func startTestTLSServer(t *testing.T, cert tls.Certificate) *testTLSServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testTLSServer{
		addr:   ln.Addr().String(),
		cur:    &cert,
		states: make(chan tls.ConnectionState, 32),
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.cur, nil
		},
	}
	s.ln = tls.NewListener(ln, cfg)
	go func() {
		for {
			conn, err := s.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tc, ok := conn.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				select {
				case s.states <- tc.ConnectionState():
				default:
				}
				var buf [1]byte
				_, _ = tc.Read(buf[:])
			}()
		}
	}()
	t.Cleanup(func() {
		_ = s.ln.Close()
		_ = ln.Close()
	})
	return s
}

func (s *testTLSServer) setCert(cert tls.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur = &cert
}

func dialWithConfig(cfg *tls.Config, addr string) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, cfg)
}

func TestSPKISHA256MatchesPEMHelper(t *testing.T) {
	c := makeSyntheticCert(t, "pin", true)
	if got := SPKISHA256(c.cert); got != c.pin || len(got) != 64 {
		t.Fatalf("SPKISHA256 = %q, want %q", got, c.pin)
	}
	got, err := SPKISHA256FromPEM(c.pemData)
	if err != nil {
		t.Fatal(err)
	}
	if got != SPKISHA256(c.cert) {
		t.Fatalf("SPKISHA256FromPEM = %q, want %q", got, SPKISHA256(c.cert))
	}
	if _, err := SPKISHA256FromPEM([]byte("not a pem certificate")); err == nil {
		t.Fatal("SPKISHA256FromPEM accepted non-PEM data")
	}
	if SPKISHA256(nil) != "" {
		t.Fatal("SPKISHA256(nil) is not empty")
	}
}

func TestPinnedDialMatchingMismatchAndRotation(t *testing.T) {
	certA := makeSyntheticCert(t, "a", true)
	certB := makeSyntheticCert(t, "b", true)
	srv := startTestTLSServer(t, certA.tlsCert)

	cfgA, err := BuildTLSConfig([]string{certA.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfgA.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3", cfgA.MinVersion)
	}
	if cfgA.ClientSessionCache != nil {
		t.Fatal("pinned config enables a client session cache")
	}
	if !cfgA.SessionTicketsDisabled {
		t.Fatal("pinned config does not disable session tickets")
	}
	if !cfgA.InsecureSkipVerify || cfgA.VerifyConnection == nil {
		t.Fatal("pinned config does not replace chain verification with a pin check")
	}

	conn, err := dialWithConfig(cfgA, srv.addr)
	if err != nil {
		t.Fatalf("matching pin dial failed: %v", err)
	}
	_ = conn.Close()

	cfgWrong, err := BuildTLSConfig([]string{certB.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialWithConfig(cfgWrong, srv.addr); err == nil {
		t.Fatal("dial with a mismatched pin succeeded")
	}

	// Rotating the server certificate makes the old pin fail on a fresh
	// connection, while a rollover pin list containing both pins succeeds.
	srv.setCert(certB.tlsCert)
	if _, err := dialWithConfig(cfgA, srv.addr); err == nil {
		t.Fatal("old pin accepted after certificate rotation")
	}
	cfgRollover, err := BuildTLSConfig([]string{certA.pin, certB.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, err = dialWithConfig(cfgRollover, srv.addr)
	if err != nil {
		t.Fatalf("rollover pin list failed on rotated certificate: %v", err)
	}
	_ = conn.Close()

	if _, err := BuildTLSConfig([]string{"not-a-pin"}, nil, ""); err == nil {
		t.Fatal("malformed pin was accepted")
	}
}

func TestPinnedDialSecondConnectionReverifies(t *testing.T) {
	certA := makeSyntheticCert(t, "resume-a", true)
	certB := makeSyntheticCert(t, "resume-b", true)
	srv := startTestTLSServer(t, certA.tlsCert)

	cfg, err := BuildTLSConfig([]string{certA.pin}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		conn, err := dialWithConfig(cfg, srv.addr)
		if err != nil {
			t.Fatalf("pinned connection %d failed: %v", i+1, err)
		}
		_ = conn.Close()
		state := <-srv.states
		if state.DidResume {
			t.Fatalf("connection %d unexpectedly resumed a session", i+1)
		}
	}

	srv.setCert(certB.tlsCert)
	if conn, err := dialWithConfig(cfg, srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("second connection resumed without re-verifying the pin")
	}
}

func TestNoPinsFallsBackToStandardValidation(t *testing.T) {
	cert := makeSyntheticCert(t, "roots", true)
	srv := startTestTLSServer(t, cert.tlsCert)

	roots := x509.NewCertPool()
	roots.AddCert(cert.cert)
	cfg, err := BuildTLSConfig(nil, roots, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.InsecureSkipVerify || cfg.VerifyConnection != nil {
		t.Fatal("unpinned config skips standard certificate validation")
	}
	conn, err := dialWithConfig(cfg, srv.addr)
	if err != nil {
		t.Fatalf("no-pins fallback dial failed against configured root: %v", err)
	}
	_ = conn.Close()

	emptyRoots := x509.NewCertPool()
	cfgUntrusted, err := BuildTLSConfig(nil, emptyRoots, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialWithConfig(cfgUntrusted, srv.addr); err == nil {
		t.Fatal("self-signed certificate not chaining to configured roots was accepted")
	}

	cfgWrongHost, err := BuildTLSConfig(nil, roots, "wrong.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialWithConfig(cfgWrongHost, srv.addr); err == nil {
		t.Fatal("certificate accepted for a host name outside its SANs")
	}

	if _, err := BuildTLSConfig(nil, roots, ""); err == nil {
		t.Fatal("no-pins fallback accepted an empty server name")
	}
}

func syntheticEd25519Key(t *testing.T, label string) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	sum := sha256.Sum256([]byte("agentstatus-pinning-synthetic-" + label))
	kp, err := roster.KeyPairFromSeed(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return kp.Private, kp.Public
}

func makeSnapshotWithNode(t *testing.T, listen string, pins []string) (*roster.Snapshot, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return makeSnapshotWithWindow(t, listen, pins, now.Add(-time.Hour), now.Add(-time.Hour), now.Add(24*time.Hour))
}

func makeSnapshotWithWindow(t *testing.T, listen string, pins []string, notBefore, issuedAt, notAfter time.Time) (*roster.Snapshot, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	coordPriv, coordPub := syntheticEd25519Key(t, "coord")
	_, nodeAPub := syntheticEd25519Key(t, "node-a")
	_, nodeBPub := syntheticEd25519Key(t, "node-b")
	clientPriv, clientPub := syntheticEd25519Key(t, "node-c")
	r := &roster.Roster{
		Version: 1, Seq: 1,
		IssuedAt: issuedAt, NotBefore: notBefore, NotAfter: notAfter,
		Threshold: 1,
		SigningKeys: []roster.SigningKey{{
			KID: roster.KeyID(coordPub), Key: roster.PublicKeyText(coordPub),
		}},
		Nodes: []roster.Node{
			{
				ID: "node-a", Key: roster.PublicKeyText(nodeAPub), Roles: []string{"agent-host"},
				Listen: listen, HasListen: true, TLSSPKISHA256: append([]string(nil), pins...),
			},
			{ID: "node-b", Key: roster.PublicKeyText(nodeBPub), Roles: []string{}, TLSSPKISHA256: []string{}},
			{ID: "node-c", Key: roster.PublicKeyText(clientPub), Roles: []string{}, TLSSPKISHA256: []string{}},
		},
		Agents: []roster.Agent{{ID: "agent-build", Node: "node-a", Holders: []string{}}},
		Credentials: []roster.Credential{{
			ID: "cred-read", Node: "node-c", Scope: "read",
			Agents: []string{"agent-build"}, HolderFor: []string{},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		}},
		RevokedKeys: []roster.RevokedKey{}, RevokedCredentials: []roster.RevokedCredential{},
	}
	roster.CanonicalizeRoster(r)
	if err := roster.SignRoster(r, coordPriv); err != nil {
		t.Fatal(err)
	}
	data, err := roster.CanonicalRosterBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := roster.SnapshotFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	return snap, clientPriv
}

func TestResolveAgentNode(t *testing.T) {
	pinA := strings.Repeat("a", 64)
	pinB := strings.Repeat("b", 64)
	snap, _ := makeSnapshotWithNode(t, "node-a.example.net:8443", []string{pinA, pinB})
	target, err := ResolveAgentNode(snap, "agent-build")
	if err != nil {
		t.Fatal(err)
	}
	if target.AgentID != "agent-build" || target.NodeID != "node-a" ||
		target.Listen != "node-a.example.net:8443" || target.Host != "node-a.example.net" ||
		target.Port != "8443" || len(target.Pins) != 2 ||
		target.Pins[0] != pinA || target.Pins[1] != pinB {
		t.Fatalf("resolved target = %+v", target)
	}
	if target.ServerName() != "node-a.example.net" {
		t.Fatalf("ServerName = %q", target.ServerName())
	}

	ipv6, _ := makeSnapshotWithNode(t, "[2001:db8::1]:9443", nil)
	target6, err := ResolveAgentNode(ipv6, "agent-build")
	if err != nil {
		t.Fatal(err)
	}
	if target6.Host != "[2001:db8::1]" || target6.ServerName() != "2001:db8::1" {
		t.Fatalf("IPv6 target = %+v, ServerName=%q", target6, target6.ServerName())
	}
	if len(target6.Pins) != 0 {
		t.Fatalf("no-pin target returned pins: %v", target6.Pins)
	}

	if _, err := ResolveAgentNode(snap, "agent-missing"); err == nil {
		t.Fatal("resolved an agent missing from the roster")
	}
	if _, err := ResolveAgentNode(nil, "agent-build"); err == nil {
		t.Fatal("resolved from a nil snapshot")
	}
}

func TestTargetNoPinsUsesListenHostAndRoots(t *testing.T) {
	cert := makeSyntheticCert(t, "target-fallback", true)
	srv := startTestTLSServer(t, cert.tlsCert)
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := makeSnapshotWithNode(t, net.JoinHostPort(host, port), nil)
	target, err := ResolveAgentNode(snap, "agent-build")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.cert)
	cfg, err := target.TLSConfig(roots)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerName != host {
		t.Fatalf("fallback ServerName = %q, want listen host %q", cfg.ServerName, host)
	}
	conn, err := dialWithConfig(cfg, srv.addr)
	if err != nil {
		t.Fatalf("fallback dial with listen host and configured root failed: %v", err)
	}
	_ = conn.Close()

	emptyRoots := x509.NewCertPool()
	cfgUntrusted, err := target.TLSConfig(emptyRoots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialWithConfig(cfgUntrusted, srv.addr); err == nil {
		t.Fatal("fallback accepted a self-signed certificate outside the roots")
	}
}

type snapshotSource struct {
	mu   sync.Mutex
	snap *roster.Snapshot
	err  error
}

func (s *snapshotSource) set(snap *roster.Snapshot, err error) {
	s.mu.Lock()
	s.snap = snap
	s.err = err
	s.mu.Unlock()
}

func (s *snapshotSource) get() (*roster.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap, s.err
}

func startTestHTTPSServer(t *testing.T, cert tls.Certificate) (string, func(tls.Certificate)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	cur := cert
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			c := cur
			return &c, nil
		},
	}
	srv := &http.Server{
		Handler:  http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	tlsLn := tls.NewListener(ln, cfg)
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
		_ = ln.Close()
	})
	return ln.Addr().String(), func(next tls.Certificate) {
		mu.Lock()
		cur = next
		mu.Unlock()
	}
}

func TestResolveAgentNodeRejectsUnusableSnapshots(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pin := strings.Repeat("a", 64)
	valid, _ := makeSnapshotWithNode(t, "node-a.example.net:8443", []string{pin})
	if _, err := ResolveAgentNode(valid, "agent-build"); err != nil {
		t.Fatalf("valid snapshot refused: %v", err)
	}

	expired, _ := makeSnapshotWithWindow(t, "node-a.example.net:8443", []string{pin},
		now.Add(-48*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, err := ResolveAgentNode(expired, "agent-build"); err == nil {
		t.Fatal("expired roster snapshot resolved a target")
	}
	notYet, _ := makeSnapshotWithWindow(t, "node-a.example.net:8443", []string{pin},
		now.Add(time.Hour), now.Add(-time.Hour), now.Add(24*time.Hour))
	if _, err := ResolveAgentNode(notYet, "agent-build"); err == nil {
		t.Fatal("not-yet-valid roster snapshot resolved a target")
	}
	futureIssue, _ := makeSnapshotWithWindow(t, "node-a.example.net:8443", []string{pin},
		now.Add(-time.Hour), now.Add(time.Hour), now.Add(24*time.Hour))
	if _, err := ResolveAgentNode(futureIssue, "agent-build"); err == nil {
		t.Fatal("roster snapshot with a future issue time resolved a target")
	}
}

func TestRosterAwareDialingTracksExpiryAndPinRemoval(t *testing.T) {
	certA := makeSyntheticCert(t, "roster-a", true)
	certB := makeSyntheticCert(t, "roster-b", true)
	srv := startTestTLSServer(t, certA.tlsCert)
	now := time.Now().UTC().Truncate(time.Second)
	source := &snapshotSource{}

	fresh := func(pins ...string) *roster.Snapshot {
		snap, _ := makeSnapshotWithNode(t, srv.addr, pins)
		return snap
	}
	expired, _ := makeSnapshotWithWindow(t, srv.addr, []string{certA.pin},
		now.Add(-48*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
	notYet, _ := makeSnapshotWithWindow(t, srv.addr, []string{certA.pin},
		now.Add(time.Hour), now.Add(-time.Hour), now.Add(24*time.Hour))

	source.set(fresh(certA.pin), nil)
	dialer, err := NewRosterDialer("agent-build", source.get, nil)
	if err != nil {
		t.Fatal(err)
	}
	dynamicCfg, err := RosterTLSConfig("agent-build", source.get, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", srv.addr)
	if err != nil {
		t.Fatalf("roster-aware dial with current pin failed: %v", err)
	}
	_ = conn.Close()
	conn, err = dialWithConfig(dynamicCfg, srv.addr)
	if err != nil {
		t.Fatalf("dynamic roster TLS config dial failed: %v", err)
	}
	_ = conn.Close()

	// Expiry invalidates both new and already configured connections.
	source.set(expired, nil)
	if conn, err := dialer.Dial("tcp", srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("dialer accepted an expired roster snapshot")
	}
	if conn, err := dialWithConfig(dynamicCfg, srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("dynamic roster TLS config accepted an expired roster snapshot")
	}
	source.set(notYet, nil)
	if conn, err := dialer.Dial("tcp", srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("dialer accepted a not-yet-valid roster snapshot")
	}

	// Rollover with both pins succeeds, then removing certA's pin rejects
	// certA on a new connection.
	source.set(fresh(certA.pin, certB.pin), nil)
	conn, err = dialer.Dial("tcp", srv.addr)
	if err != nil {
		t.Fatalf("dialer rejected rollover pin list: %v", err)
	}
	_ = conn.Close()
	source.set(fresh(certB.pin), nil)
	if conn, err := dialer.Dial("tcp", srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("dialer accepted a removed pin on a new connection")
	}
	if conn, err := dialWithConfig(dynamicCfg, srv.addr); err == nil {
		_ = conn.Close()
		t.Fatal("dynamic roster TLS config accepted a removed pin on a new connection")
	}

	srv.setCert(certB.tlsCert)
	conn, err = dialer.Dial("tcp", srv.addr)
	if err != nil {
		t.Fatalf("dialer rejected rotated certificate with published pin: %v", err)
	}
	_ = conn.Close()
}

func TestRosterClientInvalidatesCachedTransportOnBindingAndExpiry(t *testing.T) {
	certA := makeSyntheticCert(t, "http-a", true)
	certB := makeSyntheticCert(t, "http-b", true)
	addr, setCert := startTestHTTPSServer(t, certA.tlsCert)
	now := time.Now().UTC().Truncate(time.Second)
	source := &snapshotSource{}
	fresh := func(pins ...string) *roster.Snapshot {
		snap, _ := makeSnapshotWithNode(t, addr, pins)
		return snap
	}
	expired, _ := makeSnapshotWithWindow(t, addr, []string{certA.pin},
		now.Add(-48*time.Hour), now.Add(-48*time.Hour), now.Add(-time.Hour))
	source.set(fresh(certA.pin), nil)

	rc, err := NewRosterClient("agent-build", source.get, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := rc.HTTPClient()
	get := func() error {
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Body.Close()
	}
	if err := get(); err != nil {
		t.Fatalf("first roster HTTP request failed: %v", err)
	}
	if err := get(); err != nil {
		t.Fatalf("second cached roster HTTP request failed: %v", err)
	}

	// Removing the current pin changes the roster binding, closes the cached
	// idle transport and forces a new handshake that rejects certA.
	source.set(fresh(certB.pin), nil)
	if err := get(); err == nil {
		t.Fatal("cached roster transport kept accepting a removed pin")
	}

	// Restoring the pin works through a fresh transport, and an expired
	// snapshot blocks even a previously working binding.
	source.set(fresh(certA.pin), nil)
	if err := get(); err != nil {
		t.Fatalf("request after restoring pin failed: %v", err)
	}
	source.set(expired, nil)
	if err := get(); err == nil {
		t.Fatal("roster HTTP client accepted an expired roster snapshot")
	}

	// Rotating the server certificate and publishing the new pin works.
	source.set(fresh(certB.pin), nil)
	setCert(certB.tlsCert)
	if err := get(); err != nil {
		t.Fatalf("request after certificate rotation failed: %v", err)
	}
}

func TestRosterClientRefusesNonHTTPSRequestsAndRedirects(t *testing.T) {
	certA := makeSyntheticCert(t, "scheme-a", true)
	var plainHits int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&plainHits, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(plain.Close)
	plainAddr := strings.TrimPrefix(plain.URL, "http://")

	source := &snapshotSource{}
	plainSnap, _ := makeSnapshotWithNode(t, plainAddr, []string{certA.pin})
	source.set(plainSnap, nil)
	rc, err := NewRosterClient("agent-build", source.get, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := rc.HTTPClient()

	if resp, err := client.Get("http://" + plainAddr + "/insecure"); err == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("roster client accepted a plain http:// request")
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+plainAddr+"/direct", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := rc.RoundTrip(req); err == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("roster client RoundTrip accepted a plain http:// request")
	}
	if got := atomic.LoadInt32(&plainHits); got != 0 {
		t.Fatalf("plain http:// requests reached server %d times", got)
	}

	redirectLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redirectTLS := tls.NewListener(redirectLn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certA.tlsCert},
	})
	redirectSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/https-redirect":
				http.Redirect(w, r, "https://"+r.Host+"/final", http.StatusFound)
			case "/final":
				w.WriteHeader(http.StatusNoContent)
			default:
				http.Redirect(w, r, plain.URL+"/redirected", http.StatusFound)
			}
		}),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = redirectSrv.Serve(redirectTLS) }()
	t.Cleanup(func() {
		_ = redirectSrv.Close()
		_ = redirectTLS.Close()
		_ = redirectLn.Close()
	})
	redirectAddr := redirectLn.Addr().String()
	redirectSnap, _ := makeSnapshotWithNode(t, redirectAddr, []string{certA.pin})
	source.set(redirectSnap, nil)

	if resp, err := client.Get("https://" + redirectAddr + "/to-http"); err == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("roster client followed a redirect to plain http://")
	}
	if got := atomic.LoadInt32(&plainHits); got != 0 {
		t.Fatalf("redirected plain http:// requests reached server %d times", got)
	}

	resp, err := client.Get("https://" + redirectAddr + "/https-redirect")
	if err != nil {
		t.Fatalf("roster client refused an https redirect: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("https redirect status = %d, want 204", resp.StatusCode)
	}
}

func TestPinnedTLSConfigAliases(t *testing.T) {
	c := makeSyntheticCert(t, "alias", true)
	cfg, err := ClientTLSConfig([]string{c.pin}, nil, "")
	if err != nil || cfg == nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	cfg, err = PinnedTLSConfig([]string{c.pin}, nil, "")
	if err != nil || cfg == nil {
		t.Fatalf("PinnedTLSConfig: %v", err)
	}
	if _, err := SPKISHA256FromPEM([]byte("-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n")); err == nil {
		t.Fatal("invalid PEM certificate accepted")
	}
}
