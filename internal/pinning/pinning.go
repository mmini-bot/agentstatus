// Package pinning implements TLS certificate pinning for roster-backed
// clients. Pins are the lowercase hex SHA-256 digest of the DER
// SubjectPublicKeyInfo of the server's leaf certificate, as defined by
// section 6 of the roster specification.
package pinning

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/roster"
)

// SPKISHA256 returns the lowercase hex SHA-256 over the DER
// SubjectPublicKeyInfo of cert. It returns the empty string for a nil
// certificate.
func SPKISHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// SPKISHA256Hex is an alias for SPKISHA256.
func SPKISHA256Hex(cert *x509.Certificate) string {
	return SPKISHA256(cert)
}

// SPKISHA256FromPEM parses the first PEM certificate in data as the leaf and
// returns its SPKI SHA-256 pin.
func SPKISHA256FromPEM(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("pinning: no PEM certificate found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("pinning: parsing certificate: %w", err)
	}
	return SPKISHA256(cert), nil
}

// Target is the transport endpoint of the node that owns an agent, resolved
// from a verified roster snapshot.
type Target struct {
	AgentID string
	NodeID  string
	Listen  string
	// Host is the listen host exactly as written in the roster. IPv6 hosts
	// keep their square brackets.
	Host string
	Port string
	Pins []string

	notBefore time.Time
	issuedAt  time.Time
	notAfter  time.Time
}

// ServerName returns the listen host suitable for tls.Config.ServerName. IPv6
// brackets are removed.
func (t Target) ServerName() string {
	host := strings.TrimSpace(t.Host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host
}

// ValidateSnapshotAt checks that snap is present and inside its validity
// window at now. It rejects nil, expired and not-yet-valid snapshots.
func ValidateSnapshotAt(snap *roster.Snapshot, now time.Time) error {
	if snap == nil {
		return errors.New("pinning: nil roster snapshot")
	}
	notBefore := snap.NotBefore()
	notAfter := snap.NotAfter()
	if notBefore.IsZero() || notAfter.IsZero() || !notBefore.Before(notAfter) {
		return errors.New("pinning: roster snapshot has an invalid validity window")
	}
	if now.Before(notBefore) || snap.IssuedAt().After(now) {
		return errors.New("pinning: roster snapshot is not yet valid")
	}
	if !now.Before(notAfter) {
		return errors.New("pinning: roster snapshot has expired")
	}
	return nil
}

// ResolveAgentNode resolves the owning node of agentID from a verified roster
// snapshot and returns its listen address and allowed TLS pins. It refuses
// snapshots outside their validity window.
func ResolveAgentNode(snap *roster.Snapshot, agentID string) (Target, error) {
	return ResolveAgentNodeAt(snap, agentID, time.Now().UTC())
}

// ResolveAgentNodeAt is ResolveAgentNode with an explicit clock.
func ResolveAgentNodeAt(snap *roster.Snapshot, agentID string, now time.Time) (Target, error) {
	if err := ValidateSnapshotAt(snap, now); err != nil {
		return Target{}, err
	}
	agent, ok := snap.AgentByID(agentID)
	if !ok {
		return Target{}, fmt.Errorf("pinning: agent %q is not in the roster", agentID)
	}
	node, ok := snap.NodeByID(agent.Node)
	if !ok {
		return Target{}, fmt.Errorf("pinning: owning node %q is not in the roster", agent.Node)
	}
	if !node.HasListen || strings.TrimSpace(node.Listen) == "" {
		return Target{}, fmt.Errorf("pinning: node %q has no listen address", node.ID)
	}
	host, port, ok := roster.ParseListenAddress(node.Listen)
	if !ok {
		return Target{}, fmt.Errorf("pinning: node %q has an invalid listen address", node.ID)
	}
	return Target{
		AgentID:   agentID,
		NodeID:    node.ID,
		Listen:    node.Listen,
		Host:      host,
		Port:      port,
		Pins:      append([]string(nil), node.TLSSPKISHA256...),
		notBefore: snap.NotBefore(),
		issuedAt:  snap.IssuedAt(),
		notAfter:  snap.NotAfter(),
	}, nil
}

// ResolveAgent is an alias for ResolveAgentNode.
func ResolveAgent(snap *roster.Snapshot, agentID string) (Target, error) {
	return ResolveAgentNode(snap, agentID)
}

// TLSConfig builds a TLS client configuration from this target. When the
// target has pins, only a leaf certificate whose SPKI matches one of them is
// accepted; chain, hostname and certificate-date validation are replaced by
// the pin check. When the target lists no pins, standard certificate
// validation is used against roots (nil selects the system roots) and the
// listen host name.
func (t Target) TLSConfig(roots *x509.CertPool) (*tls.Config, error) {
	cfg, err := BuildTLSConfig(t.Pins, roots, t.ServerName())
	if err != nil {
		return nil, err
	}
	if !t.notAfter.IsZero() {
		verify := cfg.VerifyConnection
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			now := time.Now().UTC()
			if now.Before(t.notBefore) || t.issuedAt.After(now) {
				return errors.New("pinning: roster snapshot is not yet valid")
			}
			if !now.Before(t.notAfter) {
				return errors.New("pinning: roster snapshot has expired")
			}
			if verify != nil {
				return verify(state)
			}
			return nil
		}
	}
	return cfg, nil
}

// BuildTLSConfig builds a TLS 1.3 minimum client configuration.
//
// When pins is non-empty the leaf certificate's SPKI SHA-256 is checked on
// every connection against the allowed pins, with no trust on first use and
// no fallback to chain or hostname validation. When pins is empty, standard
// certificate validation is performed against roots (nil uses the system
// roots) and serverName. Session resumption is disabled so every connection
// performs the certificate check again.
func BuildTLSConfig(pins []string, roots *x509.CertPool, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
	}
	if name := normalizeServerName(serverName); name != "" {
		cfg.ServerName = name
	}
	if len(pins) == 0 {
		if normalizeServerName(serverName) == "" {
			return nil, errors.New("pinning: listen host name is required for standard certificate validation")
		}
		cfg.RootCAs = roots
		return cfg, nil
	}
	allowed := make([][sha256.Size]byte, 0, len(pins))
	for _, raw := range pins {
		pin := strings.ToLower(strings.TrimSpace(raw))
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("pinning: invalid pin %q", raw)
		}
		var sum [sha256.Size]byte
		copy(sum[:], decoded)
		allowed = append(allowed, sum)
	}
	// Pinning replaces chain, hostname and certificate-date validation.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("pinning: server presented no certificate")
		}
		got := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		for _, want := range allowed {
			if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
				return nil
			}
		}
		return errors.New("pinning: server certificate SPKI does not match an allowed pin")
	}
	return cfg, nil
}

// ClientTLSConfig is an alias for BuildTLSConfig.
func ClientTLSConfig(pins []string, roots *x509.CertPool, serverName string) (*tls.Config, error) {
	return BuildTLSConfig(pins, roots, serverName)
}

// PinnedTLSConfig is an alias for BuildTLSConfig.
func PinnedTLSConfig(pins []string, roots *x509.CertPool, serverName string) (*tls.Config, error) {
	return BuildTLSConfig(pins, roots, serverName)
}

// SnapshotSource returns the current verified roster snapshot. It must be
// safe to call on every new connection and should reject when no usable
// snapshot is available.
type SnapshotSource func() (*roster.Snapshot, error)

// RosterDialer dials the current owner of an agent using the current usable
// roster snapshot. Each new connection re-reads the snapshot, checks its
// validity window, re-resolves the target and re-checks the current pins.
type RosterDialer struct {
	AgentID string
	Source  SnapshotSource
	Roots   *x509.CertPool
	Now     func() time.Time
}

// NewRosterDialer builds a roster-aware dialer for agentID.
func NewRosterDialer(agentID string, source SnapshotSource, roots *x509.CertPool) (*RosterDialer, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("pinning: agent id is required")
	}
	if source == nil {
		return nil, errors.New("pinning: roster snapshot source is required")
	}
	return &RosterDialer{AgentID: agentID, Source: source, Roots: roots}, nil
}

func (d *RosterDialer) now() time.Time {
	if d != nil && d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *RosterDialer) sourceTarget(now time.Time) (Target, error) {
	if d == nil || d.Source == nil {
		return Target{}, errors.New("pinning: nil roster snapshot source")
	}
	snap, err := d.Source()
	if err != nil {
		return Target{}, fmt.Errorf("pinning: roster snapshot unavailable: %w", err)
	}
	if err := ValidateSnapshotAt(snap, now); err != nil {
		return Target{}, err
	}
	return ResolveAgentNodeAt(snap, d.AgentID, now)
}

// Target returns the current target resolved from the current usable
// snapshot.
func (d *RosterDialer) Target() (Target, error) {
	return d.sourceTarget(d.now())
}

// TLSConfig returns a fresh TLS configuration built from the current usable
// snapshot. Callers that reuse a configuration across connections should use
// DialContext or RosterTLSConfig instead.
func (d *RosterDialer) TLSConfig() (*tls.Config, error) {
	target, err := d.Target()
	if err != nil {
		return nil, err
	}
	return target.TLSConfig(d.Roots)
}

// DialContext resolves the current target and dials it using a fresh TLS
// configuration checked against the current snapshot pins.
func (d *RosterDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := d.sourceTarget(d.now())
	if err != nil {
		return nil, err
	}
	if !sameListenAddress(addr, target.Listen) {
		return nil, fmt.Errorf("pinning: dial address %q does not match current roster target %q", addr, target.Listen)
	}
	cfg, err := target.TLSConfig(d.Roots)
	if err != nil {
		return nil, err
	}
	td := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: cfg}
	return td.DialContext(ctx, network, addr)
}

// Dial dials the current roster target without a context.
func (d *RosterDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// RosterTLSConfig returns a TLS configuration whose VerifyConnection hook
// re-reads and validates the current usable snapshot on every new handshake.
// The ServerName is taken from the snapshot at construction; use RosterDialer
// or RosterClient when the listen authority itself may change.
func RosterTLSConfig(agentID string, source SnapshotSource, roots *x509.CertPool) (*tls.Config, error) {
	d, err := NewRosterDialer(agentID, source, roots)
	if err != nil {
		return nil, err
	}
	target, err := d.Target()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true,
	}
	if name := normalizeServerName(target.ServerName()); name != "" {
		cfg.ServerName = name
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		target, err := d.sourceTarget(d.now())
		if err != nil {
			return err
		}
		if len(state.PeerCertificates) == 0 {
			return errors.New("pinning: server presented no certificate")
		}
		leaf := state.PeerCertificates[0]
		if len(target.Pins) > 0 {
			return verifyLeafPin(leaf, target.Pins)
		}
		name := normalizeServerName(target.ServerName())
		if name == "" {
			return errors.New("pinning: listen host name is required for standard certificate validation")
		}
		pool := roots
		if pool == nil {
			system, err := x509.SystemCertPool()
			if err != nil {
				return fmt.Errorf("pinning: loading system roots: %w", err)
			}
			pool = system
		}
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		_, err = leaf.Verify(x509.VerifyOptions{
			DNSName:       name,
			Roots:         pool,
			Intermediates: intermediates,
			CurrentTime:   d.now(),
		})
		return err
	}
	return cfg, nil
}

// RosterClient is a roster-aware HTTP client configuration. It resolves the
// current usable snapshot before each request and replaces its cached
// transport whenever the roster binding changes, closing idle connections so
// new requests dial and verify the current target.
type RosterClient struct {
	dialer    *RosterDialer
	mu        sync.Mutex
	binding   string
	transport *http.Transport
}

// NewRosterClient builds a roster-aware HTTP client wrapper for agentID.
func NewRosterClient(agentID string, source SnapshotSource, roots *x509.CertPool) (*RosterClient, error) {
	d, err := NewRosterDialer(agentID, source, roots)
	if err != nil {
		return nil, err
	}
	return &RosterClient{dialer: d}, nil
}

// Dialer returns the underlying roster-aware dialer.
func (c *RosterClient) Dialer() *RosterDialer {
	if c == nil {
		return nil
	}
	return c.dialer
}

// HTTPClient returns an http.Client backed by this roster-aware client.
func (c *RosterClient) HTTPClient() *http.Client {
	return &http.Client{Transport: c}
}

func (c *RosterClient) currentBinding() (string, error) {
	if c == nil || c.dialer == nil {
		return "", errors.New("pinning: nil roster client")
	}
	target, err := c.dialer.Target()
	if err != nil {
		return "", err
	}
	return target.NodeID + "\x00" + target.Listen + "\x00" + strings.Join(target.Pins, "\x00"), nil
}

func (c *RosterClient) transportForCurrentBinding() (*http.Transport, error) {
	binding, err := c.currentBinding()
	if err != nil {
		c.mu.Lock()
		if c.transport != nil {
			c.transport.CloseIdleConnections()
			c.transport = nil
			c.binding = ""
		}
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transport != nil && c.binding == binding {
		return c.transport, nil
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	tr := &http.Transport{DialTLSContext: c.dialer.DialContext}
	c.transport = tr
	c.binding = binding
	return tr, nil
}

// RoundTrip implements http.RoundTripper using the current roster binding.
func (c *RosterClient) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("pinning: roster client requires an HTTPS request URL")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("pinning: roster client refuses non-HTTPS request scheme %q", req.URL.Scheme)
	}
	tr, err := c.transportForCurrentBinding()
	if err != nil {
		return nil, err
	}
	return tr.RoundTrip(req)
}

// CloseIdleConnections closes cached idle connections.
func (c *RosterClient) CloseIdleConnections() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func verifyLeafPin(leaf *x509.Certificate, pins []string) error {
	if leaf == nil {
		return errors.New("pinning: server presented no certificate")
	}
	got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	valid := 0
	for _, raw := range pins {
		pin := strings.ToLower(strings.TrimSpace(raw))
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("pinning: invalid pin %q", raw)
		}
		var sum [sha256.Size]byte
		copy(sum[:], decoded)
		valid++
		if subtle.ConstantTimeCompare(got[:], sum[:]) == 1 {
			return nil
		}
	}
	if valid > 0 {
		return errors.New("pinning: server certificate SPKI does not match an allowed pin")
	}
	return errors.New("pinning: no pins configured for pin verification")
}

func sameListenAddress(a, b string) bool {
	ah, ap, aerr := net.SplitHostPort(strings.TrimSpace(a))
	bh, bp, berr := net.SplitHostPort(strings.TrimSpace(b))
	if aerr != nil || berr != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return ap == bp && normalizeAuthorityHost(ah) == normalizeAuthorityHost(bh)
}

func normalizeAuthorityHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "."), "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func normalizeServerName(name string) string {
	host := strings.TrimSpace(name)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host
}
