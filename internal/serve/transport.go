package serve

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/roster"
)

// transportSetup is the validated listen and TLS configuration for an
// endpoint's HTTP transport.
type transportSetup struct {
	normalizedListen string
	tlsConfig        *tls.Config
	tlsEnabled       bool
	allowNonLoopback bool
	leaf             *x509.Certificate
}

// validateRosterBackendConfig refuses invalid policy settings, mixed
// roster/static-token configurations, and roster-backed configurations that are
// missing required roster settings before any listener or socket is opened.
func validateRosterBackendConfig(cfg Config) error {
	if err := validatePolicyConfig(&cfg); err != nil {
		return err
	}
	if !configSelectsRoster(&cfg) {
		return nil
	}
	if strings.TrimSpace(cfg.ResolveRosterFile()) == "" {
		return errors.New("roster backend requires a roster file")
	}
	if strings.TrimSpace(cfg.ResolveAnchorFile()) == "" {
		return errors.New("roster backend requires an anchor file")
	}
	if !roster.ValidNodeID(cfg.ResolveNodeID()) {
		return errors.New("roster backend requires a valid node_id")
	}
	if err := validateRosterPolicyFieldsRosterConfig(cfg); err != nil {
		return err
	}
	return nil
}

func validateRosterPolicyFieldsRosterConfig(cfg Config) error {
	if cfg.Policy != nil && cfg.Policy.IsRoster() {
		if err := validateRosterPolicyFields(cfg.Policy); err != nil {
			return err
		}
	}
	if cfg.RosterSkew != 0 && (cfg.RosterSkew.Std() < time.Second || cfg.RosterSkew.Std() > 300*time.Second) {
		return roster.NewError(roster.CodeBadConfig, "roster_skew must be between 1s and 300s")
	}
	if cfg.NonceCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "nonce_capacity must not be negative")
	}
	if cfg.NoncePerNodeCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "nonce_per_node_capacity must not be negative")
	}
	if cfg.RequestBodyLimit < 0 {
		return roster.NewError(roster.CodeBadConfig, "request_body_limit must not be negative")
	}
	if cfg.RequestBodyLimit > 64<<20 {
		return roster.NewError(roster.CodeBadConfig, "request_body_limit is unreasonably large")
	}
	for name, level := range cfg.ScopeTable {
		if !roster.ValidScope(name) {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("invalid scope name %q in scope_table", name))
		}
		if level < 0 || level > 4 {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("scope_table level for %q must be 0..4", name))
		}
	}
	for name, level := range cfg.RoleBaseline {
		if !roster.ValidRole(name) {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("invalid role name %q in role_baseline", name))
		}
		if level < 0 || level > 3 {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("role_baseline level for %q must be 0..3", name))
		}
	}
	return nil
}

// prepareTransport applies the section 6 transport security startup rules and
// loads the configured TLS key pair. It does not open a listener, so a
// refused configuration leaves nothing listening.
func prepareTransport(cfg Config) (*transportSetup, error) {
	if cfg.StdioOnly {
		return &transportSetup{}, nil
	}
	if !cfg.TLSConfigured() {
		if cfg.IsRosterBackend() {
			return nil, errors.New("roster backend requires TLS on every listener, including loopback")
		}
		if err := validatePlainListenAddr(cfg.Listen); err != nil {
			return nil, err
		}
		normalized, err := mcpserver.ValidateLoopbackListenAddr(cfg.Listen)
		if err != nil {
			return nil, err
		}
		return &transportSetup{normalizedListen: normalized}, nil
	}
	if strings.TrimSpace(cfg.TLSCertFile) == "" || strings.TrimSpace(cfg.TLSKeyFile) == "" {
		return nil, errors.New("TLS configuration requires both a certificate file and a private key file")
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		return nil, errors.New("TLS is configured but no listen address is set")
	}
	normalized, err := normalizeTLSListenAddr(cfg.Listen)
	if err != nil {
		return nil, err
	}
	cert, leaf, err := loadServerKeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, err
	}
	host, _, splitErr := splitListenHostPort(normalized)
	allowNonLoopback := splitErr != nil || host == "" || !isLoopbackLiteralHost(host)
	return &transportSetup{
		normalizedListen: normalized,
		tlsEnabled:       true,
		allowNonLoopback: allowNonLoopback,
		leaf:             leaf,
		tlsConfig: &tls.Config{
			MinVersion:             tls.VersionTLS13,
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
		},
	}, nil
}

// loadServerKeyPair reads the configured PEM files and returns sanitized
// errors that never include filesystem paths or private key material.
func loadServerKeyPair(certFile, keyFile string) (tls.Certificate, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS certificate file is unreadable")
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS private key file is unreadable")
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return tls.Certificate{}, nil, errors.New("TLS certificate file does not contain a valid PEM certificate")
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS certificate file does not contain a valid PEM certificate")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return tls.Certificate{}, nil, errors.New("TLS private key file does not contain a valid PEM private key")
	}
	priv, err := parsePrivateKeyBlock(keyBlock)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS private key file does not contain a valid PEM private key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, nil, errors.New("TLS private key file does not contain a valid PEM private key")
	}
	certPub, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS certificate file does not contain a valid PEM certificate")
	}
	keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS private key file does not contain a valid PEM public key")
	}
	if !bytes.Equal(certPub, keyPub) {
		return tls.Certificate{}, nil, errors.New("TLS certificate and private key do not match")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("TLS certificate and private key could not be loaded")
	}
	if pair.Leaf == nil {
		pair.Leaf = leaf
	}
	return pair, leaf, nil
}

func parsePrivateKeyBlock(block *pem.Block) (any, error) {
	switch block.Type {
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, errors.New("unsupported private key PEM type")
	}
}

// authorizeRoster enforces section 6 item 2: a self-signed leaf certificate is
// only accepted when its SPKI pin appears in the owning node's roster entry.
func (t *transportSetup) authorizeRoster(agentID, nodeID string, snap *roster.Snapshot) error {
	if t == nil || !t.tlsEnabled || t.leaf == nil {
		return nil
	}
	if !isSelfSignedCertificate(t.leaf) {
		return nil
	}
	if snap == nil {
		return errors.New("roster-backed endpoint requires a usable roster snapshot to authorize its self-signed TLS certificate")
	}
	ownerNodeID := nodeID
	if agent, ok := snap.AgentByID(agentID); ok {
		if agent.Node != nodeID {
			return fmt.Errorf("roster-backed endpoint self-signed TLS certificate cannot be authorized: agent owner %q does not match configured node %q", agent.Node, nodeID)
		}
		ownerNodeID = agent.Node
	}
	node, ok := snap.NodeByID(ownerNodeID)
	if !ok {
		return fmt.Errorf("roster-backed endpoint self-signed TLS certificate cannot be authorized: node %q is not in the roster", ownerNodeID)
	}
	got := sha256.Sum256(t.leaf.RawSubjectPublicKeyInfo)
	for _, raw := range node.TLSSPKISHA256 {
		pin := strings.ToLower(strings.TrimSpace(raw))
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != sha256.Size {
			continue
		}
		if subtle.ConstantTimeCompare(got[:], decoded) == 1 {
			return nil
		}
	}
	return fmt.Errorf("roster-backed endpoint self-signed TLS certificate is not authorized by node %q tls_spki_sha256 pins", node.ID)
}

func isSelfSignedCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func validatePlainListenAddr(addr string) error {
	host, _, err := splitListenHostPort(addr)
	if err != nil {
		return err
	}
	if !isLoopbackLiteralHost(host) {
		return fmt.Errorf("non-loopback listener %q requires TLS", addr)
	}
	return nil
}

// normalizeTLSListenAddr validates a TLS listen address and returns a numeric
// host:port suitable for net.Listen. Both loopback and non-loopback hosts are
// accepted, including an empty host for a wildcard listener.
func normalizeTLSListenAddr(addr string) (string, error) {
	host, port, err := splitListenHostPort(addr)
	if err != nil {
		return "", err
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if host == "" {
		return net.JoinHostPort("", port), nil
	}
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		raw := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		ip := net.ParseIP(raw)
		if ip == nil || !strings.Contains(raw, ":") {
			return "", fmt.Errorf("invalid listen address %q: malformed IPv6 host", addr)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	if !validListenHostname(host) {
		return "", fmt.Errorf("invalid listen address %q: invalid host", addr)
	}
	return net.JoinHostPort(host, port), nil
}

// NormalizeTLSListenAddr validates a TLS listen address and returns a
// normalized host:port suitable for net.Listen.
func NormalizeTLSListenAddr(addr string) (string, error) {
	return normalizeTLSListenAddr(addr)
}

func splitListenHostPort(addr string) (string, string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", fmt.Errorf("invalid listen address %q: address is empty", addr)
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return "", "", fmt.Errorf("invalid listen address %q: missing port", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", "", fmt.Errorf("invalid listen address %q: port must be numeric 0..65535", addr)
	}
	return host, strconv.Itoa(n), nil
}

func isLoopbackLiteralHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validListenHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}
