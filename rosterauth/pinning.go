package rosterauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrPinMismatch reports that the server leaf certificate did not match any
// allowed roster pin.
var ErrPinMismatch = errors.New("pinning: server certificate SPKI does not match an allowed pin")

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

// Target is the resolved transport endpoint of the node that owns an agent.
type Target struct {
	// AgentID is the target agent identifier.
	AgentID string
	// NodeID is the target owning node identifier.
	NodeID string
	// Listen is the roster listen address.
	Listen string
	// Host is the listen host exactly as written in the roster; IPv6 hosts
	// keep their square brackets.
	Host string
	// Port is the listen port.
	Port string
	// Pins lists the lower-case hex SPKI SHA-256 pins for the node.
	Pins []string
	// NotBefore is the optional roster validity start; zero disables it.
	NotBefore time.Time
	// IssuedAt is the optional roster issue time; zero disables it.
	IssuedAt time.Time
	// NotAfter is the optional roster validity end; zero disables it.
	NotAfter time.Time
}

// ServerName returns the listen host suitable for tls.Config.ServerName. IPv6
// brackets are removed.
func (t Target) ServerName() string {
	return normalizeServerName(t.Host)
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
	if !t.NotAfter.IsZero() {
		notBefore, issuedAt, notAfter := t.NotBefore, t.IssuedAt, t.NotAfter
		verify := cfg.VerifyConnection
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			now := time.Now().UTC()
			if !notBefore.IsZero() && now.Before(notBefore) {
				return errors.New("pinning: roster snapshot is not yet valid")
			}
			if !issuedAt.IsZero() && issuedAt.After(now) {
				return errors.New("pinning: roster snapshot is not yet valid")
			}
			if !now.Before(notAfter) {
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
	allowed, err := parsePins(pins)
	if err != nil {
		return nil, err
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
		return ErrPinMismatch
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

// VerifyLeafPin reports whether leaf's SPKI SHA-256 matches one of pins. It
// returns ErrPinMismatch when no pin matches and a descriptive error when a
// pin is malformed or the certificate is missing.
func VerifyLeafPin(leaf *x509.Certificate, pins []string) error {
	if leaf == nil {
		return errors.New("pinning: server presented no certificate")
	}
	allowed, err := parsePins(pins)
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return errors.New("pinning: no pins configured for pin verification")
	}
	got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, want := range allowed {
		if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
			return nil
		}
	}
	return ErrPinMismatch
}

func parsePins(pins []string) ([][sha256.Size]byte, error) {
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
	return allowed, nil
}

func normalizeServerName(name string) string {
	host := strings.TrimSpace(name)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host
}
