package rosterauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultMaxBodyBytes is the default request body buffer limit used to
// compute the signature body digest.
const DefaultMaxBodyBytes = 1 << 20

// ErrRosterExpired reports that the configured roster validity window has
// ended.
var ErrRosterExpired = errors.New("rosterauth: roster snapshot has expired")

// ErrRosterNotYetValid reports that the configured roster validity window has
// not started or its issue time is in the future.
var ErrRosterNotYetValid = errors.New("rosterauth: roster snapshot is not yet valid")

// Config configures a RoundTripper that signs every request with
// AgentStatus-Auth and applies roster TLS pinning or standard validation.
type Config struct {
	// PrivateKey is the node's Ed25519 request-signing private key.
	PrivateKey ed25519.PrivateKey
	// NodeID is the signing node's roster id.
	NodeID string
	// Audience is the target audience in <agent_id>@<host> form.
	Audience string
	// Credential is the optional credential id; empty omits the cred member.
	Credential string
	// CredentialFunc, when non-nil, chooses the credential id for each
	// request at signing time and overrides Credential. An empty id omits the
	// cred member. Returning an error refuses the request before sending.
	CredentialFunc func(now time.Time) (string, error)
	// Pins are the target node's lower-case hex SPKI SHA-256 pins. When
	// empty, standard validation is used against Roots and ServerName.
	Pins []string
	// Roots is the root pool for unpinned validation; nil uses system roots.
	Roots *x509.CertPool
	// ServerName is the TLS server name for unpinned validation and SNI.
	ServerName string
	// NotBefore is the optional start of the roster validity window; zero
	// disables the lower bound.
	NotBefore time.Time
	// IssuedAt is the optional roster issue time; zero disables the issue
	// time check.
	IssuedAt time.Time
	// NotAfter is the optional end of the roster validity window; zero
	// disables the upper bound.
	NotAfter time.Time
	// Skew is the clock skew applied to the roster validity window.
	Skew time.Duration
	// Now returns the signing time; nil uses time.Now.
	Now func() time.Time
	// Rand supplies nonce randomness; nil uses crypto/rand.Reader.
	Rand io.Reader
	// MaxBodyBytes bounds body buffering for the digest; zero uses
	// DefaultMaxBodyBytes.
	MaxBodyBytes int64
}

// RoundTripper is an http.RoundTripper that signs every HTTP request with a
// fresh AgentStatus-Auth header and uses TLS 1.3 with roster pinning or
// standard validation. It refuses non-HTTPS requests.
type RoundTripper struct {
	cfg       Config
	transport *http.Transport
	rand      io.Reader
	now       func() time.Time
	maxBody   int64
}

// NewRoundTripper validates cfg and builds a signing, pinning RoundTripper.
func NewRoundTripper(cfg Config) (*RoundTripper, error) {
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("rosterauth: invalid private key length")
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("rosterauth: node id is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("rosterauth: audience is required")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	tlsConfig, err := BuildTLSConfig(cfg.Pins, cfg.Roots, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	if !cfg.NotBefore.IsZero() || !cfg.IssuedAt.IsZero() || !cfg.NotAfter.IsZero() {
		verify := tlsConfig.VerifyConnection
		skew := cfg.Skew
		notBefore, issuedAt, notAfter := cfg.NotBefore, cfg.IssuedAt, cfg.NotAfter
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if err := checkRosterValidity(notBefore, issuedAt, notAfter, nowFn(), skew); err != nil {
				return err
			}
			if verify != nil {
				return verify(state)
			}
			return nil
		}
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		DisableCompression:    false,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	randReader := cfg.Rand
	if randReader == nil {
		randReader = rand.Reader
	}
	return &RoundTripper{
		cfg:       cfg,
		transport: tr,
		rand:      randReader,
		now:       nowFn,
		maxBody:   maxBody,
	}, nil
}

func checkRosterValidity(notBefore, issuedAt, notAfter time.Time, now time.Time, skew time.Duration) error {
	if notBefore.IsZero() && issuedAt.IsZero() && notAfter.IsZero() {
		return nil
	}
	now = now.UTC()
	if skew < 0 {
		skew = 0
	}
	if !notBefore.IsZero() && now.Add(skew).Before(notBefore) {
		return ErrRosterNotYetValid
	}
	if !issuedAt.IsZero() && issuedAt.After(now.Add(skew)) {
		return ErrRosterNotYetValid
	}
	if !notAfter.IsZero() && !now.Add(-skew).Before(notAfter) {
		return ErrRosterExpired
	}
	return nil
}

// RoundTrip clones req, computes the body digest, adds a fresh
// AgentStatus-Auth header and sends the request over HTTPS.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt == nil || rt.transport == nil {
		return nil, errors.New("rosterauth: nil round tripper")
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("rosterauth: request and URL are required")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("rosterauth: refusing non-HTTPS request scheme %q", req.URL.Scheme)
	}
	now := rt.now().UTC()
	if err := checkRosterValidity(rt.cfg.NotBefore, rt.cfg.IssuedAt, rt.cfg.NotAfter, now, rt.cfg.Skew); err != nil {
		rt.transport.CloseIdleConnections()
		return nil, err
	}
	credential := rt.cfg.Credential
	if rt.cfg.CredentialFunc != nil {
		selected, err := rt.cfg.CredentialFunc(now)
		if err != nil {
			return nil, err
		}
		credential = selected
	}
	clone := req.Clone(req.Context())
	var body []byte
	if req.Body != nil {
		limited, err := io.ReadAll(io.LimitReader(req.Body, rt.maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("rosterauth: reading request body: %w", err)
		}
		if int64(len(limited)) > rt.maxBody {
			return nil, fmt.Errorf("rosterauth: request body exceeds %d bytes", rt.maxBody)
		}
		body = limited
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
		clone.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
	}
	path := clone.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	query := clone.URL.RawQuery
	nonceBytes := make([]byte, 16)
	if _, err := io.ReadFull(rt.rand, nonceBytes); err != nil {
		return nil, fmt.Errorf("rosterauth: reading nonce randomness: %w", err)
	}
	in := RequestInput{
		Method:     clone.Method,
		Path:       path,
		Query:      query,
		Audience:   rt.cfg.Audience,
		Node:       rt.cfg.NodeID,
		Credential: credential,
		Timestamp:  now.Format(TimestampLayout),
		Nonce:      hex.EncodeToString(nonceBytes),
		BodyDigest: sha256.Sum256(body),
	}
	header, err := SignRequestHeader(rt.cfg.PrivateKey, in)
	if err != nil {
		return nil, err
	}
	if clone.Header == nil {
		clone.Header = make(http.Header)
	} else {
		clone.Header = clone.Header.Clone()
	}
	clone.Header.Set(HeaderName, header)
	return rt.transport.RoundTrip(clone)
}

// CloseIdleConnections closes idle connections held by the underlying
// transport.
func (rt *RoundTripper) CloseIdleConnections() {
	if rt != nil && rt.transport != nil {
		rt.transport.CloseIdleConnections()
	}
}
