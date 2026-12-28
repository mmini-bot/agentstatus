package rosterauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/rosterauth"
)

func TestRoundTripperSignsEveryRequestAndPins(t *testing.T) {
	seed := sha256.Sum256([]byte("rosterauth-roundtripper-test"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	const audience = "agent-a@node-a.example.net"

	var mu sync.Mutex
	type seen struct {
		header string
		body   string
		path   string
		query  string
		method string
	}
	var seenReqs []seen
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenReqs = append(seenReqs, seen{
			header: r.Header.Get(rosterauth.HeaderName),
			body:   string(body),
			path:   r.URL.EscapedPath(),
			query:  r.URL.RawQuery,
			method: r.Method,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	pin := rosterauth.SPKISHA256(ts.Certificate())

	rt, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: priv,
		NodeID:     "node-c",
		Audience:   audience,
		Credential: "cred-read-1",
		Pins:       []string{pin},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: rt}
	do := func(method, url, body string) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, url, r)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d", resp.StatusCode)
		}
	}
	do(http.MethodPost, ts.URL+"/mcp?x=1", `{"jsonrpc":"2.0"}`)
	do(http.MethodGet, ts.URL+"/mcp", "")

	mu.Lock()
	reqs := append([]seen(nil), seenReqs...)
	mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(reqs))
	}
	nonces := map[string]bool{}
	for _, got := range reqs {
		if got.header == "" {
			t.Fatal("request had no AgentStatus-Auth header")
		}
		members := map[string]string{}
		for _, part := range strings.Split(got.header, ";") {
			part = strings.TrimSpace(part)
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				t.Fatalf("malformed header member %q", part)
			}
			members[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
		if members["v"] != "1" || members["node"] != "node-c" || members["aud"] != audience || members["cred"] != "cred-read-1" {
			t.Fatalf("unexpected header members: %#v", members)
		}
		if nonces[members["nonce"]] {
			t.Fatal("nonce was reused across requests")
		}
		nonces[members["nonce"]] = true
		if len(members["nonce"]) != 32 {
			t.Fatalf("nonce = %q, want 32 hex chars", members["nonce"])
		}
		in := rosterauth.RequestInput{
			Method: got.method, Path: got.path, Query: got.query, Audience: members["aud"],
			Node: members["node"], Credential: members["cred"], Timestamp: members["ts"],
			Nonce: members["nonce"], BodyDigest: sha256.Sum256([]byte(got.body)),
		}
		msg, err := rosterauth.RequestSigningBytes(in)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := hexDecode(members["sig"])
		if err != nil {
			t.Fatalf("signature hex: %v", err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			t.Fatal("AgentStatus-Auth signature did not verify")
		}
	}

	// A mismatched pin fails with ErrPinMismatch.
	bad, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: priv, NodeID: "node-c", Audience: audience,
		Pins: []string{strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&http.Client{Transport: bad}).Get(ts.URL + "/mcp")
	if err == nil {
		t.Fatal("wrong pin was accepted")
	}
	if !errors.Is(err, rosterauth.ErrPinMismatch) {
		t.Fatalf("wrong pin error = %v, want ErrPinMismatch", err)
	}

	// Plain HTTP is refused.
	plain, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: priv, NodeID: "node-c", Audience: audience,
		Pins: []string{pin},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: plain}).Get("http://127.0.0.1:1/mcp"); err == nil {
		t.Fatal("plain HTTP request was accepted")
	}
}

func TestRoundTripperRosterValidityBoundaries(t *testing.T) {
	seed := sha256.Sum256([]byte("rosterauth-roundtripper-validity"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	var requests atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	pin := rosterauth.SPKISHA256(ts.Certificate())
	base := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	notBefore := base.Add(-time.Hour)
	issuedAt := base.Add(-30 * time.Minute)
	notAfter := base.Add(time.Hour)
	skew := 5 * time.Minute
	var mu sync.Mutex
	now := base
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setNow := func(t time.Time) {
		mu.Lock()
		now = t
		mu.Unlock()
	}
	rt, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: priv,
		NodeID:     "node-c",
		Audience:   "agent-a@node-a.example.net",
		Pins:       []string{pin},
		NotBefore:  notBefore,
		IssuedAt:   issuedAt,
		NotAfter:   notAfter,
		Skew:       skew,
		Now:        clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: rt}
	do := func() error {
		resp, err := client.Get(ts.URL + "/mcp")
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			return errors.New("unexpected status")
		}
		return nil
	}

	setNow(issuedAt.Add(-skew - time.Second))
	if err := do(); !errors.Is(err, rosterauth.ErrRosterNotYetValid) {
		t.Fatalf("before lower boundary error = %v, want ErrRosterNotYetValid", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("requests = %d before lower boundary, want 0", got)
	}

	setNow(issuedAt.Add(-skew))
	if err := do(); err != nil {
		t.Fatalf("exact lower boundary rejected: %v", err)
	}
	setNow(base)
	if err := do(); err != nil {
		t.Fatalf("valid window rejected: %v", err)
	}
	setNow(notAfter.Add(skew - time.Second))
	if err := do(); err != nil {
		t.Fatalf("inside upper boundary rejected: %v", err)
	}
	setNow(notAfter.Add(skew))
	if err := do(); !errors.Is(err, rosterauth.ErrRosterExpired) {
		t.Fatalf("exact upper boundary error = %v, want ErrRosterExpired", err)
	}
	rt.CloseIdleConnections()
	if err := do(); !errors.Is(err, rosterauth.ErrRosterExpired) {
		t.Fatalf("expired new connection error = %v, want ErrRosterExpired", err)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}
}

func hexDecode(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	if len(s)%2 != 0 {
		return nil, errors.New("odd hex length")
	}
	for i := 0; i < len(out); i++ {
		hi, ok1 := hexVal(s[2*i])
		lo, ok2 := hexVal(s[2*i+1])
		if !ok1 || !ok2 {
			return nil, errors.New("invalid hex")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}
