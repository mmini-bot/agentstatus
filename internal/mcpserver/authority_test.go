package mcpserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newAuthorityService(t *testing.T, hosts, origins []string) *Service {
	t.Helper()
	svc, err := New(Config{
		Store:            testStore("agent-external"),
		AllowNonLoopback: true,
		AllowedHosts:     hosts,
		AllowedOrigins:   origins,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func TestExternalAuthorityEffectivePorts(t *testing.T) {
	svc := newAuthorityService(t, []string{"node.example.test:8443"}, nil)
	for _, tc := range []struct {
		host   string
		scheme string
		want   bool
	}{
		{host: "node.example.test:8443", scheme: "https", want: true},
		{host: "node.example.test", scheme: "https", want: false},
		{host: "node.example.test:443", scheme: "https", want: false},
		{host: "node.example.test:80", scheme: "https", want: false},
		{host: "evil.example.test:8443", scheme: "https", want: false},
	} {
		if got := svc.validHostHeaderForScheme(tc.host, tc.scheme); got != tc.want {
			t.Errorf("host %q scheme %q allowed = %v, want %v", tc.host, tc.scheme, got, tc.want)
		}
	}

	defaults := newAuthorityService(t, []string{"node.example.test:443", "plain.example.test:80"}, nil)
	for _, tc := range []struct {
		host   string
		scheme string
		want   bool
	}{
		{host: "node.example.test", scheme: "https", want: true},
		{host: "node.example.test", scheme: "http", want: false},
		{host: "plain.example.test", scheme: "http", want: true},
		{host: "plain.example.test", scheme: "https", want: false},
	} {
		if got := defaults.validHostHeaderForScheme(tc.host, tc.scheme); got != tc.want {
			t.Errorf("default-port host %q scheme %q allowed = %v, want %v", tc.host, tc.scheme, got, tc.want)
		}
	}

	bare := newAuthorityService(t, []string{"node.example.test"}, nil)
	for _, tc := range []struct {
		host   string
		scheme string
		want   bool
	}{
		{host: "node.example.test", scheme: "https", want: true},
		{host: "node.example.test:443", scheme: "https", want: true},
		{host: "node.example.test:8443", scheme: "https", want: false},
	} {
		if got := bare.validHostHeaderForScheme(tc.host, tc.scheme); got != tc.want {
			t.Errorf("bare host %q scheme %q allowed = %v, want %v", tc.host, tc.scheme, got, tc.want)
		}
	}
}

func TestExternalOriginSchemesAndPorts(t *testing.T) {
	svc := newAuthorityService(t,
		[]string{"node.example.test:8443", "operator.example.test:8443"},
		[]string{"https://operator.example.test:8443"})
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{origin: "https://operator.example.test:8443", want: true},
		{origin: "https://operator.example.test", want: false},
		{origin: "https://operator.example.test:443", want: false},
		{origin: "http://operator.example.test:8443", want: false},
		{origin: "https://evil.example.test:8443", want: false},
		{origin: "https://node.example.test:8443", want: true},
		{origin: "http://node.example.test:8443", want: false},
		{origin: "https://node.example.test", want: false},
	} {
		if got := svc.validOriginHeader([]string{tc.origin}); got != tc.want {
			t.Errorf("origin %q allowed = %v, want %v", tc.origin, got, tc.want)
		}
	}

	defaultOrigin := newAuthorityService(t, nil, []string{"https://operator.example.test"})
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{origin: "https://operator.example.test", want: true},
		{origin: "https://operator.example.test:443", want: true},
		{origin: "https://operator.example.test:8443", want: false},
		{origin: "http://operator.example.test", want: false},
		{origin: "http://operator.example.test:80", want: false},
	} {
		if got := defaultOrigin.validOriginHeader([]string{tc.origin}); got != tc.want {
			t.Errorf("default origin %q allowed = %v, want %v", tc.origin, got, tc.want)
		}
	}

	httpSvc := newAuthorityService(t,
		[]string{"http://node.example.test:8080"},
		[]string{"http://operator.example.test:8080"})
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{origin: "http://node.example.test:8080", want: true},
		{origin: "https://node.example.test:8080", want: false},
		{origin: "http://operator.example.test:8080", want: true},
		{origin: "https://operator.example.test:8080", want: false},
	} {
		if got := httpSvc.validOriginHeader([]string{tc.origin}); got != tc.want {
			t.Errorf("http origin %q allowed = %v, want %v", tc.origin, got, tc.want)
		}
	}
}

func TestHandlerEnforcesAuthorityPortsAndOriginSchemes(t *testing.T) {
	svc := newAuthorityService(t,
		[]string{"node.example.test:8443", "operator.example.test:8443"},
		[]string{"https://operator.example.test:8443"})
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	status := func(host, origin string) int {
		req, err := http.NewRequest(http.MethodPost, ts.URL+MCPPath, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status("node.example.test", ""); got != http.StatusForbidden {
		t.Errorf("omitted Host port status = %d, want 403", got)
	}
	if got := status("node.example.test:8443", "http://operator.example.test:8443"); got != http.StatusForbidden {
		t.Errorf("http Origin fallback status = %d, want 403", got)
	}
	if got := status("node.example.test:8443", ""); got == http.StatusForbidden {
		t.Errorf("authorized Host was forbidden")
	}
	if got := status("node.example.test:8443", "https://operator.example.test:8443"); got == http.StatusForbidden {
		t.Errorf("authorized Origin was forbidden")
	}
}
