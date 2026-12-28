package supervisor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/serve"
)

func TestRegistrationTLSFieldsPropagateToServeConfig(t *testing.T) {
	var reg Registration
	data := []byte(`{
		"agent_id": "agent-tls",
		"listen": "0.0.0.0:8443",
		"tls_cert_file": "/etc/agentstatus/server.crt",
		"tls_key_file": "/etc/agentstatus/server.key"
	}`)
	if err := json.Unmarshal(data, &reg); err != nil {
		t.Fatal(err)
	}
	if reg.TLSCertFile != "/etc/agentstatus/server.crt" || reg.TLSKeyFile != "/etc/agentstatus/server.key" {
		t.Fatalf("TLS registration fields = %q, %q", reg.TLSCertFile, reg.TLSKeyFile)
	}
	s := &Supervisor{opts: defaultOptions(Options{RuntimeDir: "/tmp/agentstatus-test"})}
	layout := serve.LayoutFor(s.opts.RuntimeDir, reg.AgentID)
	cfg := s.buildServeConfig(reg, layout, reg.Listen)
	if cfg.TLSCertFile != reg.TLSCertFile || cfg.TLSKeyFile != reg.TLSKeyFile {
		t.Fatalf("serve config TLS fields = %q, %q", cfg.TLSCertFile, cfg.TLSKeyFile)
	}
	if got := endpointURL(reg, reg.Listen); got != "https://0.0.0.0:8443/mcp" {
		t.Fatalf("endpointURL = %q", got)
	}
	if !sameEndpointConfig(reg, reg) {
		t.Fatal("identical TLS registrations compare unequal")
	}
	changed := reg
	changed.TLSKeyFile = "/etc/agentstatus/other.key"
	if sameEndpointConfig(reg, changed) {
		t.Fatal("changed TLS key field compares equal")
	}
}

func TestAllocateConfiguredPortRangeValidatesAddress(t *testing.T) {
	s := &Supervisor{opts: defaultOptions(Options{
		RuntimeDir: "/tmp/agentstatus-supervisor-range-test",
		ListenHost: "0.0.0.0",
		PortMin:    45000,
		PortMax:    45010,
	})}
	if _, err := s.allocateListenLocked("0.0.0.0:0", false); err == nil {
		t.Fatal("configured port range allowed plain HTTP on non-loopback host")
	} else if !strings.Contains(strings.ToLower(err.Error()), "loopback") {
		t.Fatalf("unexpected non-loopback range error: %v", err)
	}
}
