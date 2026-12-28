// Package supervisor implements the per-host supervisor that starts, restarts,
// adopts and retires endpoint processes.
package supervisor

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/serve"
)

// Registration is one static registration file or dynamically persisted
// registration record.
type Registration struct {
	AgentID string `json:"agent_id"`
	Harness string `json:"harness,omitempty"`
	Listen  string `json:"listen,omitempty"`

	TLSCertFile    string           `json:"tls_cert_file,omitempty"`
	TLSKeyFile     string           `json:"tls_key_file,omitempty"`
	AllowedHosts   []string         `json:"allowed_hosts,omitempty"`
	AllowedOrigins []string         `json:"allowed_origins,omitempty"`
	TokenFile      string           `json:"token_file,omitempty"`
	Policy         *serve.PolicyRef `json:"policy,omitempty"`

	Retention     serve.Duration `json:"retention,omitempty"`
	StaleAfter    serve.Duration `json:"stale_after,omitempty"`
	LostAfter     serve.Duration `json:"lost_after,omitempty"`
	HangAfter     serve.Duration `json:"hang_after,omitempty"`
	ToolHangAfter serve.Duration `json:"tool_hang_after,omitempty"`

	Subscriptions *serve.SubscriptionsConfig `json:"subscriptions,omitempty"`

	AgentPID   int    `json:"agent_pid,omitempty"`
	AgentStart string `json:"agent_start,omitempty"`

	Dynamic   bool      `json:"dynamic,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// UnmarshalJSON accepts common field-name aliases for static registration
// files (listen_address/http, harness_kind, pid/start) and a bare policy
// string in addition to the documented names.
func (r *Registration) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	aliases := map[string][]string{
		"listen":        {"listen_address", "http", "address"},
		"harness":       {"harness_kind"},
		"agent_pid":     {"pid"},
		"agent_start":   {"start", "pid_start", "pid_start_time", "start_time"},
		"policy":        {"policy_backend"},
		"token_file":    {"tokens"},
		"tls_cert_file": {"cert_file", "certificate_file", "tls_cert"},
		"tls_key_file":  {"key_file", "private_key_file", "tls_key"},
	}
	for canonical, alts := range aliases {
		if _, ok := raw[canonical]; ok {
			continue
		}
		for _, alt := range alts {
			if v, ok := raw[alt]; ok {
				raw[canonical] = v
				break
			}
		}
	}
	type alias Registration
	var a alias
	normalized, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(normalized, &a); err != nil {
		return err
	}
	*r = Registration(a)
	return nil
}

// RegisterRequest is the JSON request accepted on the supervisor control
// socket and sent by `agentstatus register`.
type RegisterRequest struct {
	AgentID        string                     `json:"agent_id"`
	AgentPID       int                        `json:"agent_pid"`
	AgentStart     string                     `json:"agent_start,omitempty"`
	Harness        string                     `json:"harness,omitempty"`
	Listen         string                     `json:"listen,omitempty"`
	TLSCertFile    string                     `json:"tls_cert_file,omitempty"`
	TLSKeyFile     string                     `json:"tls_key_file,omitempty"`
	AllowedHosts   []string                   `json:"allowed_hosts,omitempty"`
	AllowedOrigins []string                   `json:"allowed_origins,omitempty"`
	TokenFile      string                     `json:"token_file,omitempty"`
	Policy         *serve.PolicyRef           `json:"policy,omitempty"`
	Retention      serve.Duration             `json:"retention,omitempty"`
	StaleAfter     serve.Duration             `json:"stale_after,omitempty"`
	LostAfter      serve.Duration             `json:"lost_after,omitempty"`
	HangAfter      serve.Duration             `json:"hang_after,omitempty"`
	ToolHangAfter  serve.Duration             `json:"tool_hang_after,omitempty"`
	Subscriptions  *serve.SubscriptionsConfig `json:"subscriptions,omitempty"`
}

// UnmarshalJSON accepts pid/start field aliases on direct control socket
// requests.
func (r *RegisterRequest) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	aliases := map[string][]string{
		"agent_pid":     {"pid"},
		"agent_start":   {"start", "pid_start", "pid_start_time", "start_time"},
		"harness":       {"harness_kind"},
		"listen":        {"listen_address", "http", "address"},
		"policy":        {"policy_backend"},
		"tls_cert_file": {"cert_file", "certificate_file", "tls_cert"},
		"tls_key_file":  {"key_file", "private_key_file", "tls_key"},
	}
	for canonical, alts := range aliases {
		if _, ok := raw[canonical]; ok {
			continue
		}
		for _, alt := range alts {
			if v, ok := raw[alt]; ok {
				raw[canonical] = v
				break
			}
		}
	}
	type alias RegisterRequest
	var a alias
	normalized, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(normalized, &a); err != nil {
		return err
	}
	*r = RegisterRequest(a)
	return nil
}

// RegisterResponse is the control socket reply.
type RegisterResponse struct {
	OK            bool   `json:"ok"`
	Reason        string `json:"reason,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	Address       string `json:"address,omitempty"`
	URL           string `json:"url,omitempty"`
	AdapterSocket string `json:"adapter_socket,omitempty"`
}

// IndexEntry is one entry in the local owner-readable index file.
type IndexEntry struct {
	AgentID       string `json:"agent_id"`
	Address       string `json:"address"`
	Listen        string `json:"listen"`
	URL           string `json:"url"`
	AdapterSocket string `json:"adapter_socket"`
	PID           int    `json:"pid,omitempty"`
	Status        string `json:"status"`
	Reason        string `json:"reason,omitempty"`
}

// Options configures a Supervisor.
type Options struct {
	ConfigDir     string
	RuntimeDir    string
	ControlSocket string
	ListenHost    string
	PortMin       int
	PortMax       int

	Retention     serve.Duration
	StaleAfter    serve.Duration
	LostAfter     serve.Duration
	HangAfter     serve.Duration
	ToolHangAfter serve.Duration
	TokenFile     string
	TLSCertFile   string
	TLSKeyFile    string

	ServeBinary string
	ServeArgs   []string

	BackoffBase      time.Duration
	BackoffMax       time.Duration
	FailureWindow    time.Duration
	FailureThreshold int
	ReadyTimeout     time.Duration
	Now              func() time.Time

	Logger *slog.Logger
}

func defaultOptions(opts Options) Options {
	if strings.TrimSpace(opts.RuntimeDir) == "" {
		opts.RuntimeDir = serve.DefaultRuntimeDir()
	}
	if strings.TrimSpace(opts.ControlSocket) == "" {
		opts.ControlSocket = filepath.Join(opts.RuntimeDir, "control.sock")
	}
	if strings.TrimSpace(opts.ListenHost) == "" {
		opts.ListenHost = "127.0.0.1"
	}
	if opts.Retention <= 0 {
		opts.Retention = serve.Duration(24 * time.Hour)
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = serve.Duration(15 * time.Second)
	}
	if opts.LostAfter <= 0 {
		opts.LostAfter = serve.Duration(60 * time.Second)
	}
	if opts.HangAfter <= 0 {
		opts.HangAfter = serve.Duration(10 * time.Minute)
	}
	if opts.ToolHangAfter <= 0 {
		opts.ToolHangAfter = serve.Duration(30 * time.Minute)
	}
	if opts.BackoffBase <= 0 {
		opts.BackoffBase = time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = 60 * time.Second
	}
	if opts.FailureWindow <= 0 {
		opts.FailureWindow = 10 * time.Minute
	}
	if opts.FailureThreshold <= 0 {
		opts.FailureThreshold = 10
	}
	if opts.ReadyTimeout <= 0 {
		opts.ReadyTimeout = 2 * time.Second
	}
	return opts
}

func loadStaticRegistrations(dir string) ([]Registration, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		names = append(names, ent.Name())
	}
	sort.Strings(names)
	out := make([]Registration, 0, len(names))
	for _, name := range names {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading static registration %s: %w", path, err)
		}
		var reg Registration
		if err := json.Unmarshal(data, &reg); err != nil {
			return nil, fmt.Errorf("parsing static registration %s: %w", path, err)
		}
		if err := serve.ValidateAgentID(reg.AgentID); err != nil {
			return nil, fmt.Errorf("static registration %s: %w", path, err)
		}
		reg.Dynamic = false
		out = append(out, reg)
	}
	return out, nil
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}
