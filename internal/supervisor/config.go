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
	"github.com/mmini-bot/agentstatus/roster"
)

// Registration is one static registration file or dynamically persisted
// registration record.
type Registration struct {
	AgentID string `json:"agent_id"`
	Harness string `json:"harness,omitempty"`
	Listen  string `json:"listen,omitempty"`

	TLSCertFile          string           `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string           `json:"tls_key_file,omitempty"`
	AllowedHosts         []string         `json:"allowed_hosts,omitempty"`
	AllowedOrigins       []string         `json:"allowed_origins,omitempty"`
	TokenFile            string           `json:"token_file,omitempty"`
	Policy               *serve.PolicyRef `json:"policy,omitempty"`
	RosterFile           string           `json:"roster_file,omitempty"`
	AnchorFile           string           `json:"anchor_file,omitempty"`
	NodeID               string           `json:"node_id,omitempty"`
	ScopeTable           map[string]int   `json:"scope_table,omitzero"`
	RoleBaseline         map[string]int   `json:"role_baseline,omitzero"`
	RosterSkew           serve.Duration   `json:"roster_skew,omitempty"`
	NonceCapacity        int              `json:"nonce_capacity,omitempty"`
	NoncePerNodeCapacity int              `json:"nonce_per_node_capacity,omitempty"`
	RequestBodyLimit     int              `json:"request_body_limit,omitempty"`
	SuppressErrorCodes   bool             `json:"suppress_error_codes,omitempty"`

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

	// Unexported presence flags preserve the distinction between omitted and
	// explicitly zero or empty identity fields in registration files.
	agentPIDPresent   bool
	agentStartPresent bool
	// staticSource marks registrations loaded from the current static config
	// directory; persisted-only records never gain elastic behavior.
	staticSource bool
	// fromJSON distinguishes decoded records from programmatically built ones.
	fromJSON bool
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
	if _, ok := raw["agent_pid"]; ok {
		a.agentPIDPresent = true
		if a.AgentPID <= 0 {
			return fmt.Errorf("agent_pid must be positive when present")
		}
	}
	if _, ok := raw["agent_start"]; ok {
		a.agentStartPresent = true
		if strings.TrimSpace(a.AgentStart) == "" {
			return fmt.Errorf("agent_start must not be empty when present")
		}
	}
	if a.agentStartPresent && !a.agentPIDPresent {
		return fmt.Errorf("agent_start requires agent_pid")
	}
	a.fromJSON = true
	*r = Registration(a)
	return nil
}

// RegisterRequest is the JSON request accepted on the supervisor control
// socket and sent by `agentstatus register`.
type RegisterRequest struct {
	AgentID              string                     `json:"agent_id"`
	AgentPID             int                        `json:"agent_pid"`
	AgentStart           string                     `json:"agent_start,omitempty"`
	Harness              string                     `json:"harness,omitempty"`
	Listen               string                     `json:"listen,omitempty"`
	TLSCertFile          string                     `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string                     `json:"tls_key_file,omitempty"`
	AllowedHosts         []string                   `json:"allowed_hosts,omitempty"`
	AllowedOrigins       []string                   `json:"allowed_origins,omitempty"`
	TokenFile            string                     `json:"token_file,omitempty"`
	Policy               *serve.PolicyRef           `json:"policy,omitempty"`
	RosterFile           string                     `json:"roster_file,omitempty"`
	AnchorFile           string                     `json:"anchor_file,omitempty"`
	NodeID               string                     `json:"node_id,omitempty"`
	ScopeTable           map[string]int             `json:"scope_table,omitzero"`
	RoleBaseline         map[string]int             `json:"role_baseline,omitzero"`
	RosterSkew           serve.Duration             `json:"roster_skew,omitempty"`
	NonceCapacity        int                        `json:"nonce_capacity,omitempty"`
	NoncePerNodeCapacity int                        `json:"nonce_per_node_capacity,omitempty"`
	RequestBodyLimit     int                        `json:"request_body_limit,omitempty"`
	SuppressErrorCodes   bool                       `json:"suppress_error_codes,omitempty"`
	Retention            serve.Duration             `json:"retention,omitempty"`
	StaleAfter           serve.Duration             `json:"stale_after,omitempty"`
	LostAfter            serve.Duration             `json:"lost_after,omitempty"`
	HangAfter            serve.Duration             `json:"hang_after,omitempty"`
	ToolHangAfter        serve.Duration             `json:"tool_hang_after,omitempty"`
	Subscriptions        *serve.SubscriptionsConfig `json:"subscriptions,omitempty"`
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

	RosterFile           string
	AnchorFile           string
	NodeID               string
	ScopeTable           map[string]int
	RoleBaseline         map[string]int
	RosterSkew           serve.Duration
	NonceCapacity        int
	NoncePerNodeCapacity int
	RequestBodyLimit     int
	SuppressErrorCodes   bool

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
	if rosterOptionsConfigured(opts) {
		if opts.RosterSkew == 0 {
			opts.RosterSkew = serve.Duration(60 * time.Second)
		}
		if opts.NonceCapacity == 0 {
			opts.NonceCapacity = 65536
		}
		if opts.NoncePerNodeCapacity == 0 {
			opts.NoncePerNodeCapacity = 4096
		}
		if opts.RequestBodyLimit == 0 {
			opts.RequestBodyLimit = 1 << 20
		}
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
		reg.staticSource = true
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

func rosterOptionsConfigured(opts Options) bool {
	return strings.TrimSpace(opts.RosterFile) != "" ||
		strings.TrimSpace(opts.AnchorFile) != "" ||
		strings.TrimSpace(opts.NodeID) != "" ||
		opts.ScopeTable != nil ||
		opts.RoleBaseline != nil ||
		opts.RosterSkew != 0 ||
		opts.NonceCapacity != 0 ||
		opts.NoncePerNodeCapacity != 0 ||
		opts.RequestBodyLimit != 0 ||
		opts.SuppressErrorCodes
}

func validateRosterOptions(opts Options) error {
	if !rosterOptionsConfigured(opts) {
		return nil
	}
	if strings.TrimSpace(opts.TokenFile) != "" {
		return fmt.Errorf("supervisor defaults select both roster and static-token policy")
	}
	if strings.TrimSpace(opts.RosterFile) == "" {
		return fmt.Errorf("roster defaults require a roster file")
	}
	if strings.TrimSpace(opts.AnchorFile) == "" {
		return fmt.Errorf("roster defaults require an anchor file")
	}
	if !roster.ValidNodeID(opts.NodeID) {
		return fmt.Errorf("roster defaults require a valid node_id")
	}
	if strings.TrimSpace(opts.TLSCertFile) == "" || strings.TrimSpace(opts.TLSKeyFile) == "" {
		return fmt.Errorf("roster defaults require both tls_cert_file and tls_key_file")
	}
	return validateRosterScalars(opts.RosterSkew, opts.ScopeTable, opts.RoleBaseline, opts.NonceCapacity, opts.NoncePerNodeCapacity, opts.RequestBodyLimit)
}

func cloneIntMap(in map[string]int) map[string]int {
	if in == nil {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func validateRosterScalars(skew serve.Duration, scope, role map[string]int, nonce, perNode, body int) error {
	if skew != 0 && (skew.Std() < time.Second || skew.Std() > 300*time.Second) {
		return fmt.Errorf("roster_skew must be between 1s and 300s")
	}
	if nonce < 0 {
		return fmt.Errorf("nonce_capacity must not be negative")
	}
	if perNode < 0 {
		return fmt.Errorf("nonce_per_node_capacity must not be negative")
	}
	if body < 0 {
		return fmt.Errorf("request_body_limit must not be negative")
	}
	if body > 64<<20 {
		return fmt.Errorf("request_body_limit is unreasonably large")
	}
	for name, level := range scope {
		if !roster.ValidScope(name) {
			return fmt.Errorf("invalid scope name %q in scope_table", name)
		}
		if level < 0 || level > 4 {
			return fmt.Errorf("scope_table level for %q must be 0..4", name)
		}
	}
	for name, level := range role {
		if !roster.ValidRole(name) {
			return fmt.Errorf("invalid role name %q in role_baseline", name)
		}
		if level < 0 || level > 3 {
			return fmt.Errorf("role_baseline level for %q must be 0..3", name)
		}
	}
	return nil
}

// resolvedRosterSettings returns the effective roster configuration for a
// registration, preferring its flat fields, then an explicit roster Policy
// block, then the already-merged default flat fields.
type resolvedRosterSettings struct {
	Selected             bool
	RosterFile           string
	AnchorFile           string
	NodeID               string
	ScopeTable           map[string]int
	RoleBaseline         map[string]int
	RosterSkew           serve.Duration
	NonceCapacity        int
	NoncePerNodeCapacity int
	RequestBodyLimit     int
	SuppressErrorCodes   bool
	TokenSelected        bool
}

func (r Registration) flatRosterSet() bool {
	return strings.TrimSpace(r.RosterFile) != "" ||
		strings.TrimSpace(r.AnchorFile) != "" ||
		strings.TrimSpace(r.NodeID) != "" ||
		r.ScopeTable != nil ||
		r.RoleBaseline != nil ||
		r.RosterSkew != 0 ||
		r.NonceCapacity != 0 ||
		r.NoncePerNodeCapacity != 0 ||
		r.RequestBodyLimit != 0 ||
		r.SuppressErrorCodes
}

func (r Registration) resolvedRoster() resolvedRosterSettings {
	out := resolvedRosterSettings{
		RosterFile:           r.RosterFile,
		AnchorFile:           r.AnchorFile,
		NodeID:               r.NodeID,
		ScopeTable:           r.ScopeTable,
		RoleBaseline:         r.RoleBaseline,
		RosterSkew:           r.RosterSkew,
		NonceCapacity:        r.NonceCapacity,
		NoncePerNodeCapacity: r.NoncePerNodeCapacity,
		RequestBodyLimit:     r.RequestBodyLimit,
		SuppressErrorCodes:   r.SuppressErrorCodes,
	}
	out.TokenSelected = strings.TrimSpace(r.TokenFile) != "" || (r.Policy != nil && r.Policy.IsStaticToken())
	if r.Policy != nil && r.Policy.IsRoster() {
		if strings.TrimSpace(out.RosterFile) == "" {
			out.RosterFile = r.Policy.RosterPath()
		}
		if strings.TrimSpace(out.AnchorFile) == "" {
			if strings.TrimSpace(r.Policy.AnchorFile) != "" {
				out.AnchorFile = r.Policy.AnchorFile
			} else {
				out.AnchorFile = r.Policy.Anchor
			}
		}
		if strings.TrimSpace(out.NodeID) == "" {
			if strings.TrimSpace(r.Policy.NodeID) != "" {
				out.NodeID = r.Policy.NodeID
			} else {
				out.NodeID = r.Policy.Node
			}
		}
		if out.ScopeTable == nil {
			out.ScopeTable = r.Policy.ScopeTable
		}
		if out.RoleBaseline == nil {
			out.RoleBaseline = r.Policy.RoleBaseline
		}
		if out.RosterSkew == 0 {
			out.RosterSkew = r.Policy.Skew
		}
		if out.NonceCapacity == 0 {
			out.NonceCapacity = r.Policy.NonceCapacity
		}
		if out.NoncePerNodeCapacity == 0 {
			out.NoncePerNodeCapacity = r.Policy.NoncePerNodeCapacity
		}
		if out.RequestBodyLimit == 0 {
			out.RequestBodyLimit = r.Policy.BodyLimit
		}
		if r.Policy.SuppressErrorCodes {
			out.SuppressErrorCodes = true
		}
	}
	out.Selected = (r.Policy != nil && r.Policy.IsRoster()) || r.flatRosterSet() ||
		strings.TrimSpace(out.RosterFile) != "" ||
		strings.TrimSpace(out.AnchorFile) != "" ||
		strings.TrimSpace(out.NodeID) != ""
	return out
}

// staticMembership reports whether this registration comes from the current
// static source rather than from a persisted registration record.
func (r Registration) staticMembership() bool {
	if r.staticSource {
		return true
	}
	return !r.fromJSON && !r.Dynamic
}

// elasticStaticEligible reports whether the registration is an elastic static
// slot: current static source with both identity fields absent.
func (r Registration) elasticStaticEligible() bool {
	if !r.staticMembership() || r.Dynamic {
		return false
	}
	if r.AgentPID != 0 || strings.TrimSpace(r.AgentStart) != "" {
		return false
	}
	return !r.agentPIDPresent && !r.agentStartPresent
}

func validateRosterRegistration(reg Registration) error {
	if err := reg.Policy.Validate(); err != nil {
		return err
	}
	settings := reg.resolvedRoster()
	if !settings.Selected {
		return nil
	}
	if settings.TokenSelected {
		return fmt.Errorf("registration selects both roster and static-token policy")
	}
	if strings.TrimSpace(settings.RosterFile) == "" {
		return fmt.Errorf("roster endpoint requires a roster file")
	}
	if strings.TrimSpace(settings.AnchorFile) == "" {
		return fmt.Errorf("roster endpoint requires an anchor file")
	}
	if !roster.ValidNodeID(settings.NodeID) {
		return fmt.Errorf("roster endpoint requires a valid node_id")
	}
	if strings.TrimSpace(reg.TLSCertFile) == "" || strings.TrimSpace(reg.TLSKeyFile) == "" {
		return fmt.Errorf("roster endpoint requires both tls_cert_file and tls_key_file")
	}
	return validateRosterScalars(settings.RosterSkew, settings.ScopeTable, settings.RoleBaseline, settings.NonceCapacity, settings.NoncePerNodeCapacity, settings.RequestBodyLimit)
}
