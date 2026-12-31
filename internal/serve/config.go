// Package serve implements the standalone per-agent endpoint process.
package serve

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/redact"
	"github.com/mmini-bot/agentstatus/roster"
)

// Duration is a JSON-friendly time.Duration that accepts either a Go duration
// string such as "24h" or a number of seconds.
type Duration time.Duration

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// MarshalJSON encodes the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON accepts a duration string or a number of seconds.
func (d *Duration) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*d = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*d = 0
			return nil
		}
		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q", s)
		}
		*d = Duration(v)
		return nil
	}
	var secs float64
	if err := json.Unmarshal(data, &secs); err != nil {
		return fmt.Errorf("invalid duration %s", trimmed)
	}
	*d = Duration(time.Duration(secs * float64(time.Second)))
	return nil
}

// PolicyRef is a policy backend reference in a static registration.
type PolicyRef struct {
	Backend              string         `json:"backend,omitempty"`
	TokenFile            string         `json:"token_file,omitempty"`
	Path                 string         `json:"path,omitempty"`
	Roster               string         `json:"roster,omitempty"`
	RosterFile           string         `json:"roster_file,omitempty"`
	Anchor               string         `json:"anchor,omitempty"`
	AnchorFile           string         `json:"anchor_file,omitempty"`
	Node                 string         `json:"node,omitempty"`
	NodeID               string         `json:"node_id,omitempty"`
	Skew                 Duration       `json:"skew,omitempty"`
	ScopeTable           map[string]int `json:"scope_table,omitzero"`
	RoleBaseline         map[string]int `json:"role_baseline,omitzero"`
	NonceCapacity        int            `json:"nonce_capacity,omitempty"`
	NoncePerNodeCapacity int            `json:"nonce_per_node_capacity,omitempty"`
	BodyLimit            int            `json:"body_limit,omitempty"`
	SuppressErrorCodes   bool           `json:"suppress_error_codes,omitempty"`
}

// UnmarshalJSON accepts either a policy object or a bare token-file path
// string as a convenience for static registration files.
func (p *PolicyRef) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed[0] == '"' {
		var path string
		if err := json.Unmarshal(data, &path); err != nil {
			return err
		}
		*p = PolicyRef{Backend: "static-token", Path: path}
		return nil
	}
	type alias PolicyRef
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*p = PolicyRef(a)
	return nil
}

// TokenFilePath returns the token file path referenced by the policy block.
func (p *PolicyRef) TokenFilePath() string {
	if p == nil {
		return ""
	}
	if strings.TrimSpace(p.TokenFile) != "" {
		return p.TokenFile
	}
	return p.Path
}

// IsRoster reports whether the policy reference selects the roster backend.
func (p *PolicyRef) IsRoster() bool {
	if p == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(p.Backend)) {
	case "roster", "roster-backed", "roster_v1", "roster-v1":
		return true
	}
	return false
}

// IsStaticToken reports whether the policy reference selects an explicit
// static-token backend. A bare token path is accepted as the legacy shorthand.
func (p *PolicyRef) IsStaticToken() bool {
	if p == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(p.Backend)) {
	case "static-token", "static_token":
		return true
	case "":
		return strings.TrimSpace(p.TokenFile) != "" || strings.TrimSpace(p.Path) != ""
	}
	return false
}

func (p *PolicyRef) hasRosterOnlyFields() bool {
	if p == nil {
		return false
	}
	return strings.TrimSpace(p.Roster) != "" ||
		strings.TrimSpace(p.RosterFile) != "" ||
		strings.TrimSpace(p.Anchor) != "" ||
		strings.TrimSpace(p.AnchorFile) != "" ||
		strings.TrimSpace(p.Node) != "" ||
		strings.TrimSpace(p.NodeID) != "" ||
		p.Skew != 0 ||
		p.ScopeTable != nil ||
		p.RoleBaseline != nil ||
		p.NonceCapacity != 0 ||
		p.NoncePerNodeCapacity != 0 ||
		p.BodyLimit != 0 ||
		p.SuppressErrorCodes
}

// Validate checks the policy backend name, nested fields and mixed settings.
func (p *PolicyRef) Validate() error {
	if p == nil {
		return nil
	}
	if p.IsRoster() {
		if strings.TrimSpace(p.TokenFile) != "" {
			return errors.New("roster policy must not set token_file")
		}
		return validateRosterPolicyFields(p)
	}
	if p.IsStaticToken() {
		if strings.TrimSpace(p.TokenFilePath()) == "" {
			return errors.New("static-token policy requires a token file path")
		}
		if p.hasRosterOnlyFields() {
			return errors.New("static-token policy must not set roster fields")
		}
		return nil
	}
	backend := strings.TrimSpace(p.Backend)
	if backend == "" {
		return errors.New("policy backend is required")
	}
	return fmt.Errorf("unknown policy backend %q", backend)
}

func validateRosterPolicyFields(p *PolicyRef) error {
	if p.Skew != 0 && (p.Skew.Std() < time.Second || p.Skew.Std() > 300*time.Second) {
		return roster.NewError(roster.CodeBadConfig, "roster skew must be between 1s and 300s")
	}
	if p.NonceCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "nonce_capacity must not be negative")
	}
	if p.NoncePerNodeCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "nonce_per_node_capacity must not be negative")
	}
	if p.BodyLimit < 0 {
		return roster.NewError(roster.CodeBadConfig, "request_body_limit must not be negative")
	}
	if p.BodyLimit > 64<<20 {
		return roster.NewError(roster.CodeBadConfig, "request_body_limit is unreasonably large")
	}
	for name, level := range p.ScopeTable {
		if !roster.ValidScope(name) {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("invalid scope name %q in scope_table", name))
		}
		if level < 0 || level > 4 {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("scope_table level for %q must be 0..4", name))
		}
	}
	for name, level := range p.RoleBaseline {
		if !roster.ValidRole(name) {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("invalid role name %q in role_baseline", name))
		}
		if level < 0 || level > 3 {
			return roster.NewError(roster.CodeBadConfig, fmt.Sprintf("role_baseline level for %q must be 0..3", name))
		}
	}
	return nil
}

func rosterFlatConfigured(c *Config) bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.RosterFile) != "" ||
		strings.TrimSpace(c.AnchorFile) != "" ||
		strings.TrimSpace(c.NodeID) != "" ||
		c.ScopeTable != nil ||
		c.RoleBaseline != nil ||
		c.RosterSkew != 0 ||
		c.NonceCapacity != 0 ||
		c.NoncePerNodeCapacity != 0 ||
		c.RequestBodyLimit != 0 ||
		c.SuppressErrorCodes
}

func configSelectsRoster(c *Config) bool {
	if c == nil {
		return false
	}
	return (c.Policy != nil && c.Policy.IsRoster()) || rosterFlatConfigured(c)
}

func validatePolicyConfig(c *Config) error {
	if c == nil {
		return nil
	}
	if err := c.Policy.Validate(); err != nil {
		return err
	}
	policyRoster := c.Policy != nil && c.Policy.IsRoster()
	rosterSelected := policyRoster || rosterFlatConfigured(c)
	tokenSelected := strings.TrimSpace(c.TokenFile) != "" || (c.Policy != nil && c.Policy.IsStaticToken())
	if rosterSelected && tokenSelected {
		return errors.New("configuration selects both roster and static-token policy")
	}
	return nil
}

// RosterPath returns the roster file path referenced by the policy block.
func (p *PolicyRef) RosterPath() string {
	if p == nil || !p.IsRoster() {
		return ""
	}
	if strings.TrimSpace(p.RosterFile) != "" {
		return p.RosterFile
	}
	if strings.TrimSpace(p.Roster) != "" {
		return p.Roster
	}
	return p.Path
}

// SubscriptionsConfig configures resource subscriptions on an endpoint. Zero
// values select the documented defaults. Enabled defaults to true when absent.
type SubscriptionsConfig struct {
	Enabled                      *bool    `json:"enabled,omitempty"`
	MinInterval                  Duration `json:"min_interval,omitempty"`
	MaxSubscriptionsPerPrincipal int      `json:"max_subscriptions_per_principal,omitempty"`
	MaxSubscriptionsPerEndpoint  int      `json:"max_subscriptions_per_endpoint,omitempty"`
	MaxSessions                  int      `json:"max_sessions,omitempty"`
	IdleTimeout                  Duration `json:"idle_timeout,omitempty"`
	MaxSendBlock                 Duration `json:"max_send_block,omitempty"`
	Workers                      int      `json:"workers,omitempty"`
}

// UnmarshalJSON accepts the canonical field names and common shorter aliases,
// plus a bare boolean as shorthand for {"enabled": bool}.
func (c *SubscriptionsConfig) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed == "true" || trimmed == "false" {
		var b bool
		if err := json.Unmarshal(data, &b); err != nil {
			return err
		}
		*c = SubscriptionsConfig{Enabled: &b}
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	aliases := map[string]string{
		"min_interval":                    "min_interval",
		"subscription_min_interval":       "min_interval",
		"max_subscriptions_per_principal": "max_subscriptions_per_principal",
		"max_per_principal":               "max_subscriptions_per_principal",
		"max_subscriptions_per_endpoint":  "max_subscriptions_per_endpoint",
		"max_per_endpoint":                "max_subscriptions_per_endpoint",
		"max_sessions":                    "max_sessions",
		"idle_timeout":                    "idle_timeout",
		"idle_session_timeout":            "idle_timeout",
		"session_idle_timeout":            "idle_timeout",
		"max_send_block":                  "max_send_block",
		"workers":                         "workers",
		"notify_workers":                  "workers",
		"enabled":                         "enabled",
	}
	normalized := make(map[string]json.RawMessage, len(raw))
	for k, v := range raw {
		canon, ok := aliases[k]
		if !ok {
			canon = k
		}
		if _, exists := normalized[canon]; !exists {
			normalized[canon] = v
		}
	}
	norm, err := json.Marshal(normalized)
	if err != nil {
		return err
	}
	type alias SubscriptionsConfig
	var a alias
	if err := json.Unmarshal(norm, &a); err != nil {
		return err
	}
	*c = SubscriptionsConfig(a)
	return nil
}

// DefaultSubscriptionsConfig returns the M5 subscription defaults.
func DefaultSubscriptionsConfig() SubscriptionsConfig {
	enabled := true
	return SubscriptionsConfig{
		Enabled:                      &enabled,
		MinInterval:                  Duration(time.Second),
		MaxSubscriptionsPerPrincipal: 4,
		MaxSubscriptionsPerEndpoint:  256,
		MaxSessions:                  512,
		IdleTimeout:                  Duration(10 * time.Minute),
		MaxSendBlock:                 Duration(10 * time.Second),
		Workers:                      8,
	}
}

// Config is the JSON configuration file generated by the supervisor and also
// used by `agentstatus serve` flags.
type Config struct {
	AgentID string `json:"agent_id"`
	Harness string `json:"harness,omitempty"`

	Listen               string         `json:"listen,omitempty"`
	TLSCertFile          string         `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string         `json:"tls_key_file,omitempty"`
	AllowedHosts         []string       `json:"allowed_hosts,omitempty"`
	AllowedAuthorities   []string       `json:"allowed_authorities,omitempty"`
	AllowedOrigins       []string       `json:"allowed_origins,omitempty"`
	TokenFile            string         `json:"token_file,omitempty"`
	Policy               *PolicyRef     `json:"policy,omitempty"`
	RosterFile           string         `json:"roster_file,omitempty"`
	AnchorFile           string         `json:"anchor_file,omitempty"`
	NodeID               string         `json:"node_id,omitempty"`
	ScopeTable           map[string]int `json:"scope_table,omitzero"`
	RoleBaseline         map[string]int `json:"role_baseline,omitzero"`
	RosterSkew           Duration       `json:"roster_skew,omitempty"`
	NonceCapacity        int            `json:"nonce_capacity,omitempty"`
	NoncePerNodeCapacity int            `json:"nonce_per_node_capacity,omitempty"`
	RequestBodyLimit     int            `json:"request_body_limit,omitempty"`
	SuppressErrorCodes   bool           `json:"suppress_error_codes,omitempty"`

	Retention     Duration `json:"retention,omitempty"`
	ObserverGrace Duration `json:"observer_grace,omitempty"`
	StaleAfter    Duration `json:"stale_after,omitempty"`
	LostAfter     Duration `json:"lost_after,omitempty"`
	HangAfter     Duration `json:"hang_after,omitempty"`
	ToolHangAfter Duration `json:"tool_hang_after,omitempty"`
	IdleAfter     Duration `json:"idle_after,omitempty"`
	Heartbeat     Duration `json:"heartbeat_interval,omitempty"`

	AdapterSocket  string `json:"adapter_socket,omitempty"`
	ObserverSocket string `json:"observer_socket,omitempty"`
	// Observer control socket options. The listener is optional: it defaults on
	// when unconfigured, can be explicitly disabled, and a startup failure does
	// not abort the endpoint unless ObserverSocketRequired is set.
	ObserverSocketEnabled   *bool  `json:"observer_socket_enabled,omitempty"`
	ObserverSocketDisabled  bool   `json:"observer_socket_disabled,omitempty"`
	DisableObserverSocket   bool   `json:"disable_observer_socket,omitempty"`
	ObserverControlDisabled bool   `json:"observer_control_disabled,omitempty"`
	ObserverSocketRequired  bool   `json:"observer_socket_required,omitempty"`
	RuntimeDir              string `json:"runtime_dir,omitempty"`
	StateFile               string `json:"state_file,omitempty"`
	PidFile                 string `json:"pid_file,omitempty"`
	StatusSocket            string `json:"status_socket,omitempty"`

	AgentPID   int    `json:"agent_pid,omitempty"`
	AgentStart string `json:"agent_start,omitempty"`
	// ReattachOnGone enables elastic static re-attach during gone retention.
	// Standalone serve defaults false; the supervisor sets it only for static
	// registrations that omit both agent_pid and agent_start.
	ReattachOnGone bool `json:"reattach_on_gone,omitempty"`

	PersistInterval      Duration `json:"persist_interval,omitempty"`
	ProcessCheckInterval Duration `json:"process_check_interval,omitempty"`

	// StdioLevel is the permission level granted to a stdio caller when this
	// process serves stdio itself. StdioLevelSet distinguishes an explicit 0.
	StdioLevel    int  `json:"stdio_level,omitempty"`
	StdioLevelSet bool `json:"-"`

	// StdioOnly is set by the CLI when serving MCP over stdio without HTTP.
	StdioOnly bool `json:"-"`

	// Subscriptions configures resource subscriptions. Nil selects defaults.
	Subscriptions *SubscriptionsConfig `json:"subscriptions,omitempty"`

	// Redaction optionally overrides the default redaction detector settings.
	Redaction *RedactionConfig `json:"redaction,omitempty"`

	// observerPeerCredentials is an optional test hook injected before the
	// observer control accept goroutine starts.
	observerPeerCredentials func(net.Conn) (adapter.Peer, error)
}

// observerControlDisabled reports whether the optional observer control
// listener was explicitly disabled by configuration or a sentinel path.
func (c *Config) observerControlDisabled() bool {
	if c.ObserverSocketDisabled || c.DisableObserverSocket || c.ObserverControlDisabled {
		return true
	}
	if c.ObserverSocketEnabled != nil && !*c.ObserverSocketEnabled {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(c.ObserverSocket)) {
	case "off", "none", "disabled", "false", "-":
		return true
	}
	return false
}

// UnmarshalJSON accepts the documented TLS field names and common aliases for
// registration files.
func (c *Config) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	disableObserver := false
	if sockRaw, ok := raw["observer_socket"]; ok {
		switch strings.TrimSpace(string(sockRaw)) {
		case "false", "null", `""`:
			disableObserver = true
			delete(raw, "observer_socket")
			cleaned, err := json.Marshal(raw)
			if err != nil {
				return err
			}
			data = cleaned
		}
	}
	type alias Config
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*c = Config(a)
	if disableObserver {
		c.ObserverSocketDisabled = true
		c.ObserverSocket = ""
	}
	if subRaw, ok := raw["subscriptions"]; ok {
		trimmed := strings.TrimSpace(string(subRaw))
		if trimmed == "true" || trimmed == "false" {
			var b bool
			if err := json.Unmarshal(subRaw, &b); err == nil {
				c.Subscriptions = &SubscriptionsConfig{Enabled: &b}
			}
		}
	}
	// Accept the same settings at the top level as aliases for compatibility
	// with the flat endpoint config style.
	topAliases := map[string]string{
		"subscriptions_enabled":           "enabled",
		"subscription_min_interval":       "min_interval",
		"max_subscriptions_per_principal": "max_subscriptions_per_principal",
		"max_subscriptions_per_endpoint":  "max_subscriptions_per_endpoint",
		"max_sessions":                    "max_sessions",
		"session_idle_timeout":            "idle_timeout",
		"idle_session_timeout":            "idle_timeout",
		"max_send_block":                  "max_send_block",
		"notify_workers":                  "workers",
	}
	topSub := make(map[string]json.RawMessage)
	for src, dst := range topAliases {
		if v, ok := raw[src]; ok {
			topSub[dst] = v
		}
	}
	if len(topSub) > 0 {
		norm, err := json.Marshal(topSub)
		if err != nil {
			return err
		}
		sub := SubscriptionsConfig{}
		if c.Subscriptions != nil {
			sub = *c.Subscriptions
		}
		if err := json.Unmarshal(norm, &sub); err != nil {
			return err
		}
		c.Subscriptions = &sub
	}
	if strings.TrimSpace(c.TLSCertFile) == "" {
		for _, key := range []string{"cert_file", "certificate_file", "tls_cert"} {
			if v, ok := raw[key]; ok {
				var s string
				if err := json.Unmarshal(v, &s); err == nil {
					c.TLSCertFile = s
					break
				}
			}
		}
	}
	if strings.TrimSpace(c.TLSKeyFile) == "" {
		for _, key := range []string{"key_file", "private_key_file", "tls_key"} {
			if v, ok := raw[key]; ok {
				var s string
				if err := json.Unmarshal(v, &s); err == nil {
					c.TLSKeyFile = s
					break
				}
			}
		}
	}
	return nil
}

// TLSConfigured reports whether a TLS certificate or key file is configured.
func (c *Config) TLSConfigured() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.TLSCertFile) != "" || strings.TrimSpace(c.TLSKeyFile) != ""
}

// RedactionConfig is the JSON-configurable subset of redaction settings.
// Zero values select the defaults.
type RedactionConfig struct {
	HighEntropyThreshold float64  `json:"high_entropy_threshold,omitempty"`
	HighEntropyMinLength int      `json:"high_entropy_min_length,omitempty"`
	LongBase64MinLength  int      `json:"long_base64_min_length,omitempty"`
	LongHexMinLength     int      `json:"long_hex_min_length,omitempty"`
	EmailAllowlist       []string `json:"email_allowlist,omitempty"`
	OperatorPatterns     []string `json:"operator_patterns,omitempty"`
}

// Redactor builds the configured redaction detector set.
func (c *Config) BuildRedactor() (*redact.Redactor, error) {
	rc := redact.DefaultConfig()
	if c.Redaction != nil {
		if c.Redaction.HighEntropyThreshold > 0 {
			rc.HighEntropyThreshold = c.Redaction.HighEntropyThreshold
		}
		if c.Redaction.HighEntropyMinLength > 0 {
			rc.HighEntropyMinLength = c.Redaction.HighEntropyMinLength
		}
		if c.Redaction.LongBase64MinLength > 0 {
			rc.LongBase64MinLength = c.Redaction.LongBase64MinLength
		}
		if c.Redaction.LongHexMinLength > 0 {
			rc.LongHexMinLength = c.Redaction.LongHexMinLength
		}
		rc.EmailAllowlist = append([]string(nil), c.Redaction.EmailAllowlist...)
		rc.OperatorPatterns = append([]string(nil), c.Redaction.OperatorPatterns...)
	}
	return redact.New(rc)
}

// ResolveAllowedAuthorities returns the configured external endpoint
// authorities accepted for Host and Origin validation.
func (c *Config) ResolveAllowedAuthorities() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.AllowedHosts)+len(c.AllowedAuthorities))
	out = append(out, c.AllowedHosts...)
	out = append(out, c.AllowedAuthorities...)
	return out
}

// ResolveAllowedOrigins returns explicitly configured external Origin URLs.
func (c *Config) ResolveAllowedOrigins() []string {
	if c == nil {
		return nil
	}
	return append([]string(nil), c.AllowedOrigins...)
}

// ResolveTokenFile returns the configured static token file path.
func (c *Config) ResolveTokenFile() string {
	if strings.TrimSpace(c.TokenFile) != "" {
		return c.TokenFile
	}
	if c.Policy != nil {
		if c.Policy.IsRoster() {
			return ""
		}
		return c.Policy.TokenFilePath()
	}
	return ""
}

// IsRosterBackend reports whether the endpoint uses the roster-backed policy.
func (c *Config) IsRosterBackend() bool {
	if c == nil {
		return false
	}
	if c.Policy != nil && c.Policy.IsRoster() {
		return true
	}
	if strings.TrimSpace(c.RosterFile) != "" {
		return true
	}
	return rosterFlatConfigured(c)
}

// RosterStateFile returns the roster verification history base path for one
// agent. It is the same per-agent file used by 1.0.1: the endpoint persists
// the fork state at this path and the accepted sequence history in its .state
// companion. Runtime cleanup preserves both files in place.
func RosterStateFile(runtimeDir, agentID string) string {
	return filepath.Join(LayoutFor(runtimeDir, agentID).AgentDir, "roster-fork.json")
}

// ResolveRosterFile returns the configured roster file path.
func (c *Config) ResolveRosterFile() string {
	if strings.TrimSpace(c.RosterFile) != "" {
		return c.RosterFile
	}
	if c.Policy != nil {
		return c.Policy.RosterPath()
	}
	return ""
}

// ResolveAnchorFile returns the configured anchor file path.
func (c *Config) ResolveAnchorFile() string {
	if strings.TrimSpace(c.AnchorFile) != "" {
		return c.AnchorFile
	}
	if c.Policy != nil {
		if strings.TrimSpace(c.Policy.AnchorFile) != "" {
			return c.Policy.AnchorFile
		}
		return c.Policy.Anchor
	}
	return ""
}

// ResolveNodeID returns the configured local node id.
func (c *Config) ResolveNodeID() string {
	if strings.TrimSpace(c.NodeID) != "" {
		return c.NodeID
	}
	if c.Policy != nil {
		if strings.TrimSpace(c.Policy.NodeID) != "" {
			return c.Policy.NodeID
		}
		return c.Policy.Node
	}
	return ""
}

// ResolveRosterSkew returns the configured roster request skew.
func (c *Config) ResolveRosterSkew() Duration {
	if c.RosterSkew != 0 {
		return c.RosterSkew
	}
	if c.Policy != nil {
		return c.Policy.Skew
	}
	return 0
}

// ResolveScopeTable returns the configured scope-to-level table.
func (c *Config) ResolveScopeTable() map[string]int {
	if c.ScopeTable != nil {
		return c.ScopeTable
	}
	if c.Policy != nil {
		return c.Policy.ScopeTable
	}
	return nil
}

// ResolveRoleBaseline returns the configured role-baseline table.
func (c *Config) ResolveRoleBaseline() map[string]int {
	if c.RoleBaseline != nil {
		return c.RoleBaseline
	}
	if c.Policy != nil {
		return c.Policy.RoleBaseline
	}
	return nil
}

// ResolveNonceCapacity returns the total nonce cache capacity override.
func (c *Config) ResolveNonceCapacity() int {
	if c.NonceCapacity != 0 {
		return c.NonceCapacity
	}
	if c.Policy != nil {
		return c.Policy.NonceCapacity
	}
	return 0
}

// ResolveNoncePerNodeCapacity returns the per-node nonce quota override.
func (c *Config) ResolveNoncePerNodeCapacity() int {
	if c.NoncePerNodeCapacity != 0 {
		return c.NoncePerNodeCapacity
	}
	if c.Policy != nil {
		return c.Policy.NoncePerNodeCapacity
	}
	return 0
}

// ResolveRequestBodyLimit returns the roster request body limit override.
func (c *Config) ResolveRequestBodyLimit() int {
	if c.RequestBodyLimit != 0 {
		return c.RequestBodyLimit
	}
	if c.Policy != nil {
		return c.Policy.BodyLimit
	}
	return 0
}

// Layout describes the private runtime directory layout for one agent.
type Layout struct {
	RuntimeDir       string
	AgentDir         string
	AdapterSocket    string
	ObserverSocket   string
	StateFile        string
	PidFile          string
	PidStartFile     string
	IdentityFile     string
	LockFile         string
	RetentionMarker  string
	StatusSocket     string
	ConfigFile       string
	RegistrationFile string
	EndpointLogFile  string
}

// ExitRetentionExpired is the dedicated CLI exit code for an endpoint that
// intentionally stopped because the gone retention period elapsed.
const ExitRetentionExpired = 75

// EndpointIdentity is the reliable identity record published atomically by an
// endpoint after its listeners and sockets are ready. Supervisors require it
// before adopting a running endpoint.
type EndpointIdentity struct {
	AgentID string `json:"agent_id"`
	PID     int    `json:"pid"`
	Start   string `json:"start"`
	Address string `json:"address,omitempty"`
}

// ValidateAgentID checks that an agent id is safe to use as a directory name.
func ValidateAgentID(id string) error {
	if id == "" {
		return errors.New("agent id must not be empty")
	}
	if len(id) > 128 {
		return errors.New("agent id must be at most 128 bytes")
	}
	if id == "." || id == ".." {
		return errors.New("agent id must not be . or ..")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("agent id %q contains invalid character %q", id, c)
	}
	return nil
}

// DefaultRuntimeDir returns the default private runtime directory. On macOS it
// uses /tmp (a short alias for /private/tmp) because Unix socket paths are
// limited to 104 bytes (sun_path) and the per-user TMPDIR is too long. On Linux
// it keeps $XDG_RUNTIME_DIR/agentstatus, falling back to os.TempDir().
func DefaultRuntimeDir() string {
	if runtime.GOOS == "darwin" {
		return filepath.Join("/tmp", "agentstatus-"+strconv.Itoa(os.Getuid()))
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		return filepath.Join(xdg, "agentstatus")
	}
	return filepath.Join(os.TempDir(), "agentstatus-"+strconv.Itoa(os.Getuid()))
}

// unixSocketPathLimit returns the maximum usable Unix socket path length in
// bytes for this platform, excluding the terminating NUL byte. sockaddr_un's
// sun_path is 104 bytes on macOS and the BSDs and 108 bytes on Linux.
func unixSocketPathLimit() int {
	if runtime.GOOS == "linux" {
		return 107
	}
	return 103
}

// LayoutFor returns the runtime directory layout for one agent.
//
// The agent directory is normally <runtime-dir>/agents/<agent-id>. If that
// would make the adapter socket path exceed the platform's Unix socket path
// limit (for example with a long agent id or TMPDIR on macOS), the directory
// component is shortened deterministically to the first up-to-8 bytes of the
// id, "~", and the first 16 hex digits of SHA-256(agent-id), trimmed further
// only if the runtime directory itself leaves less room. Because "~" is not
// allowed in a validated agent id, shortened directories cannot collide with
// normal agent-id directories; distinct long ids get distinct hashes. The full
// agent id is still stored in config, registration and identity records.
func LayoutFor(runtimeDir, agentID string) Layout {
	agentDirName := agentID
	if len(filepath.Join(runtimeDir, "agents", agentDirName, "adapter.sock")) > unixSocketPathLimit() {
		agentDirName = shortenedAgentDirName(runtimeDir, agentID)
	}
	agentDir := filepath.Join(runtimeDir, "agents", agentDirName)
	pidFile := filepath.Join(agentDir, "endpoint.pid")
	return Layout{
		RuntimeDir:       runtimeDir,
		AgentDir:         agentDir,
		AdapterSocket:    filepath.Join(agentDir, "adapter.sock"),
		ObserverSocket:   filepath.Join(agentDir, "observer.sock"),
		StateFile:        filepath.Join(agentDir, "state.json"),
		PidFile:          pidFile,
		PidStartFile:     pidFile + ".start",
		IdentityFile:     filepath.Join(agentDir, "endpoint.json"),
		LockFile:         filepath.Join(agentDir, "endpoint.lock"),
		RetentionMarker:  filepath.Join(agentDir, "retention.expired"),
		StatusSocket:     filepath.Join(agentDir, "status.sock"),
		ConfigFile:       filepath.Join(agentDir, "config.json"),
		RegistrationFile: filepath.Join(agentDir, "registration.json"),
		EndpointLogFile:  filepath.Join(agentDir, "endpoint.log"),
	}
}

func shortenedAgentDirName(runtimeDir, agentID string) string {
	const (
		maxPrefix = 8
		hashChars = 16
	)
	prefix := agentID
	if len(prefix) > maxPrefix {
		prefix = prefix[:maxPrefix]
	}
	sum := sha256.Sum256([]byte(agentID))
	hash := fmt.Sprintf("%x", sum[:hashChars/2])

	// adapter.sock path = <runtimeDir>/agents/<component>/adapter.sock.
	base := filepath.Join(runtimeDir, "agents")
	budget := unixSocketPathLimit() - len(base) - 2 - len("adapter.sock")
	if budget <= 0 {
		return agentID
	}
	full := prefix + "~" + hash
	if len(full) <= budget {
		return full
	}
	if budget >= len(hash)+1 {
		keep := budget - len(hash) - 1
		if keep > len(prefix) {
			keep = len(prefix)
		}
		return prefix[:keep] + "~" + hash
	}
	if budget == 1 {
		return "~"
	}
	return "~" + hash[:budget-1]
}

// DefaultConfig fills in defaults and derives runtime paths from RuntimeDir.
func (c *Config) DefaultConfig() error {
	if err := ValidateAgentID(c.AgentID); err != nil {
		return err
	}
	if err := validatePolicyConfig(c); err != nil {
		return err
	}
	// Elastic re-attachment is only valid when neither configured identity
	// field is present. Pinned configurations ignore an opt-in flag.
	if c.AgentPID != 0 || strings.TrimSpace(c.AgentStart) != "" {
		c.ReattachOnGone = false
	}
	if c.TLSConfigured() {
		if strings.TrimSpace(c.TLSCertFile) == "" || strings.TrimSpace(c.TLSKeyFile) == "" {
			return errors.New("TLS configuration requires both a certificate file and a private key file")
		}
		if strings.TrimSpace(c.Listen) == "" {
			return errors.New("TLS is configured but no listen address is set")
		}
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:0"
	}
	if c.Retention <= 0 {
		c.Retention = Duration(24 * time.Hour)
	}
	if c.ObserverGrace <= 0 {
		c.ObserverGrace = Duration(300 * time.Second)
	}
	if c.StaleAfter <= 0 {
		c.StaleAfter = Duration(15 * time.Second)
	}
	if c.LostAfter <= 0 {
		c.LostAfter = Duration(60 * time.Second)
	}
	if c.HangAfter <= 0 {
		c.HangAfter = Duration(10 * time.Minute)
	}
	if c.ToolHangAfter <= 0 {
		c.ToolHangAfter = Duration(30 * time.Minute)
	}
	if c.ToolHangAfter > Duration(2*time.Hour) {
		c.ToolHangAfter = Duration(2 * time.Hour)
	}
	if c.IdleAfter <= 0 {
		c.IdleAfter = Duration(5 * time.Second)
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = Duration(time.Second)
	}
	if c.PersistInterval <= 0 {
		c.PersistInterval = Duration(5 * time.Second)
	}
	if c.ProcessCheckInterval <= 0 {
		c.ProcessCheckInterval = Duration(2 * time.Second)
	}
	defaults := DefaultSubscriptionsConfig()
	if c.Subscriptions == nil {
		c.Subscriptions = &defaults
	} else {
		sub := c.Subscriptions
		if sub.Enabled == nil {
			enabled := true
			sub.Enabled = &enabled
		}
		if sub.MinInterval <= 0 {
			sub.MinInterval = defaults.MinInterval
		}
		if sub.MaxSubscriptionsPerPrincipal <= 0 {
			sub.MaxSubscriptionsPerPrincipal = defaults.MaxSubscriptionsPerPrincipal
		}
		if sub.MaxSubscriptionsPerEndpoint <= 0 {
			sub.MaxSubscriptionsPerEndpoint = defaults.MaxSubscriptionsPerEndpoint
		}
		if sub.MaxSessions <= 0 {
			sub.MaxSessions = defaults.MaxSessions
		}
		if sub.IdleTimeout <= 0 {
			sub.IdleTimeout = defaults.IdleTimeout
		}
		if sub.MaxSendBlock <= 0 {
			sub.MaxSendBlock = defaults.MaxSendBlock
		}
		if sub.Workers <= 0 {
			sub.Workers = defaults.Workers
		}
	}
	if strings.TrimSpace(c.RuntimeDir) == "" {
		c.RuntimeDir = DefaultRuntimeDir()
	}
	layout := LayoutFor(c.RuntimeDir, c.AgentID)
	if strings.TrimSpace(c.AdapterSocket) == "" {
		c.AdapterSocket = layout.AdapterSocket
	}
	if c.observerControlDisabled() {
		c.ObserverSocket = ""
		c.ObserverSocketRequired = false
	} else if strings.TrimSpace(c.ObserverSocket) == "" {
		c.ObserverSocket = layout.ObserverSocket
	}
	if strings.TrimSpace(c.StateFile) == "" {
		c.StateFile = layout.StateFile
	}
	if strings.TrimSpace(c.PidFile) == "" {
		c.PidFile = layout.PidFile
	}
	if strings.TrimSpace(c.StatusSocket) == "" {
		c.StatusSocket = layout.StatusSocket
	}
	return nil
}

// ReadIdentityFile reads an endpoint identity record from the runtime layout.
func ReadIdentityFile(layout Layout) (EndpointIdentity, error) {
	var id EndpointIdentity
	data, err := os.ReadFile(layout.IdentityFile)
	if err != nil {
		return id, err
	}
	if err := json.Unmarshal(data, &id); err != nil {
		return id, fmt.Errorf("parsing endpoint identity %s: %w", layout.IdentityFile, err)
	}
	return id, nil
}

// LoadConfig reads and parses a JSON endpoint config file.
func LoadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing config %s: %w", path, err)
	}
	return cfg, nil
}

// SubscriptionsEnabled reports whether resource subscriptions are enabled.
func (c *Config) SubscriptionsEnabled() bool {
	if c == nil || c.Subscriptions == nil || c.Subscriptions.Enabled == nil {
		return true
	}
	return *c.Subscriptions.Enabled
}
