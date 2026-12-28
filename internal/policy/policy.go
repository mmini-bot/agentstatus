// Package policy defines the permission model and the static-token policy
// provider.
package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Level is a permission level. Higher levels include everything below them.
type Level int

const (
	// LevelNone shows server info only.
	LevelNone Level = 0
	// LevelPresence adds agent_id and availability.effective/since.
	LevelPresence Level = 1
	// LevelProgress adds the full availability block and the progress block.
	LevelProgress Level = 2
	// LevelRuntime adds the runtime block.
	LevelRuntime Level = 3
	// LevelHolder adds the sensitive block.
	LevelHolder Level = 4
)

// String returns the canonical name of the level.
func (l Level) String() string {
	switch l {
	case LevelNone:
		return "none"
	case LevelPresence:
		return "presence"
	case LevelProgress:
		return "progress"
	case LevelRuntime:
		return "runtime"
	case LevelHolder:
		return "holder"
	default:
		return fmt.Sprintf("level(%d)", int(l))
	}
}

// Valid reports whether l is one of the five defined levels.
func (l Level) Valid() bool {
	return l >= LevelNone && l <= LevelHolder
}

// ParseLevel parses either a numeric level ("2") or a level name ("progress").
func ParseLevel(s string) (Level, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "none":
		return LevelNone, nil
	case "presence":
		return LevelPresence, nil
	case "progress":
		return LevelProgress, nil
	case "runtime":
		return LevelRuntime, nil
	case "holder":
		return LevelHolder, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return LevelNone, fmt.Errorf("invalid level %q", s)
	}
	l := Level(n)
	if !l.Valid() {
		return LevelNone, fmt.Errorf("level %d out of range 0..4", n)
	}
	return l, nil
}

// Principal is an authenticated caller.
type Principal struct {
	ID       string    // stable identity, e.g. node ID or token name
	Holder   bool      // explicitly named holder for this agent
	NotAfter time.Time // credential expiry

	// Authentication binding for the static-token backend. Authorize verifies
	// that the entry that Authenticate matched is still the exact current entry
	// (same token hash in the same file generation) before granting its level.
	boundHash       [32]byte
	boundGeneration uint64
	bound           bool

	// Authentication binding for the roster backend. Authorize re-evaluates
	// audience, credential validity, scope, revocation and holder standing
	// against the current roster snapshot on every request.
	rosterBinding *rosterAuthBinding
}

// Decision is the result of authorizing a principal for one agent.
type Decision struct {
	Level  Level
	Until  time.Time // re-evaluate no later than this
	Reason string    // logged, never returned to the caller
}

// Request is the subset of an incoming request passed to policy providers.
type Request struct {
	Method string
	Path   string
	// Query is the raw query string without the leading '?', exactly as sent.
	Query    string
	Headers  http.Header
	BodyHash [32]byte
	// BodySize is the number of raw body bytes hashed into BodyHash.
	BodySize int
	Audience string
}

// ErrUnauthenticated is returned by Authenticate for missing, malformed,
// invalid, expired or revoked credentials.
var ErrUnauthenticated = errors.New("unauthenticated")

// PolicyProvider authenticates requests and maps principals to levels.
type PolicyProvider interface {
	// Authenticate verifies the request. Returns ErrUnauthenticated
	// for missing or invalid credentials; never panics on input.
	Authenticate(ctx context.Context, r *Request) (Principal, error)
	// Authorize maps a principal to a level for this agent.
	Authorize(ctx context.Context, p Principal, agentID string) (Decision, error)
}

// Capabilities describes optional policy backend behavior so callers do not
// infer it incidentally from unrelated interface methods.
type Capabilities struct {
	// Roster marks a roster-backed provider with request authentication rules.
	Roster bool
	// AuthoritativeCredentialWindow means the provider evaluates credential
	// validity including skew itself and the transport must not add a second
	// wall-clock expiry check.
	AuthoritativeCredentialWindow bool
	// RequireNonZeroLevel means a successfully authenticated roster request
	// with effective level 0 is refused at the HTTP layer.
	RequireNonZeroLevel bool
	// MaxBodyBytes is the request body buffer limit in bytes, or zero for the
	// transport default.
	MaxBodyBytes int
}

// CapabilityProvider is implemented by policy backends that declare explicit
// capabilities. Providers without it use zero capabilities.
type CapabilityProvider interface {
	Capabilities() Capabilities
}

// EnforceInvariants applies the endpoint-wide permission invariants to a
// decision: level 4 requires Principal.Holder, and Decision.Until is capped at
// the credential expiry. A level-4 decision without a holder is capped at
// level 3 and a warning is logged.
func EnforceInvariants(p Principal, d Decision, logger *slog.Logger) Decision {
	if !d.Level.Valid() {
		d.Level = LevelNone
		d.Reason = "invalid policy level"
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("policy: invalid level failed closed to level 0",
			"principal", p.ID)
	} else if d.Level == LevelHolder && !p.Holder {
		d.Level = LevelRuntime
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("policy: level 4 without holder flag capped at level 3",
			"principal", p.ID)
	}
	if !p.NotAfter.IsZero() && (d.Until.IsZero() || d.Until.After(p.NotAfter)) {
		d.Until = p.NotAfter
	}
	return d
}

// CapUntil returns the earlier of a and b. A zero time means no expiry.
func CapUntil(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() {
		return a
	}
	if a.Before(b) {
		return a
	}
	return b
}
