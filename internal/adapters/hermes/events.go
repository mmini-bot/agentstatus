package hermes

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// Shim event schema version and limits from design section 3.2.2.
const (
	EventSchemaVersion = 1
	MaxStringLength    = 64
	SessionIDLength    = 16
)

// Shim event names from design section 3.2.2.
const (
	EvShimHello    = "shim_hello"
	EvSessionStart = "session_start"
	EvTurnStart    = "turn_start"
	EvLLMStart     = "llm_start"
	EvLLMEnd       = "llm_end"
	EvToolStart    = "tool_start"
	EvToolEnd      = "tool_end"
	EvTurnEnd      = "turn_end"
	EvSessionEnd   = "session_end"
)

// EventDecodeResult classifies one shim event line.
type EventDecodeResult int

const (
	EventOK EventDecodeResult = iota
	EventUnknown
	EventMalformed
)

// Event is a validated version-1 shim event. Only the fields defined by the
// schema are retained; extra fields from a careless or leaky shim are dropped
// during decoding and never reach the adapter protocol.
type Event struct {
	Ev             string
	Session        string
	Tool           string
	Model          string
	HarnessVersion string
	ShimVersion    string
	Mode           string
	OK             *bool
	Blocked        bool
}

type rawEvent struct {
	V              int             `json:"v"`
	TS             string          `json:"ts"`
	Ev             string          `json:"ev"`
	Session        string          `json:"session"`
	HarnessVersion string          `json:"harness_version"`
	ShimVersion    string          `json:"shim_version"`
	Mode           string          `json:"mode"`
	Model          string          `json:"model"`
	Tool           string          `json:"tool"`
	OK             *bool           `json:"ok"`
	Blocked        json.RawMessage `json:"blocked"`
}

func knownEvent(ev string) bool {
	switch ev {
	case EvShimHello, EvSessionStart, EvTurnStart, EvLLMStart, EvLLMEnd,
		EvToolStart, EvToolEnd, EvTurnEnd, EvSessionEnd:
		return true
	default:
		return false
	}
}

func sessionEvent(ev string) bool {
	switch ev {
	case EvSessionStart, EvTurnStart, EvLLMStart, EvLLMEnd,
		EvToolStart, EvToolEnd, EvTurnEnd, EvSessionEnd:
		return true
	default:
		return false
	}
}

func asciiLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func asciiAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// validSessionID reports whether s is a 16-character lowercase hex SHA-256
// prefix as emitted by the shim.
func validSessionID(s string) bool {
	if len(s) != SessionIDLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// validModelIdentifier reports whether s is a permitted model identifier:
// lowercase ASCII letters, digits, dot, underscore, colon or hyphen, starting
// with a lowercase letter or digit. Prompts, paths and free text are rejected.
func validModelIdentifier(s string) bool {
	if s == "" || len(s) > MaxStringLength || !asciiLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case asciiLowerAlnum(c):
		case c == '.' || c == '_' || c == ':' || c == '-':
		default:
			return false
		}
	}
	return true
}

// validVersionIdentifier reports whether s is a permitted version identifier:
// ASCII letters, digits, dot, plus or hyphen, starting with an alphanumeric.
// Underscores, slashes, spaces and other free-text characters are rejected.
func validVersionIdentifier(s string) bool {
	if s == "" || len(s) > MaxStringLength || !asciiAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case asciiAlnum(c):
		case c == '.' || c == '+' || c == '-':
		default:
			return false
		}
	}
	return true
}

// validToolIdentifier reports whether s is a permitted tool name before
// progress sanitisation: ASCII letters, digits, dot, underscore or hyphen.
func validToolIdentifier(s string) bool {
	if s == "" || len(s) > MaxStringLength || !asciiAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case asciiAlnum(c):
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// DecodeEventLine strictly parses one line of the version-1 shim event schema.
// Unknown event names return EventUnknown. Invalid lines, unsupported schema
// versions, timestamps without the literal Z suffix, malformed identifiers and
// events missing required members return EventMalformed. Known strings are
// capped at MaxStringLength bytes and validated against their permitted
// formats. The optional blocked member must be a JSON boolean when present.
func DecodeEventLine(line []byte) (Event, EventDecodeResult) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Event{}, EventMalformed
	}
	var raw rawEvent
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return Event{}, EventMalformed
	}
	if raw.V != EventSchemaVersion {
		return Event{}, EventMalformed
	}
	if raw.Ev == "" {
		return Event{}, EventMalformed
	}
	if !knownEvent(raw.Ev) {
		return Event{}, EventUnknown
	}
	if strings.TrimSpace(raw.TS) == "" {
		return Event{}, EventMalformed
	}
	ts, err := time.Parse(time.RFC3339, raw.TS)
	if err != nil {
		return Event{}, EventMalformed
	}
	if !strings.HasSuffix(raw.TS, "Z") {
		return Event{}, EventMalformed
	}
	if _, offset := ts.Zone(); offset != 0 {
		return Event{}, EventMalformed
	}
	blocked := false
	if len(raw.Blocked) > 0 {
		rawBlocked := bytes.TrimSpace(raw.Blocked)
		if bytes.Equal(rawBlocked, []byte("null")) {
			return Event{}, EventMalformed
		}
		if err := json.Unmarshal(rawBlocked, &blocked); err != nil {
			return Event{}, EventMalformed
		}
	}

	ev := Event{
		Ev:             raw.Ev,
		Session:        capString(raw.Session, MaxStringLength),
		Tool:           capString(raw.Tool, MaxStringLength),
		Model:          capString(raw.Model, MaxStringLength),
		HarnessVersion: capString(raw.HarnessVersion, MaxStringLength),
		ShimVersion:    capString(raw.ShimVersion, MaxStringLength),
		Mode:           capString(raw.Mode, MaxStringLength),
		OK:             raw.OK,
		Blocked:        blocked,
	}
	if ev.Session != "" && !validSessionID(ev.Session) {
		return Event{}, EventMalformed
	}
	if ev.Tool != "" && !validToolIdentifier(ev.Tool) {
		return Event{}, EventMalformed
	}
	if ev.Model != "" && !validModelIdentifier(ev.Model) {
		return Event{}, EventMalformed
	}
	if ev.HarnessVersion != "" && !validVersionIdentifier(ev.HarnessVersion) {
		return Event{}, EventMalformed
	}
	if ev.ShimVersion != "" && !validVersionIdentifier(ev.ShimVersion) {
		return Event{}, EventMalformed
	}
	if sessionEvent(raw.Ev) && !validSessionID(ev.Session) {
		return Event{}, EventMalformed
	}
	switch raw.Ev {
	case EvShimHello:
		if ev.Mode != "cli" && ev.Mode != "gateway" {
			return Event{}, EventMalformed
		}
		if ev.HarnessVersion == "" || ev.ShimVersion == "" {
			return Event{}, EventMalformed
		}
	case EvLLMStart, EvLLMEnd:
		if !validModelIdentifier(ev.Model) {
			return Event{}, EventMalformed
		}
	case EvToolStart:
		if !validToolIdentifier(ev.Tool) {
			return Event{}, EventMalformed
		}
	case EvToolEnd:
		if !validToolIdentifier(ev.Tool) || ev.OK == nil {
			return Event{}, EventMalformed
		}
	}
	return ev, EventOK
}

// capString truncates s to at most max bytes without splitting a UTF-8 rune.
func capString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
