package endpoint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

// SchemaVersion is the snapshot schema version.
const SchemaVersion = 1

// Effective availability states.
const (
	StateUnknown      = "unknown"
	StateAvailable    = "available"
	StateBusy         = "busy"
	StateStalled      = "stalled"
	StateUnresponsive = "unresponsive"
	StateUnobserved   = "unobserved"
	StateGone         = "gone"
)

// Process states reported in availability.process.
const (
	ProcessRunning = "running"
	ProcessGone    = "gone"
	ProcessUnknown = "unknown"
)

// Reported states sent by the wrapper in heartbeats.
const (
	ReportedBusy = "busy"
	ReportedIdle = "idle"
)

// Availability is the availability block of the snapshot.
type Availability struct {
	Effective      string `json:"effective"`
	Since          string `json:"since"`
	HeartbeatAgeMS int64  `json:"heartbeat_age_ms"`
	Process        string `json:"process"`
	HangSuspected  bool   `json:"hang_suspected"`
}

// Progress is the progress block of the snapshot. The generic wrapper does
// not declare progress, so its fields are normally absent.
type Progress struct {
	Phase             string `json:"phase,omitempty"`
	Step              *int64 `json:"step,omitempty"`
	StepsTotal        *int64 `json:"steps_total,omitempty"`
	LastProgressAgeMS *int64 `json:"last_progress_age_ms,omitempty"`
}

// Runtime is the runtime block of the snapshot.
type Runtime struct {
	Harness        string `json:"harness,omitempty"`
	HarnessVersion string `json:"harness_version,omitempty"`
	Model          string `json:"model,omitempty"`
	Host           string `json:"host,omitempty"`
	PID            int    `json:"pid,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	RSSBytes       uint64 `json:"rss_bytes"`
	ExitCode       *int   `json:"exit_code,omitempty"`
	Signal         *int   `json:"signal,omitempty"`
}

// Sensitive is the level-4 holder-only block. It is kept in memory only and
// dropped as soon as the agent is observed gone.
type Sensitive struct {
	ConversationSummary string   `json:"conversation_summary,omitempty"`
	WorkItems           []string `json:"work_items,omitempty"`
	Operator            string   `json:"operator,omitempty"`
}

// Observer is the optional snapshot block fed by the observer control socket.
// Every member is informational and never affects liveness.
type Observer struct {
	ID            string `json:"id,omitempty"`
	Instance      string `json:"instance,omitempty"`
	Generation    *int64 `json:"generation,omitempty"`
	PID           *int   `json:"pid,omitempty"`
	ShimConnected *bool  `json:"shim_connected,omitempty"`
	LastControlAt string `json:"last_control_at,omitempty"`
}

// Snapshot is the full status snapshot stored by the endpoint. Level is filled
// in by filtering; the stored snapshot leaves it empty.
type Snapshot struct {
	Schema             int          `json:"schema"`
	AgentID            string       `json:"agent_id"`
	Level              string       `json:"level"`
	Availability       Availability `json:"availability"`
	Progress           Progress     `json:"progress"`
	Runtime            Runtime      `json:"runtime"`
	Sensitive          *Sensitive   `json:"sensitive,omitempty"`
	Withheld           []string     `json:"withheld"`
	WithheldReason     string       `json:"withheld_reason,omitempty"`
	Supervision        string       `json:"supervision,omitempty"`
	Observation        string       `json:"observation,omitempty"`
	IdentitySource     string       `json:"identity_source,omitempty"`
	ObserverConnected  *bool        `json:"observer_connected,omitempty"`
	ObserverLastSeenAt string       `json:"observer_last_seen_at,omitempty"`
	Generation         *int64       `json:"generation,omitempty"`
	ObserverState      string       `json:"observer_state,omitempty"`
	ShimConnected      *bool        `json:"shim_connected,omitempty"`
	ShimMissing        *bool        `json:"shim_missing,omitempty"`
	DroppedEvents      *int64       `json:"dropped_events,omitempty"`
	HarnessRestarts    *int64       `json:"harness_restarts,omitempty"`
	Observer           *Observer    `json:"observer,omitempty"`
}

// FormatTime formats a timestamp in UTC RFC3339 seconds. Zero is empty.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// decodeJSONMap decodes JSON into a map preserving numbers.
func decodeJSONMap(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func filterMap(m map[string]any, prefix string, level policy.Level) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		spec, ok := fieldLevels[path]
		if !ok || level < spec.level {
			continue
		}
		if child, ok := v.(map[string]any); ok {
			out[k] = filterMap(child, path, level)
		} else {
			out[k] = v
		}
	}
	return out
}

// Filter returns the snapshot projected to the caller's permission level.
// Levels 0 through 3 never include the sensitive block. Fields listed in
// withheld are removed from the output, and withheld entries whose schema
// field is above the caller's level are hidden.
func (s Snapshot) Filter(level policy.Level) map[string]any {
	raw, err := json.Marshal(s)
	if err != nil {
		// A Snapshot only contains marshallable primitives, so this cannot
		// happen; fail closed with metadata only if it ever does.
		return map[string]any{"schema": SchemaVersion, "level": level.String(), "withheld": []any{}}
	}
	m, err := decodeJSONMap(raw)
	if err != nil {
		return map[string]any{"schema": SchemaVersion, "level": level.String(), "withheld": []any{}}
	}
	m["level"] = level.String()
	for _, path := range s.Withheld {
		deleteAtPath(m, path)
	}
	out := filterMap(m, "", level)
	visible := make([]any, 0, len(s.Withheld))
	for _, path := range s.Withheld {
		fl := policy.LevelHolder
		if spec, ok := fieldLevels[path]; ok {
			fl = spec.level
		}
		if level >= fl {
			visible = append(visible, path)
		}
	}
	if level >= policy.LevelPresence {
		out["withheld"] = visible
	}
	if sm, ok := out["sensitive"].(map[string]any); ok && len(sm) == 0 {
		delete(out, "sensitive")
	}
	return out
}

// MarshalFiltered returns the filtered snapshot as JSON.
func (s Snapshot) MarshalFiltered(level policy.Level) ([]byte, error) {
	return json.Marshal(s.Filter(level))
}

// NarrowFiltered returns a copy of an already-filtered snapshot restricted to
// the requested dotted field paths. It can only remove fields, never add them.
func NarrowFiltered(filtered map[string]any, fields []string) map[string]any {
	if len(fields) == 0 {
		return filtered
	}
	out := make(map[string]any)
	for _, meta := range []string{"schema", "level", "withheld", "withheld_reason"} {
		if v, ok := filtered[meta]; ok {
			out[meta] = v
		}
	}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		f = strings.TrimPrefix(f, "$.")
		if f == "" {
			continue
		}
		if f == "*" {
			return filtered
		}
		v, ok := lookupPath(filtered, f)
		if !ok {
			continue
		}
		setPath(out, f, v)
	}
	return out
}

// MarshalFilteredFields returns the filtered snapshot narrowed to fields.
func (s Snapshot) MarshalFilteredFields(level policy.Level, fields []string) ([]byte, error) {
	filtered := s.Filter(level)
	if len(fields) > 0 {
		filtered = NarrowFiltered(filtered, fields)
	}
	return json.Marshal(filtered)
}

func deleteAtPath(m map[string]any, path string) {
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		if i == len(parts)-1 {
			delete(cur, p)
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
}

func lookupPath(m map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := cm[p]
		if !ok {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func setPath(m map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		if i == len(parts)-1 {
			cur[p] = value
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = make(map[string]any)
			cur[p] = next
		}
		cur = next
	}
}

// ValidateFilteredLevel is a small guard used by tests and callers.
func ValidateFilteredLevel(level policy.Level) error {
	if !level.Valid() {
		return fmt.Errorf("invalid level %d", int(level))
	}
	return nil
}
