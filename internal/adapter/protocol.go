package adapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Adapter protocol signal names from DESIGN-v2 section 6.
const (
	SignalHeartbeat = "heartbeat"
	SignalProcess   = "process"
	SignalProgress  = "progress"
	SignalRuntime   = "runtime"
	SignalSummary   = "summary"
	SignalWorkItems = "work_items"
	SignalOperator  = "operator"
	SignalActivity  = "activity"
)

// String length limits applied at adapter ingestion. The summary limit is the
// 2 KiB cap required by DESIGN-v2 section 6.
const (
	MaxSummaryBytes      = 2 * 1024
	MaxAdapterName       = 128
	MaxVersionString     = 64
	MaxAgentStart        = 128
	MaxPhaseLength       = 256
	MaxRuntimeField      = 255
	MaxWorkItemLength    = 256
	MaxWorkItems         = 100
	MaxOperatorLength    = 256
	MaxSignals           = 8
	MaxDeclaredSignalLen = 32
	MaxLineBytes         = 64 * 1024
	MaxStateLength       = 16
	MaxTimestampLength   = 64
)

// byteSizeLabel renders a byte count for protocol and documentation messages.
func byteSizeLabel(n int) string {
	if n%1024 == 0 {
		return fmt.Sprintf("%d KiB", n/1024)
	}
	return fmt.Sprintf("%d bytes", n)
}

// Peer identifies the process on the other end of a Unix socket connection,
// taken from kernel peer credentials.
type Peer struct {
	PID int
	UID int
	GID int
	// UserSID is the Windows user security identifier of the peer process
	// token; it is empty on Unix platforms.
	UserSID string
	// Generation identifies one accepted adapter connection. Callbacks for a
	// superseded connection are ignored.
	Generation uint64
}

// Hello is the mandatory first adapter message.
type Hello struct {
	Adapter        string   `json:"adapter"`
	Version        string   `json:"version,omitempty"`
	Signals        []string `json:"signals"`
	AgentPID       int      `json:"agent_pid,omitempty"`
	AgentStart     string   `json:"agent_start,omitempty"`
	AgentStartedAt string   `json:"agent_started_at,omitempty"`
	// Attach-mode observer additions (all optional; absent means parent mode).
	Supervision          string `json:"supervision,omitempty"`
	IdentitySource       string `json:"identity_source,omitempty"`
	IdentityCorroborated *bool  `json:"identity_corroborated,omitempty"`
	ObserverPID          int    `json:"observer_pid,omitempty"`
	// ObserverPIDSet reports that observer_pid was explicitly present on the
	// wire, so an explicit zero is distinguishable from an absent member.
	ObserverPIDSet     bool   `json:"-"`
	ObserverStartToken string `json:"observer_start_token,omitempty"`
	ObserverInstance   string `json:"observer_instance,omitempty"`
	SessionSeq         int64  `json:"session_seq,omitempty"`
	Generation         int64  `json:"generation,omitempty"`
}

// Heartbeat reports the adapter's view of the agent state.
type Heartbeat struct {
	Seq             int64  `json:"seq,omitempty"`
	State           string `json:"state"`
	LastOutputAt    string `json:"last_output_at,omitempty"`
	LastCPUChangeAt string `json:"last_cpu_change_at,omitempty"`
	// Attach-mode observer additions (all optional; absent means parent mode).
	ShimConnected   *bool  `json:"shim_connected,omitempty"`
	LastShimEventAt string `json:"last_shim_event_at,omitempty"`
	EventsStale     *bool  `json:"events_stale,omitempty"`
	Conflict        *bool  `json:"conflict,omitempty"`
	ShimSession     string `json:"shim_session,omitempty"`
	ShimSeq         *int64 `json:"shim_seq,omitempty"`
	DroppedEvents   *int64 `json:"dropped_events,omitempty"`
}

// Progress reports the current progress phase and counters.
type Progress struct {
	Phase      string `json:"phase,omitempty"`
	Step       *int64 `json:"step,omitempty"`
	StepsTotal *int64 `json:"steps_total,omitempty"`
}

// Runtime reports static runtime fields and, when known, exit status.
type Runtime struct {
	Harness        string `json:"harness,omitempty"`
	HarnessVersion string `json:"harness_version,omitempty"`
	Model          string `json:"model,omitempty"`
	Host           string `json:"host,omitempty"`
	PID            int    `json:"pid,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	RSSBytes       uint64 `json:"rss_bytes,omitempty"`
	ExitCode       *int   `json:"exit_code,omitempty"`
	Signal         *int   `json:"signal,omitempty"`
	// Attach-mode observer additions (all optional; absent means parent mode).
	Observation    string        `json:"observation,omitempty"`
	IdentitySource string        `json:"identity_source,omitempty"`
	ShimMissing    *bool         `json:"shim_missing,omitempty"`
	ExitObserved   *ExitObserved `json:"exit_observed,omitempty"`
}

// ExitObserved reports how an attach-mode observer saw the bound harness exit.
type ExitObserved struct {
	At  string `json:"at"`
	Via string `json:"via"`
}

// Summary carries the conversation summary text (capped at 2 KiB).
type Summary struct {
	Text string `json:"text"`
}

// WorkItems carries a list of work item references.
type WorkItems struct {
	Items []string `json:"items"`
}

// Operator carries the operator name.
type Operator struct {
	Name string `json:"operator"`
}

// Message is implemented by every validated adapter message.
type Message interface {
	MessageType() string
}

func (*Hello) MessageType() string     { return "hello" }
func (*Heartbeat) MessageType() string { return "heartbeat" }
func (*Progress) MessageType() string  { return "progress" }
func (*Runtime) MessageType() string   { return "runtime" }
func (*Summary) MessageType() string   { return "summary" }
func (*WorkItems) MessageType() string { return "work_items" }
func (*Operator) MessageType() string  { return "operator" }

// Reply is the endpoint's answer to one adapter message.
type Reply struct {
	OK       bool
	Rejected []string
	Reason   string
}

// MarshalJSON produces {"ok":true} or
// {"ok":false,"rejected":[...],"reason":"..."}.
func (r Reply) MarshalJSON() ([]byte, error) {
	if r.OK {
		return []byte(`{"ok":true}`), nil
	}
	type wire struct {
		OK       bool     `json:"ok"`
		Rejected []string `json:"rejected"`
		Reason   string   `json:"reason"`
	}
	rejected := r.Rejected
	if rejected == nil {
		rejected = []string{}
	}
	return json.Marshal(wire{OK: false, Rejected: rejected, Reason: r.Reason})
}

// RejectError is returned by the client when the endpoint rejects a message.
type RejectError struct {
	Rejected []string
	Reason   string
}

func (e *RejectError) Error() string {
	if len(e.Rejected) == 0 {
		return fmt.Sprintf("adapter message rejected: %s", e.Reason)
	}
	return fmt.Sprintf("adapter message rejected (%s): %s", strings.Join(e.Rejected, ","), e.Reason)
}

// IsSignal reports whether sig is a defined adapter signal.
func IsSignal(sig string) bool {
	switch sig {
	case SignalHeartbeat, SignalProcess, SignalProgress, SignalRuntime,
		SignalSummary, SignalWorkItems, SignalOperator, SignalActivity:
		return true
	default:
		return false
	}
}

// SignalForMessageType returns the declared signal required for a message type.
func SignalForMessageType(typ string) (string, bool) {
	switch typ {
	case "heartbeat":
		return SignalHeartbeat, true
	case "progress":
		return SignalProgress, true
	case "runtime":
		return SignalRuntime, true
	case "summary":
		return SignalSummary, true
	case "work_items":
		return SignalWorkItems, true
	case "operator":
		return SignalOperator, true
	default:
		return "", false
	}
}

// DecodeMessage strictly parses and validates one line-delimited JSON adapter
// message. helloDone and declared describe the connection state. It returns a
// non-nil Message on success, or a Reply with rejected field paths and a
// reason on rejection.
func DecodeMessage(data []byte, helloDone bool, declared map[string]bool) (Message, *Reply) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, &Reply{Reason: "empty message"}
	}
	if trimmed[0] != '{' {
		return nil, &Reply{Reason: "message must be a JSON object"}
	}
	raw, reject := decodeMessageObject(trimmed)
	if reject != nil {
		return nil, reject
	}
	typeRaw, ok := raw["type"]
	if !ok {
		return nil, &Reply{Rejected: []string{"type"}, Reason: "missing message type"}
	}
	var typ string
	if err := json.Unmarshal(typeRaw, &typ); err != nil {
		return nil, &Reply{Rejected: []string{"type"}, Reason: "type must be a string"}
	}
	if typ == "" {
		return nil, &Reply{Rejected: []string{"type"}, Reason: "missing message type"}
	}
	if typ == "hello" {
		if helloDone {
			return nil, &Reply{Reason: "hello already received"}
		}
		return decodeHello(raw)
	}
	if !helloDone {
		return nil, &Reply{Reason: "hello must be the first message"}
	}
	signal, ok := SignalForMessageType(typ)
	if !ok {
		return nil, &Reply{Rejected: []string{"type"}, Reason: "unknown message type"}
	}
	if declared == nil || !declared[signal] {
		return nil, &Reply{Rejected: []string{signal}, Reason: "undeclared signal"}
	}
	switch typ {
	case "heartbeat":
		return decodeHeartbeat(raw)
	case "progress":
		return decodeProgress(raw)
	case "runtime":
		return decodeRuntime(raw)
	case "summary":
		return decodeSummary(raw)
	case "work_items":
		return decodeWorkItems(raw)
	case "operator":
		return decodeOperator(raw)
	}
	return nil, &Reply{Rejected: []string{"type"}, Reason: "unknown message type"}
}

// decodeMessageObject decodes one top-level JSON object into a raw member map.
// It rejects duplicate decoded member names, including names written with
// equivalent JSON string escapes, before building the map or dispatching the
// message.
func decodeMessageObject(trimmed []byte) (map[string]json.RawMessage, *Reply) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, &Reply{Reason: "invalid JSON"}
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, &Reply{Reason: "message must be a JSON object"}
	}
	type jsonMember struct {
		name string
		raw  json.RawMessage
	}
	var members []jsonMember
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, &Reply{Reason: "invalid JSON"}
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, &Reply{Reason: "invalid JSON"}
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, &Reply{Rejected: []string{key}, Reason: "duplicate field"}
		}
		seen[key] = struct{}{}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, &Reply{Reason: "invalid JSON"}
		}
		members = append(members, jsonMember{name: key, raw: value})
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, &Reply{Reason: "invalid JSON"}
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, &Reply{Reason: "invalid JSON"}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, &Reply{Reason: "invalid JSON"}
	}
	raw := make(map[string]json.RawMessage, len(members))
	for _, member := range members {
		raw[member.name] = member.raw
	}
	return raw, nil
}

func checkUnknown(raw map[string]json.RawMessage, allowed ...string) *Reply {
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	var unknown []string
	for k := range raw {
		if _, ok := set[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		// Pick a stable member so rejection replies are deterministic.
		sort.Strings(unknown)
		return &Reply{Rejected: []string{unknown[0]}, Reason: "unknown field"}
	}
	return nil
}

func decodeHello(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "adapter", "version", "signals", "agent_pid", "agent_start", "agent_started_at",
		"supervision", "identity_source", "identity_corroborated", "observer_pid",
		"observer_start_token", "observer_instance", "session_seq", "generation"); r != nil {
		return nil, r
	}
	var h Hello
	var rejected []string
	var reason string
	setFail := func(path, why string) {
		if rejected == nil {
			rejected = []string{path}
			reason = why
		}
	}
	if s, r := reqString(raw, "adapter", MaxAdapterName); r != nil {
		return nil, r
	} else {
		h.Adapter = s
	}
	if v, r := optString(raw, "version", MaxVersionString, "hello.version"); r != nil {
		return nil, r
	} else {
		h.Version = v
	}
	if v, r := optString(raw, "agent_start", MaxAgentStart, "hello.agent_start"); r != nil {
		return nil, r
	} else {
		h.AgentStart = v
	}
	if v, r := optString(raw, "agent_started_at", MaxTimestampLength, "hello.agent_started_at"); r != nil {
		return nil, r
	} else if v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, &Reply{Rejected: []string{"hello.agent_started_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		h.AgentStartedAt = v
	}
	if v, r := optInt(raw, "agent_pid", "hello.agent_pid"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"hello.agent_pid"}, Reason: "must not be negative"}
	} else {
		h.AgentPID = int(v)
	}
	if v, r := optString(raw, "supervision", 16, "hello.supervision"); r != nil {
		return nil, r
	} else if v != "" && v != "parent" && v != "external" {
		return nil, &Reply{Rejected: []string{"hello.supervision"}, Reason: "must be parent or external"}
	} else {
		h.Supervision = v
	}
	if v, r := optString(raw, "identity_source", 16, "hello.identity_source"); r != nil {
		return nil, r
	} else if v != "" && v != "spawn" && v != "peer_cred" && v != "supervisor" && v != "token" {
		return nil, &Reply{Rejected: []string{"hello.identity_source"}, Reason: "must be spawn, peer_cred, supervisor or token"}
	} else {
		h.IdentitySource = v
	}
	if v, r := optBool(raw, "identity_corroborated", "hello.identity_corroborated"); r != nil {
		return nil, r
	} else if v != nil {
		h.IdentityCorroborated = v
	}
	if v, r := optInt(raw, "observer_pid", "hello.observer_pid"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"hello.observer_pid"}, Reason: "must not be negative"}
	} else if rawHas(raw, "observer_pid") && v == 0 {
		return nil, &Reply{Rejected: []string{"hello.observer_pid"}, Reason: "must be positive"}
	} else {
		h.ObserverPID = int(v)
		h.ObserverPIDSet = rawHas(raw, "observer_pid")
	}
	if v, r := optString(raw, "observer_start_token", MaxAgentStart, "hello.observer_start_token"); r != nil {
		return nil, r
	} else {
		h.ObserverStartToken = v
	}
	if v, r := optString(raw, "observer_instance", 64, "hello.observer_instance"); r != nil {
		return nil, r
	} else {
		h.ObserverInstance = v
	}
	if v, r := optInt(raw, "session_seq", "hello.session_seq"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"hello.session_seq"}, Reason: "must not be negative"}
	} else {
		h.SessionSeq = v
	}
	if v, r := optInt(raw, "generation", "hello.generation"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"hello.generation"}, Reason: "must not be negative"}
	} else {
		h.Generation = v
	}
	sigRaw, ok := raw["signals"]
	if !ok {
		return nil, &Reply{Rejected: []string{"signals"}, Reason: "signals are required"}
	}
	var signals []string
	if err := json.Unmarshal(sigRaw, &signals); err != nil || signals == nil {
		return nil, &Reply{Rejected: []string{"signals"}, Reason: "signals must be an array of strings"}
	}
	if len(signals) == 0 {
		return nil, &Reply{Rejected: []string{"signals"}, Reason: "signals must not be empty"}
	}
	if len(signals) > MaxSignals {
		return nil, &Reply{Rejected: []string{"signals"}, Reason: "too many signals"}
	}
	seen := make(map[string]bool, len(signals))
	for _, sig := range signals {
		if len(sig) == 0 || len(sig) > MaxDeclaredSignalLen {
			setFail("signals", "signal name length limit")
			continue
		}
		if !IsSignal(sig) {
			setFail("signals", "unknown signal")
			continue
		}
		if seen[sig] {
			setFail("signals", "duplicate signal")
			continue
		}
		seen[sig] = true
	}
	if failed := rejected != nil; failed {
		return nil, &Reply{Rejected: rejected, Reason: reason}
	}
	if !seen[SignalHeartbeat] {
		return nil, &Reply{Rejected: []string{"signals"}, Reason: "heartbeat signal is required"}
	}
	h.Signals = signals
	return &h, nil
}

func decodeHeartbeat(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "seq", "state", "last_output_at", "last_cpu_change_at",
		"shim_connected", "last_shim_event_at", "events_stale", "conflict",
		"shim_session", "shim_seq", "dropped_events"); r != nil {
		return nil, r
	}
	var h Heartbeat
	if v, r := optInt(raw, "seq", "heartbeat.seq"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"heartbeat.seq"}, Reason: "must not be negative"}
	} else {
		h.Seq = v
	}
	state, r := reqString(raw, "state", MaxStateLength)
	if r != nil {
		return nil, &Reply{Rejected: []string{"state"}, Reason: r.Reason}
	}
	if state != "busy" && state != "idle" {
		return nil, &Reply{Rejected: []string{"state"}, Reason: "state must be busy or idle"}
	}
	h.State = state
	if v, r := optString(raw, "last_output_at", MaxTimestampLength, "heartbeat.last_output_at"); r != nil {
		return nil, r
	} else if v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, &Reply{Rejected: []string{"heartbeat.last_output_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		h.LastOutputAt = v
	}
	if v, r := optString(raw, "last_cpu_change_at", MaxTimestampLength, "heartbeat.last_cpu_change_at"); r != nil {
		return nil, r
	} else if v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, &Reply{Rejected: []string{"heartbeat.last_cpu_change_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		h.LastCPUChangeAt = v
	}
	if v, r := optBool(raw, "shim_connected", "heartbeat.shim_connected"); r != nil {
		return nil, r
	} else if v != nil {
		h.ShimConnected = v
	}
	if v, r := optString(raw, "last_shim_event_at", MaxTimestampLength, "heartbeat.last_shim_event_at"); r != nil {
		return nil, r
	} else if v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, &Reply{Rejected: []string{"heartbeat.last_shim_event_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		h.LastShimEventAt = v
	}
	if v, r := optBool(raw, "events_stale", "heartbeat.events_stale"); r != nil {
		return nil, r
	} else if v != nil {
		h.EventsStale = v
	}
	if v, r := optBool(raw, "conflict", "heartbeat.conflict"); r != nil {
		return nil, r
	} else if v != nil {
		h.Conflict = v
	}
	if v, r := optString(raw, "shim_session", 64, "heartbeat.shim_session"); r != nil {
		return nil, r
	} else {
		h.ShimSession = v
	}
	if v, r := optInt(raw, "shim_seq", "heartbeat.shim_seq"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"heartbeat.shim_seq"}, Reason: "must not be negative"}
	} else if rawHas(raw, "shim_seq") {
		h.ShimSeq = &v
	}
	if v, r := optInt(raw, "dropped_events", "heartbeat.dropped_events"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"heartbeat.dropped_events"}, Reason: "must not be negative"}
	} else if rawHas(raw, "dropped_events") {
		h.DroppedEvents = &v
	}
	return &h, nil
}

func decodeProgress(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "phase", "step", "steps_total"); r != nil {
		return nil, r
	}
	var p Progress
	if v, r := optString(raw, "phase", MaxPhaseLength, "progress.phase"); r != nil {
		return nil, r
	} else {
		p.Phase = v
	}
	if rawStep, ok := raw["step"]; ok && !isJSONNull(rawStep) {
		v, err := parseJSONInt(rawStep)
		if err != nil || v < 0 {
			return nil, &Reply{Rejected: []string{"progress.step"}, Reason: "must be a non-negative integer"}
		}
		p.Step = &v
	}
	if rawTotal, ok := raw["steps_total"]; ok && !isJSONNull(rawTotal) {
		v, err := parseJSONInt(rawTotal)
		if err != nil || v < 0 {
			return nil, &Reply{Rejected: []string{"progress.steps_total"}, Reason: "must be a non-negative integer"}
		}
		p.StepsTotal = &v
	}
	return &p, nil
}

func decodeRuntime(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "harness", "harness_version", "model", "host", "pid", "started_at", "rss_bytes", "exit_code", "signal",
		"observation", "identity_source", "shim_missing", "exit_observed"); r != nil {
		return nil, r
	}
	var rt Runtime
	if v, r := optString(raw, "harness", MaxAdapterName, "runtime.harness"); r != nil {
		return nil, r
	} else {
		rt.Harness = v
	}
	if v, r := optString(raw, "harness_version", MaxVersionString, "runtime.harness_version"); r != nil {
		return nil, r
	} else {
		rt.HarnessVersion = v
	}
	if v, r := optString(raw, "model", MaxAdapterName, "runtime.model"); r != nil {
		return nil, r
	} else {
		rt.Model = v
	}
	if v, r := optString(raw, "host", MaxRuntimeField, "runtime.host"); r != nil {
		return nil, r
	} else {
		rt.Host = v
	}
	if v, r := optString(raw, "started_at", MaxTimestampLength, "runtime.started_at"); r != nil {
		return nil, r
	} else if v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, &Reply{Rejected: []string{"runtime.started_at"}, Reason: "must be an RFC3339 timestamp"}
		}
		rt.StartedAt = v
	}
	if v, r := optInt(raw, "pid", "runtime.pid"); r != nil {
		return nil, r
	} else if v < 0 {
		return nil, &Reply{Rejected: []string{"runtime.pid"}, Reason: "must not be negative"}
	} else {
		rt.PID = int(v)
	}
	if v, r := optUint(raw, "rss_bytes", "runtime.rss_bytes"); r != nil {
		return nil, r
	} else {
		rt.RSSBytes = v
	}
	if rawCode, ok := raw["exit_code"]; ok && !isJSONNull(rawCode) {
		v, err := parseJSONInt(rawCode)
		if err != nil || v < math.MinInt32 || v > math.MaxInt32 {
			return nil, &Reply{Rejected: []string{"runtime.exit_code"}, Reason: "must be an integer"}
		}
		iv := int(v)
		rt.ExitCode = &iv
	}
	if rawSig, ok := raw["signal"]; ok && !isJSONNull(rawSig) {
		v, err := parseJSONInt(rawSig)
		if err != nil || v < 0 || v > math.MaxInt32 {
			return nil, &Reply{Rejected: []string{"runtime.signal"}, Reason: "must be a non-negative integer"}
		}
		iv := int(v)
		rt.Signal = &iv
	}
	if v, r := optString(raw, "observation", 16, "runtime.observation"); r != nil {
		return nil, r
	} else if v != "" && v != "full" && v != "liveness_only" {
		return nil, &Reply{Rejected: []string{"runtime.observation"}, Reason: "must be full or liveness_only"}
	} else {
		rt.Observation = v
	}
	if v, r := optString(raw, "identity_source", 16, "runtime.identity_source"); r != nil {
		return nil, r
	} else if v != "" && v != "spawn" && v != "peer_cred" && v != "supervisor" && v != "token" {
		return nil, &Reply{Rejected: []string{"runtime.identity_source"}, Reason: "must be spawn, peer_cred, supervisor or token"}
	} else {
		rt.IdentitySource = v
	}
	if v, r := optBool(raw, "shim_missing", "runtime.shim_missing"); r != nil {
		return nil, r
	} else if v != nil {
		rt.ShimMissing = v
	}
	if rawExit, ok := raw["exit_observed"]; ok && !isJSONNull(rawExit) {
		var eo ExitObserved
		dec := json.NewDecoder(bytes.NewReader(rawExit))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&eo); err != nil || eo.At == "" || (eo.Via != "pidfd" && eo.Via != "kqueue" && eo.Via != "wait" && eo.Via != "poll") {
			return nil, &Reply{Rejected: []string{"runtime.exit_observed"}, Reason: "must be an exit observation object"}
		}
		if _, err := time.Parse(time.RFC3339, eo.At); err != nil {
			return nil, &Reply{Rejected: []string{"runtime.exit_observed"}, Reason: "must be an RFC3339 timestamp"}
		}
		rt.ExitObserved = &eo
	}
	return &rt, nil
}

func decodeSummary(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "text"); r != nil {
		return nil, r
	}
	rawText, ok := raw["text"]
	if !ok {
		return nil, &Reply{Rejected: []string{"sensitive.conversation_summary"}, Reason: "text is required"}
	}
	if isJSONNull(rawText) {
		return nil, &Reply{Rejected: []string{"sensitive.conversation_summary"}, Reason: "text must be a string"}
	}
	var text string
	if err := json.Unmarshal(rawText, &text); err != nil {
		return nil, &Reply{Rejected: []string{"sensitive.conversation_summary"}, Reason: "text must be a string"}
	}
	if len(text) > MaxSummaryBytes {
		return nil, &Reply{Rejected: []string{"sensitive.conversation_summary"}, Reason: fmt.Sprintf("exceeds %s length limit", byteSizeLabel(MaxSummaryBytes))}
	}
	return &Summary{Text: text}, nil
}

func decodeWorkItems(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "items", "work_items"); r != nil {
		return nil, r
	}
	rawItems, ok := raw["items"]
	if _, hasAlt := raw["work_items"]; hasAlt {
		if ok {
			return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "conflicting alias fields items and work_items"}
		}
		rawItems, ok = raw["work_items"]
	}
	if !ok {
		return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "items are required"}
	}
	if isJSONNull(rawItems) {
		return &WorkItems{Items: []string{}}, nil
	}
	var rawList []*string
	if err := json.Unmarshal(rawItems, &rawList); err != nil {
		return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "items must be an array of strings"}
	}
	if len(rawList) > MaxWorkItems {
		return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "too many work items"}
	}
	items := make([]string, 0, len(rawList))
	for _, it := range rawList {
		if it == nil {
			return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "items must not contain null"}
		}
		if len(*it) > MaxWorkItemLength {
			return nil, &Reply{Rejected: []string{"sensitive.work_items"}, Reason: "work item exceeds length limit"}
		}
		items = append(items, *it)
	}
	return &WorkItems{Items: items}, nil
}

func decodeOperator(raw map[string]json.RawMessage) (Message, *Reply) {
	if r := checkUnknown(raw, "type", "operator", "name"); r != nil {
		return nil, r
	}
	rawName, ok := raw["operator"]
	if _, hasAlias := raw["name"]; hasAlias {
		if ok {
			return nil, &Reply{Rejected: []string{"sensitive.operator"}, Reason: "conflicting alias fields operator and name"}
		}
		rawName, ok = raw["name"]
	}
	if !ok {
		return nil, &Reply{Rejected: []string{"sensitive.operator"}, Reason: "operator is required"}
	}
	if isJSONNull(rawName) {
		return nil, &Reply{Rejected: []string{"sensitive.operator"}, Reason: "operator is required"}
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil {
		return nil, &Reply{Rejected: []string{"sensitive.operator"}, Reason: "operator must be a string"}
	}
	if len(name) > MaxOperatorLength {
		return nil, &Reply{Rejected: []string{"sensitive.operator"}, Reason: "operator exceeds length limit"}
	}
	return &Operator{Name: name}, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func reqString(raw map[string]json.RawMessage, key string, limit int) (string, *Reply) {
	valRaw, ok := raw[key]
	if !ok || isJSONNull(valRaw) {
		return "", &Reply{Rejected: []string{key}, Reason: "field is required"}
	}
	var s string
	if err := json.Unmarshal(valRaw, &s); err != nil {
		return "", &Reply{Rejected: []string{key}, Reason: "must be a string"}
	}
	if s == "" {
		return "", &Reply{Rejected: []string{key}, Reason: "must not be empty"}
	}
	if len(s) > limit {
		return "", &Reply{Rejected: []string{key}, Reason: "exceeds length limit"}
	}
	return s, nil
}

func optString(raw map[string]json.RawMessage, key string, limit int, path string) (string, *Reply) {
	valRaw, ok := raw[key]
	if !ok || isJSONNull(valRaw) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(valRaw, &s); err != nil {
		return "", &Reply{Rejected: []string{path}, Reason: "must be a string"}
	}
	if len(s) > limit {
		return "", &Reply{Rejected: []string{path}, Reason: "exceeds length limit"}
	}
	return s, nil
}

func optInt(raw map[string]json.RawMessage, key, path string) (int64, *Reply) {
	valRaw, ok := raw[key]
	if !ok || isJSONNull(valRaw) {
		return 0, nil
	}
	v, err := parseJSONInt(valRaw)
	if err != nil {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be an integer"}
	}
	return v, nil
}

func rawHas(raw map[string]json.RawMessage, key string) bool {
	valRaw, ok := raw[key]
	return ok && !isJSONNull(valRaw)
}

func optBool(raw map[string]json.RawMessage, key, path string) (*bool, *Reply) {
	valRaw, ok := raw[key]
	if !ok || isJSONNull(valRaw) {
		return nil, nil
	}
	var b bool
	if err := json.Unmarshal(valRaw, &b); err != nil {
		return nil, &Reply{Rejected: []string{path}, Reason: "must be a boolean"}
	}
	return &b, nil
}

func optUint(raw map[string]json.RawMessage, key, path string) (uint64, *Reply) {
	valRaw, ok := raw[key]
	if !ok || isJSONNull(valRaw) {
		return 0, nil
	}
	trimmed := bytes.TrimSpace(valRaw)
	if len(trimmed) == 0 || trimmed[0] == '-' {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
	}
	n, ok = v.(json.Number)
	if !ok {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
	}
	if strings.ContainsAny(n.String(), ".eE+") {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
	}
	if u, err := n.Int64(); err == nil {
		if u < 0 {
			return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
		}
		return uint64(u), nil
	}
	uv, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		return 0, &Reply{Rejected: []string{path}, Reason: "must be a non-negative integer"}
	}
	return uv, nil
}

func parseJSONInt(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || isJSONNull(trimmed) {
		return 0, errors.New("not an integer")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, err
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	if strings.ContainsAny(n.String(), ".eE") {
		return 0, errors.New("not an integer")
	}
	return n.Int64()
}

// MarshalJSON methods add the protocol "type" field to outgoing messages.

func (h Hello) MarshalJSON() ([]byte, error) {
	type alias Hello
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "hello", alias: alias(h)})
}

func (h Heartbeat) MarshalJSON() ([]byte, error) {
	type alias Heartbeat
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "heartbeat", alias: alias(h)})
}

func (p Progress) MarshalJSON() ([]byte, error) {
	type alias Progress
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "progress", alias: alias(p)})
}

func (r Runtime) MarshalJSON() ([]byte, error) {
	type alias Runtime
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "runtime", alias: alias(r)})
}

func (s Summary) MarshalJSON() ([]byte, error) {
	type alias Summary
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "summary", alias: alias(s)})
}

func (w WorkItems) MarshalJSON() ([]byte, error) {
	type alias WorkItems
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "work_items", alias: alias(w)})
}

func (o Operator) MarshalJSON() ([]byte, error) {
	type alias Operator
	return json.Marshal(struct {
		Type string `json:"type"`
		alias
	}{Type: "operator", alias: alias(o)})
}
