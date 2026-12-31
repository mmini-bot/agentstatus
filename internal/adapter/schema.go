package adapter

import (
	"fmt"
	"math"
	"math/bits"
)

// messageFieldDoc describes one adapter message member for documentation and
// field-path tracking in adapter-check. The actual wire members, types and
// enum decoding remain defined by the protocol structs and DecodeMessage; the
// documentation generator cross-checks this table against the structs and the
// endpoint field table so drift is caught.
type messageFieldDoc struct {
	Message      string
	Name         string
	Aliases      []string
	Required     bool
	Limit        fieldLimitKind
	SnapshotPath string
	Note         string
}

// fieldLimitKind selects how a member limit is rendered from the protocol
// constants in protocol.go, so the generated tables cannot drift from them.
type fieldLimitKind uint8

const (
	limitNone fieldLimitKind = iota
	limitAdapterName
	limitVersionString
	limitAgentStart
	limitTimestamp
	limitState
	limitSignals
	limitIntNonNegative
	limitUint
	limitInt32
	limitSignal
	limitPhase
	limitRuntimeField
	limitOperator
	limitSummary
	limitWorkItems
)

// adapterDocLimits is the set of protocol limits used to render documentation.
// It is seeded from the protocol constants; tests may override it to simulate
// a schema constraint change.
type adapterDocLimits struct {
	AdapterName       int
	VersionString     int
	AgentStart        int
	Timestamp         int
	State             int
	Signals           int
	DeclaredSignalLen int
	Phase             int
	RuntimeField      int
	OperatorLength    int
	SummaryBytes      int
	WorkItems         int
	WorkItemLength    int
}

func protocolDocLimits() adapterDocLimits {
	return adapterDocLimits{
		AdapterName:       MaxAdapterName,
		VersionString:     MaxVersionString,
		AgentStart:        MaxAgentStart,
		Timestamp:         MaxTimestampLength,
		State:             MaxStateLength,
		Signals:           MaxSignals,
		DeclaredSignalLen: MaxDeclaredSignalLen,
		Phase:             MaxPhaseLength,
		RuntimeField:      MaxRuntimeField,
		OperatorLength:    MaxOperatorLength,
		SummaryBytes:      MaxSummaryBytes,
		WorkItems:         MaxWorkItems,
		WorkItemLength:    MaxWorkItemLength,
	}
}

func byteLimitText(n int) string {
	if n%1024 == 0 {
		return fmt.Sprintf("%d bytes (%s)", n, byteSizeLabel(n))
	}
	return byteSizeLabel(n)
}

func fieldLimitText(kind fieldLimitKind, limits adapterDocLimits) string {
	switch kind {
	case limitAdapterName:
		return byteLimitText(limits.AdapterName)
	case limitVersionString:
		return byteLimitText(limits.VersionString)
	case limitAgentStart:
		return byteLimitText(limits.AgentStart)
	case limitTimestamp:
		return byteLimitText(limits.Timestamp)
	case limitState:
		return byteLimitText(limits.State)
	case limitSignals:
		return fmt.Sprintf("1-%d strings, at most %d bytes each", limits.Signals, limits.DeclaredSignalLen)
	case limitIntNonNegative:
		return "integer >= 0"
	case limitUint:
		return "unsigned integer"
	case limitInt32:
		return fmt.Sprintf("%d-bit integer", bits.Len32(uint32(math.MaxInt32))+1)
	case limitSignal:
		return fmt.Sprintf("integer 0..%d", int64(math.MaxInt32))
	case limitPhase:
		return byteLimitText(limits.Phase)
	case limitRuntimeField:
		return byteLimitText(limits.RuntimeField)
	case limitOperator:
		return byteLimitText(limits.OperatorLength)
	case limitSummary:
		return byteLimitText(limits.SummaryBytes)
	case limitWorkItems:
		return fmt.Sprintf("array of at most %d strings, %d bytes each", limits.WorkItems, limits.WorkItemLength)
	default:
		return ""
	}
}

var adapterMessageFieldDocs = []messageFieldDoc{
	{Message: "hello", Name: "adapter", Required: true, Limit: limitAdapterName, SnapshotPath: "-"},
	{Message: "hello", Name: "version", Limit: limitVersionString, SnapshotPath: "-"},
	{Message: "hello", Name: "signals", Required: true, Limit: limitSignals, SnapshotPath: "-",
		Note: "heartbeat is required"},
	{Message: "hello", Name: "agent_pid", Limit: limitIntNonNegative, SnapshotPath: "runtime.pid",
		Note: "must match the monitored process"},
	{Message: "hello", Name: "agent_start", Limit: limitAgentStart, SnapshotPath: "availability.process",
		Note: "process start-time token; no secrets or control characters"},
	{Message: "hello", Name: "agent_started_at", Limit: limitTimestamp, SnapshotPath: "runtime.started_at",
		Note: "RFC 3339 timestamp"},
	{Message: "hello", Name: "supervision", SnapshotPath: "-", Note: "optional attach-mode member; absent means parent"},
	{Message: "hello", Name: "identity_source", SnapshotPath: "-", Note: "optional attach-mode identity source"},
	{Message: "hello", Name: "identity_corroborated", SnapshotPath: "-", Note: "optional attach-mode corroboration flag"},
	{Message: "hello", Name: "observer_pid", Limit: limitIntNonNegative, SnapshotPath: "-", Note: "optional attach-mode observer process id"},
	{Message: "hello", Name: "observer_start_token", Limit: limitAgentStart, SnapshotPath: "-", Note: "optional attach-mode observer start token"},
	{Message: "hello", Name: "observer_instance", SnapshotPath: "-", Note: "optional attach-mode observer instance"},
	{Message: "hello", Name: "session_seq", Limit: limitIntNonNegative, SnapshotPath: "-", Note: "optional attach-mode hello sequence"},
	{Message: "hello", Name: "generation", Limit: limitIntNonNegative, SnapshotPath: "-", Note: "optional attach-mode identity generation"},

	{Message: "heartbeat", Name: "seq", Limit: limitIntNonNegative, SnapshotPath: "-"},
	{Message: "heartbeat", Name: "state", Required: true, Limit: limitState, SnapshotPath: "availability.effective",
		Note: "busy or idle"},
	{Message: "heartbeat", Name: "last_output_at", Limit: limitTimestamp, SnapshotPath: "availability.hang_suspected",
		Note: "RFC 3339 timestamp; generic-wrapper activity evidence"},
	{Message: "heartbeat", Name: "last_cpu_change_at", Limit: limitTimestamp, SnapshotPath: "availability.hang_suspected",
		Note: "RFC 3339 timestamp; generic-wrapper activity evidence"},
	{Message: "heartbeat", Name: "shim_connected", SnapshotPath: "-", Note: "optional attach-mode shim connection flag"},
	{Message: "heartbeat", Name: "last_shim_event_at", Limit: limitTimestamp, SnapshotPath: "-", Note: "optional attach-mode shim activity timestamp"},
	{Message: "heartbeat", Name: "events_stale", SnapshotPath: "-", Note: "optional attach-mode stale shim activity flag"},
	{Message: "heartbeat", Name: "conflict", SnapshotPath: "-", Note: "optional attach-mode conflict flag"},
	{Message: "heartbeat", Name: "shim_session", SnapshotPath: "-", Note: "optional attach-mode shim session nonce"},
	{Message: "heartbeat", Name: "shim_seq", Limit: limitIntNonNegative, SnapshotPath: "-", Note: "optional attach-mode shim ping sequence"},
	{Message: "heartbeat", Name: "dropped_events", Limit: limitIntNonNegative, SnapshotPath: "-", Note: "optional attach-mode dropped shim event count"},

	{Message: "progress", Name: "phase", Limit: limitPhase, SnapshotPath: "progress.phase",
		Note: "redacted free text"},
	{Message: "progress", Name: "step", Limit: limitIntNonNegative, SnapshotPath: "progress.step"},
	{Message: "progress", Name: "steps_total", Limit: limitIntNonNegative, SnapshotPath: "progress.steps_total"},

	{Message: "runtime", Name: "harness", Limit: limitAdapterName, SnapshotPath: "runtime.harness",
		Note: "redacted free text"},
	{Message: "runtime", Name: "harness_version", Limit: limitVersionString, SnapshotPath: "runtime.harness_version",
		Note: "redacted free text"},
	{Message: "runtime", Name: "model", Limit: limitAdapterName, SnapshotPath: "runtime.model",
		Note: "redacted free text"},
	{Message: "runtime", Name: "host", Limit: limitRuntimeField, SnapshotPath: "runtime.host",
		Note: "redacted free text"},
	{Message: "runtime", Name: "pid", Limit: limitIntNonNegative, SnapshotPath: "runtime.pid",
		Note: "must match the verified process identity"},
	{Message: "runtime", Name: "started_at", Limit: limitTimestamp, SnapshotPath: "runtime.started_at",
		Note: "RFC 3339 timestamp; must match the verified process identity"},
	{Message: "runtime", Name: "rss_bytes", Limit: limitUint, SnapshotPath: "runtime.rss_bytes",
		Note: "volatile; excluded from notification change keys"},
	{Message: "runtime", Name: "exit_code", Limit: limitInt32, SnapshotPath: "runtime.exit_code"},
	{Message: "runtime", Name: "signal", Limit: limitSignal, SnapshotPath: "runtime.signal"},
	{Message: "runtime", Name: "observation", SnapshotPath: "-", Note: "optional attach-mode observation mode"},
	{Message: "runtime", Name: "identity_source", SnapshotPath: "-", Note: "optional attach-mode identity source update"},
	{Message: "runtime", Name: "shim_missing", SnapshotPath: "-", Note: "optional attach-mode shim missing flag"},
	{Message: "runtime", Name: "exit_observed", SnapshotPath: "-", Note: "optional attach-mode observed exit"},

	{Message: "summary", Name: "text", Required: true, Limit: limitSummary, SnapshotPath: "sensitive.conversation_summary",
		Note: "redacted free text; holder-only"},

	{Message: "work_items", Name: "items", Aliases: []string{"work_items"}, Required: true,
		Limit: limitWorkItems, SnapshotPath: "sensitive.work_items",
		Note: "redacted free text; holder-only; null means empty"},

	{Message: "operator", Name: "operator", Aliases: []string{"name"}, Required: true,
		Limit: limitOperator, SnapshotPath: "sensitive.operator",
		Note: "redacted free text; holder-only"},
}

// rejectionReasonDoc describes one whole-hello ingestion rejection reason for
// generated documentation. The wire strings here are the frozen version-1
// reasons; additive reasons may be appended, never renamed or removed.
type rejectionReasonDoc struct {
	Reason  string
	Path    string
	Trigger string
}

var adapterHelloRejectionReasonDocs = []rejectionReasonDoc{
	{Reason: "redaction", Path: `["adapter","hello.version","hello.agent_start","hello.agent_started_at","signals"]`,
		Trigger: "A secret detector matched one or more hello identity fields (`adapter`, `hello.version`, `hello.agent_start`, `hello.agent_started_at`, or `signals`); the rejected paths are recorded in `withheld` and the whole message is refused."},
	{Reason: "invalid start token", Path: `["hello.agent_start"]`,
		Trigger: "The start token contains forbidden bytes or format."},
	{Reason: "must be an RFC3339 timestamp", Path: `["hello.agent_started_at"]`,
		Trigger: "`agent_started_at` did not parse."},
	{Reason: "agent_pid does not match registration", Path: `["hello.agent_pid"]`,
		Trigger: "Declared PID differs from the endpoint's configured agent PID."},
	{Reason: "agent_pid does not match monitored process", Path: `["hello.agent_pid"]`,
		Trigger: "Declared PID differs from the verified monitored PID while the monitored identity is alive."},
	{Reason: "must not be negative", Path: `["hello.agent_pid"]`,
		Trigger: "Negative agent PID."},
	{Reason: "no monitored process identity for terminal hello", Path: `["hello.agent_pid"]`,
		Trigger: "Late hello after gone, with no monitored identity."},
	{Reason: "agent_pid is required after the agent is gone", Path: `["hello.agent_pid"]`,
		Trigger: "Late hello after gone omits `agent_pid`."},
	{Reason: "agent_start is required after the agent is gone", Path: `["hello.agent_start"]`,
		Trigger: "Late hello after gone omits `agent_start`."},
	{Reason: "agent_start does not match monitored process", Path: `["hello.agent_start"]`,
		Trigger: "Start token differs from the monitored or verified process token."},
	{Reason: "agent_start does not match process", Path: `["hello.agent_start"]`,
		Trigger: "Start token differs from the observed live process token."},
	{Reason: "agent_started_at does not match monitored process", Path: `["hello.agent_started_at"]`,
		Trigger: "Start time differs from the persisted verified start time."},
	{Reason: "cannot verify agent process identity", Path: `["hello.agent_pid"]`,
		Trigger: "Process identity cannot be verified as alive or gone."},
	{Reason: "re-attach not allowed for pinned agent identity", Path: `["hello.agent_pid"]`,
		Trigger: "A new PID or start token arrives after gone on a pinned endpoint."},
	{Reason: "cannot confirm monitored process is gone for re-attach", Path: `["hello.agent_pid"]`,
		Trigger: "An elastic re-attach candidate is presented while the old identity observation is unknown or unverifiable."},
	{Reason: "new agent process is not alive for re-attach", Path: `["hello.agent_pid"]`,
		Trigger: "Elastic re-attach names a PID or token confirmed gone."},
	{Reason: "re-attach not allowed after retention expired", Path: `["hello.agent_pid"]`,
		Trigger: "Hello arrives after the gone retention period elapsed or the endpoint wrote its retention marker."},
	{Reason: "identity_conflict", Path: `["hello.agent_pid"]`,
		Trigger: "An external-supervision hello presents a different harness identity while the current identity still verifies live."},
	{Reason: "duplicate hello", Path: `["hello"]`,
		Trigger: "An external-supervision hello arrives for an already-active healthy adapter connection."},
	{Reason: "observer_pid does not match peer", Path: `["hello.observer_pid"]`,
		Trigger: "An external-supervision hello declares observer_pid that differs from the adapter connection's OS peer pid."},
	{Reason: "cannot verify observer process identity", Path: `["hello.observer_start_token"]`,
		Trigger: "An external-supervision hello's observer_pid and observer_start_token do not verify as a live process."},
}

func adapterMessageDescription(typ string, limits adapterDocLimits) string {
	switch typ {
	case "hello":
		return "Mandatory first message on every connection. It declares the adapter identity and the signals the adapter will send."
	case "heartbeat":
		return "Periodic state report. Required by every adapter; the heartbeat interval must not exceed stale/3 (5 s with default thresholds)."
	case "progress":
		return "Optional progress update. Only valid when the progress signal was declared in hello."
	case "runtime":
		return "Optional runtime metadata and, when known, the agent exit status. Only valid when the runtime signal was declared in hello."
	case "summary":
		return fmt.Sprintf("Optional conversation summary. Only valid when the summary signal was declared in hello; holder-only and capped at %s.", byteSizeLabel(limits.SummaryBytes))
	case "work_items":
		return "Optional list of work item references. Only valid when the work_items signal was declared in hello; holder-only."
	case "operator":
		return "Optional static operator name. Only valid when the operator signal was declared in hello; holder-only."
	default:
		return ""
	}
}

func messageDocFor(typ, name string) (messageFieldDoc, bool) {
	for _, doc := range adapterMessageFieldDocs {
		if doc.Message != typ {
			continue
		}
		if doc.Name == name {
			return doc, true
		}
		for _, alias := range doc.Aliases {
			if alias == name {
				return doc, true
			}
		}
	}
	return messageFieldDoc{}, false
}
