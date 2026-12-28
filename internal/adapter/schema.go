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

	{Message: "heartbeat", Name: "seq", Limit: limitIntNonNegative, SnapshotPath: "-"},
	{Message: "heartbeat", Name: "state", Required: true, Limit: limitState, SnapshotPath: "availability.effective",
		Note: "busy or idle"},
	{Message: "heartbeat", Name: "last_output_at", Limit: limitTimestamp, SnapshotPath: "availability.hang_suspected",
		Note: "RFC 3339 timestamp; generic-wrapper activity evidence"},
	{Message: "heartbeat", Name: "last_cpu_change_at", Limit: limitTimestamp, SnapshotPath: "availability.hang_suspected",
		Note: "RFC 3339 timestamp; generic-wrapper activity evidence"},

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

	{Message: "summary", Name: "text", Required: true, Limit: limitSummary, SnapshotPath: "sensitive.conversation_summary",
		Note: "redacted free text; holder-only"},

	{Message: "work_items", Name: "items", Aliases: []string{"work_items"}, Required: true,
		Limit: limitWorkItems, SnapshotPath: "sensitive.work_items",
		Note: "redacted free text; holder-only; null means empty"},

	{Message: "operator", Name: "operator", Aliases: []string{"name"}, Required: true,
		Limit: limitOperator, SnapshotPath: "sensitive.operator",
		Note: "redacted free text; holder-only"},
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
