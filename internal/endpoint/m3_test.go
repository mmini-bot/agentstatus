package endpoint

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func activeStoreForM3(agentID string) *Store {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	store := NewStore(Config{
		AgentID:         agentID,
		Now:             func() time.Time { return start },
		AdapterTracking: true,
	})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.SetAdapterHello(4000, []string{"heartbeat", "progress"}, start)
	store.Heartbeat(Heartbeat{At: start, State: ReportedBusy})
	return store
}

func TestStoreSensitiveBlockOnlyAtLevel4(t *testing.T) {
	store := activeStoreForM3("agent-m3")
	if got := store.SetConversationSummary("Refactoring the parser module; tests 14 of 20 pass."); got != IngestAccepted {
		t.Fatalf("summary result = %v, want accepted", got)
	}
	if got := store.SetWorkItems([]string{"issue#123", "docs#45"}); got != IngestAccepted {
		t.Fatalf("work_items result = %v, want accepted", got)
	}
	if got := store.SetOperator("Avery Synthetic Operator"); got != IngestAccepted {
		t.Fatalf("operator result = %v, want accepted", got)
	}
	snap := store.Snapshot()
	if snap.Sensitive == nil {
		t.Fatal("sensitive block missing from store snapshot")
	}
	if snap.Sensitive.ConversationSummary != "Refactoring the parser module; tests 14 of 20 pass." {
		t.Errorf("summary = %q", snap.Sensitive.ConversationSummary)
	}
	if len(snap.Sensitive.WorkItems) != 2 || snap.Sensitive.WorkItems[0] != "issue#123" {
		t.Errorf("work_items = %#v", snap.Sensitive.WorkItems)
	}
	if snap.Sensitive.Operator != "Avery Synthetic Operator" {
		t.Errorf("operator = %q", snap.Sensitive.Operator)
	}
	if len(snap.Withheld) != 0 {
		t.Errorf("unexpected withheld = %v", snap.Withheld)
	}

	for _, level := range []policy.Level{policy.LevelNone, policy.LevelPresence, policy.LevelProgress, policy.LevelRuntime} {
		m := filteredJSON(t, snap, level)
		if _, ok := m["sensitive"]; ok {
			t.Errorf("level %s exposed sensitive block: %v", level, m)
		}
		data, _ := json.Marshal(m)
		for _, needle := range []string{"Refactoring the parser", "issue#123", "Avery Synthetic"} {
			if strings.Contains(string(data), needle) {
				t.Errorf("level %s leaked %q: %s", level, needle, data)
			}
		}
	}

	l4 := filteredJSON(t, snap, policy.LevelHolder)
	if l4["level"] != "holder" {
		t.Errorf("level 4 level field = %v", l4["level"])
	}
	sens, ok := l4["sensitive"].(map[string]any)
	if !ok {
		t.Fatalf("level 4 missing sensitive block: %v", l4)
	}
	if sens["conversation_summary"] != "Refactoring the parser module; tests 14 of 20 pass." ||
		sens["operator"] != "Avery Synthetic Operator" {
		t.Errorf("level 4 sensitive = %v", sens)
	}
	items, ok := sens["work_items"].([]any)
	if !ok || len(items) != 2 || items[0] != "issue#123" {
		t.Errorf("level 4 work_items = %v", sens["work_items"])
	}
	withheld, ok := l4["withheld"].([]any)
	if !ok || len(withheld) != 0 {
		t.Errorf("level 4 withheld = %v, want empty array", l4["withheld"])
	}
}

func TestStoreRedactionRejectsWholeFieldAndRecordsWithheld(t *testing.T) {
	store := activeStoreForM3("agent-redact")
	validSummary := "Refactoring the parser module; tests 14 of 20 pass."
	if store.SetConversationSummary(validSummary) != IngestAccepted {
		t.Fatal("valid summary should be accepted")
	}
	badSummary := "Context before sk-SYNTHETIC000000000000000000000000 context after"
	if got := store.SetConversationSummary(badSummary); got != IngestRedactionRejected {
		t.Fatalf("bad summary result = %v, want redaction rejected", got)
	}
	snap := store.Snapshot()
	if snap.Sensitive != nil && snap.Sensitive.ConversationSummary != "" {
		t.Fatalf("rejected summary was partially stored: %+v", snap.Sensitive)
	}
	if len(snap.Withheld) != 1 || snap.Withheld[0] != "sensitive.conversation_summary" {
		t.Fatalf("withheld = %v, want [sensitive.conversation_summary]", snap.Withheld)
	}
	l4 := filteredJSON(t, snap, policy.LevelHolder)
	data, _ := json.Marshal(l4)
	for _, needle := range []string{"Context before", "context after", "sk-SYNTHETIC", "****", "*"} {
		if strings.Contains(string(data), needle) {
			t.Errorf("rejected content/partial mask %q leaked in snapshot: %s", needle, data)
		}
	}
	if _, ok := l4["sensitive"]; ok {
		t.Errorf("rejected-only sensitive block should be absent: %v", l4)
	}
	if w, _ := l4["withheld"].([]any); len(w) != 1 || w[0] != "sensitive.conversation_summary" {
		t.Errorf("level 4 withheld = %v", l4["withheld"])
	}
	// A later valid field clears the withheld path.
	if store.SetConversationSummary("Clean summary after retry.") != IngestAccepted {
		t.Fatal("clean summary should be accepted")
	}
	snap = store.Snapshot()
	if snap.Sensitive == nil || snap.Sensitive.ConversationSummary != "Clean summary after retry." {
		t.Fatalf("clean summary not stored: %+v", snap.Sensitive)
	}
	if len(snap.Withheld) != 0 {
		t.Errorf("withheld not cleared: %v", snap.Withheld)
	}

	// Work items are rejected as a whole field if any item matches.
	if store.SetWorkItems([]string{"issue#123"}) != IngestAccepted {
		t.Fatal("clean work items should be accepted")
	}
	if got := store.SetWorkItems([]string{"issue#124", "contact alice@evil.invalid"}); got != IngestRedactionRejected {
		t.Fatalf("bad work_items result = %v", got)
	}
	snap = store.Snapshot()
	if snap.Sensitive == nil || len(snap.Sensitive.WorkItems) != 0 {
		t.Fatalf("rejected work_items was stored or previous list kept: %+v", snap.Sensitive)
	}
	if !containsString(snap.Withheld, "sensitive.work_items") {
		t.Errorf("withheld missing sensitive.work_items: %v", snap.Withheld)
	}
	l4 = filteredJSON(t, snap, policy.LevelHolder)
	data, _ = json.Marshal(l4)
	if strings.Contains(string(data), "issue#123") || strings.Contains(string(data), "alice@evil.invalid") {
		t.Errorf("rejected work item content leaked: %s", data)
	}
	if store.SetWorkItems([]string{"issue#125"}) != IngestAccepted {
		t.Fatal("clean replacement work items should be accepted")
	}

	// Operator is rejected as a whole field.
	if store.SetOperator("Avery Synthetic Operator") != IngestAccepted {
		t.Fatal("clean operator should be accepted")
	}
	if got := store.SetOperator("on-call contact: alice@evil.invalid"); got != IngestRedactionRejected {
		t.Fatalf("bad operator result = %v", got)
	}
	snap = store.Snapshot()
	if snap.Sensitive == nil || snap.Sensitive.Operator != "" {
		t.Fatalf("rejected operator was stored: %+v", snap.Sensitive)
	}
	if !containsString(snap.Withheld, "sensitive.operator") {
		t.Errorf("withheld missing sensitive.operator: %v", snap.Withheld)
	}
	l4 = filteredJSON(t, snap, policy.LevelHolder)
	data, _ = json.Marshal(l4)
	if strings.Contains(string(data), "alice@evil.invalid") {
		t.Errorf("rejected operator content leaked: %s", data)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestStoreProgressPhaseAndRuntimeRedaction(t *testing.T) {
	store := activeStoreForM3("agent-redact-fields")
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	step := int64(5)
	rejected := store.SetProgressFromAdapterChecked(Progress{Phase: "Bearer sk-SYNTHETIC0000000000000000", Step: &step}, start)
	if len(rejected) != 1 || rejected[0] != "progress.phase" {
		t.Fatalf("progress rejected = %v, want [progress.phase]", rejected)
	}
	snap := store.Snapshot()
	if snap.Progress.Phase != "" {
		t.Fatalf("secret phase was stored: %q", snap.Progress.Phase)
	}
	if snap.Progress.Step == nil || *snap.Progress.Step != 5 {
		t.Fatalf("numeric progress should still apply: %+v", snap.Progress)
	}
	if !containsString(snap.Withheld, "progress.phase") {
		t.Fatalf("withheld = %v, want progress.phase", snap.Withheld)
	}
	l2 := filteredJSON(t, snap, policy.LevelProgress)
	if w, _ := l2["withheld"].([]any); len(w) != 1 || w[0] != "progress.phase" {
		t.Errorf("level 2 withheld = %v", l2["withheld"])
	}
	if _, ok := l2["progress"].(map[string]any)["phase"]; ok {
		t.Errorf("withheld phase still present at level 2: %v", l2["progress"])
	}
	// Lower levels hide withheld paths that belong to a higher field level.
	l1 := filteredJSON(t, snap, policy.LevelPresence)
	if w, _ := l1["withheld"].([]any); len(w) != 0 {
		t.Errorf("level 1 leaked level-2 withheld path: %v", l1["withheld"])
	}

	step = 6
	if rejected := store.SetProgressFromAdapterChecked(Progress{Phase: "testing", Step: &step}, start); len(rejected) != 0 {
		t.Fatalf("clean phase rejected: %v", rejected)
	}
	snap = store.Snapshot()
	if snap.Progress.Phase != "testing" || len(snap.Withheld) != 0 {
		t.Fatalf("clean phase not applied or withheld not cleared: %+v / %v", snap.Progress, snap.Withheld)
	}

	clean, rtRejected := store.RedactRuntimeForIngestion(Runtime{
		Harness: "generic-wrapper",
		Model:   "model sk-SYNTHETIC0000000000000000",
		Host:    "build-node-2",
	})
	if len(rtRejected) != 1 || rtRejected[0] != "runtime.model" {
		t.Fatalf("runtime rejected = %v, want [runtime.model]", rtRejected)
	}
	if clean.Model != "" || clean.Host != "build-node-2" || clean.Harness != "generic-wrapper" {
		t.Fatalf("cleaned runtime = %+v", clean)
	}
	if field := store.SetRuntimeInfoChecked(clean); field != "" {
		t.Fatalf("runtime conflict = %q", field)
	}
	snap = store.Snapshot()
	if snap.Runtime.Model != "" || snap.Runtime.Host != "build-node-2" {
		t.Fatalf("runtime after redaction = %+v", snap.Runtime)
	}
	if !containsString(snap.Withheld, "runtime.model") {
		t.Fatalf("withheld = %v, want runtime.model", snap.Withheld)
	}
	l3 := filteredJSON(t, snap, policy.LevelRuntime)
	rtMap, _ := l3["runtime"].(map[string]any)
	if _, ok := rtMap["model"]; ok {
		t.Errorf("withheld runtime.model still served: %v", rtMap)
	}
	if w, _ := l3["withheld"].([]any); len(w) != 1 || w[0] != "runtime.model" {
		t.Errorf("level 3 withheld = %v", l3["withheld"])
	}

	if _, rtRejected := store.RedactRuntimeForIngestion(Runtime{Model: "example-model"}); len(rtRejected) != 0 {
		t.Fatalf("clean model rejected: %v", rtRejected)
	}
	store.SetRuntimeInfo(Runtime{Model: "example-model"})
	snap = store.Snapshot()
	if snap.Runtime.Model != "example-model" || containsString(snap.Withheld, "runtime.model") {
		t.Fatalf("clean model not applied or withheld not cleared: %+v / %v", snap.Runtime, snap.Withheld)
	}
}

func TestStoreSensitiveDroppedOnGoneAndNeverPersisted(t *testing.T) {
	store := activeStoreForM3("agent-gone-m3")
	summary := "Quarterly planning notes for the parser refactor."
	items := []string{"issue#123", "docs#45"}
	operator := "Avery Synthetic Operator"
	if store.SetConversationSummary(summary) != IngestAccepted ||
		store.SetWorkItems(items) != IngestAccepted ||
		store.SetOperator(operator) != IngestAccepted {
		t.Fatal("failed to seed sensitive block")
	}
	ps := store.ExportPersisted()
	persisted, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{summary, "issue#123", "docs#45", operator, `"sensitive"`, "conversation_summary"} {
		if strings.Contains(string(persisted), forbidden) {
			t.Errorf("persisted state contains %q: %s", forbidden, persisted)
		}
	}

	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	code := 0
	store.MarkGone(start.Add(time.Minute), &code, nil)
	snap := store.Snapshot()
	if snap.Sensitive != nil {
		t.Fatalf("sensitive block survived gone: %+v", snap.Sensitive)
	}
	if snap.Availability.Effective != StateGone {
		t.Fatalf("effective = %q, want gone", snap.Availability.Effective)
	}
	if len(snap.Withheld) != 1 || snap.Withheld[0] != "sensitive" {
		t.Fatalf("gone withheld = %v, want [sensitive]", snap.Withheld)
	}
	if snap.WithheldReason != "agent_gone" {
		t.Fatalf("gone withheld reason = %q, want agent_gone", snap.WithheldReason)
	}

	l4 := filteredJSON(t, snap, policy.LevelHolder)
	if _, ok := l4["sensitive"]; ok {
		t.Errorf("gone holder snapshot still has sensitive: %v", l4)
	}
	if w, _ := l4["withheld"].([]any); len(w) != 1 || w[0] != "sensitive" {
		t.Errorf("gone holder withheld = %v", l4["withheld"])
	}
	if l4["withheld_reason"] != "agent_gone" {
		t.Errorf("gone holder withheld_reason = %v", l4["withheld_reason"])
	}
	data, _ := json.Marshal(l4)
	for _, needle := range []string{summary, "issue#123", operator} {
		if strings.Contains(string(data), needle) {
			t.Errorf("gone holder snapshot leaked %q: %s", needle, data)
		}
	}
	for _, level := range []policy.Level{policy.LevelNone, policy.LevelPresence, policy.LevelProgress, policy.LevelRuntime} {
		m := filteredJSON(t, snap, level)
		if _, ok := m["sensitive"]; ok {
			t.Errorf("level %s exposed sensitive after gone: %v", level, m)
		}
		if _, ok := m["withheld_reason"]; ok {
			t.Errorf("level %s exposed holder-only withheld reason: %v", level, m)
		}
		if w, _ := m["withheld"].([]any); len(w) != 0 {
			t.Errorf("level %s exposed sensitive withheld path: %v", level, m)
		}
	}

	// Late sensitive fields are dropped, not stored.
	if got := store.SetConversationSummary("Late summary try."); got != IngestGone {
		t.Errorf("late summary result = %v, want gone", got)
	}
	if got := store.SetWorkItems([]string{"late#1"}); got != IngestGone {
		t.Errorf("late work_items result = %v, want gone", got)
	}
	if got := store.SetOperator("Late Operator"); got != IngestGone {
		t.Errorf("late operator result = %v, want gone", got)
	}
	if snap := store.Snapshot(); snap.Sensitive != nil || len(snap.Withheld) != 1 || snap.Withheld[0] != "sensitive" {
		t.Fatalf("late sensitive writes changed gone snapshot: %+v", snap)
	}

	// Restoring a persisted gone state exposes the same withheld marker and
	// never reloads sensitive content.
	psGone := store.ExportPersisted()
	if !psGone.Gone {
		t.Fatal("exported state after gone is not marked gone")
	}
	restored := NewStore(Config{AgentID: "agent-gone-m3", AdapterTracking: true})
	if !restored.RestorePersisted(psGone) {
		t.Fatal("restore failed")
	}
	rsnap := restored.Snapshot()
	if rsnap.Sensitive != nil {
		t.Fatalf("restored snapshot populated sensitive: %+v", rsnap.Sensitive)
	}
	if len(rsnap.Withheld) != 1 || rsnap.Withheld[0] != "sensitive" || rsnap.WithheldReason != "agent_gone" {
		t.Fatalf("restored gone withheld = %v reason=%q", rsnap.Withheld, rsnap.WithheldReason)
	}
}

func TestRuntimeRejectionClearsPreviousAndRestartGoneDoNotReveal(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	store := NewStore(Config{AgentID: "agent-runtime-reject", Now: func() time.Time { return start }, AdapterTracking: true})
	store.SetProcess(4242, "start-1", start)
	store.ObserveProcess(ProcessObservationAlive, "start-1", start)
	store.SetAdapterHello(4000, []string{"heartbeat", "runtime"}, start)
	store.SetRuntimeInfo(Runtime{Model: "clean-model", Host: "build-node"})

	const secret = "sk-SYNTHETIC0000000000000000"
	clean, rejected := store.RedactRuntimeForIngestion(Runtime{Model: secret})
	if len(rejected) != 1 || rejected[0] != "runtime.model" || clean.Model != "" {
		t.Fatalf("redaction result clean=%+v rejected=%v", clean, rejected)
	}
	snap := store.Snapshot()
	if snap.Runtime.Model != "" {
		t.Fatalf("previous runtime.model still stored after rejection: %+v", snap.Runtime)
	}
	if !containsString(snap.Withheld, "runtime.model") {
		t.Fatalf("withheld = %v, want runtime.model", snap.Withheld)
	}

	// The rejected value and the previous value are both gone from disk.
	ps := store.ExportPersisted()
	data, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{secret, "clean-model"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("persisted state contains %q: %s", forbidden, data)
		}
	}

	// Restart: neither withheld secret nor any previous value reappears.
	restored := NewStore(Config{AgentID: "agent-runtime-reject", Now: func() time.Time { return start }, AdapterTracking: true})
	if !restored.RestorePersisted(ps) {
		t.Fatal("restore failed")
	}
	if rsnap := restored.Snapshot(); rsnap.Runtime.Model != "" {
		t.Fatalf("restored runtime.model = %q, want empty", rsnap.Runtime.Model)
	}
	if rdata, _ := json.Marshal(restored.ExportPersisted()); strings.Contains(string(rdata), secret) {
		t.Fatalf("restored export contains secret: %s", rdata)
	}

	// A runtime rejection made after a clean value must not reappear on gone.
	if _, rejected := store.RedactRuntimeForIngestion(Runtime{Host: "sk-SYNTHETIC0000000000000000"}); len(rejected) != 1 {
		t.Fatalf("host rejection = %v", rejected)
	}
	store.MarkGone(start.Add(time.Minute), nil, nil)
	gone := store.Snapshot()
	if gone.Runtime.Model != "" || gone.Runtime.Host != "" {
		t.Fatalf("gone snapshot revealed rejected runtime fields: %+v", gone.Runtime)
	}
	if gone.WithheldReason != "agent_gone" {
		t.Fatalf("gone withheld reason = %q", gone.WithheldReason)
	}
	goneData, _ := json.Marshal(store.ExportPersisted())
	for _, forbidden := range []string{secret, "clean-model"} {
		if strings.Contains(string(goneData), forbidden) {
			t.Fatalf("gone persisted state contains %q: %s", forbidden, goneData)
		}
	}
}

func TestRestoreRevalidatesFreeTextAgainstActivePolicy(t *testing.T) {
	const secret = "sk-SYNTHETIC0000000000000000"
	ps := PersistedState{
		SchemaVersion: SchemaVersion,
		AgentID:       "agent-restore-redact",
		Snapshot: PersistedSnapshot{
			Availability: Availability{Effective: StateUnknown, Since: "2026-12-27T10:00:00Z", Process: ProcessUnknown},
			Progress:     Progress{Phase: "Bearer " + secret},
			Runtime: Runtime{
				Harness: "generic-wrapper",
				Model:   secret,
				Host:    "build-node-2",
			},
		},
		PID:           4242,
		ExpectedStart: secret,
	}
	for _, gone := range []bool{false, true} {
		ps.Gone = gone
		ps.GoneAt = time.Date(2026, 12, 27, 10, 1, 0, 0, time.UTC)
		store := NewStore(Config{AgentID: "agent-restore-redact", AdapterTracking: true})
		if !store.RestorePersisted(ps) {
			t.Fatal("restore failed")
		}
		snap := store.Snapshot()
		if snap.Runtime.Model != "" || snap.Progress.Phase != "" {
			t.Fatalf("gone=%v restored secret fields: runtime=%+v progress=%+v", gone, snap.Runtime, snap.Progress)
		}
		if snap.Runtime.Host != "build-node-2" || snap.Runtime.Harness != "generic-wrapper" {
			t.Fatalf("gone=%v valid restored runtime lost: %+v", gone, snap.Runtime)
		}
		if !containsString(snap.Withheld, "runtime.model") || !containsString(snap.Withheld, "progress.phase") {
			t.Fatalf("gone=%v restored withheld = %v", gone, snap.Withheld)
		}
		if pid, start := store.ProcessIdentity(); pid != 4242 || start == secret || start != "" {
			t.Fatalf("gone=%v restored identity = %d/%q, want secret start token cleared", gone, pid, start)
		}
		exported, _ := json.Marshal(store.ExportPersisted())
		if strings.Contains(string(exported), secret) {
			t.Fatalf("gone=%v restored export contains secret: %s", gone, exported)
		}
		l4 := filteredJSON(t, snap, policy.LevelHolder)
		if data, _ := json.Marshal(l4); strings.Contains(string(data), secret) {
			t.Fatalf("gone=%v restored snapshot leaked secret: %s", gone, data)
		}
	}
}

func TestNarrowFilteredPreservesAuthorizedWithheldReason(t *testing.T) {
	store := activeStoreForM3("agent-narrow-reason")
	store.MarkGone(time.Date(2026, 12, 27, 10, 5, 0, 0, time.UTC), nil, nil)
	snap := store.Snapshot()

	holderData, err := snap.MarshalFilteredFields(policy.LevelHolder, []string{"sensitive"})
	if err != nil {
		t.Fatal(err)
	}
	var holder map[string]any
	if err := json.Unmarshal(holderData, &holder); err != nil {
		t.Fatal(err)
	}
	if holder["withheld_reason"] != "agent_gone" {
		t.Fatalf("narrowed holder withheld_reason = %v, want agent_gone: %s", holder["withheld_reason"], holderData)
	}
	if w, _ := holder["withheld"].([]any); len(w) != 1 || w[0] != "sensitive" {
		t.Fatalf("narrowed holder withheld = %v", holder["withheld"])
	}
	if _, ok := holder["sensitive"]; ok {
		t.Fatalf("narrowed gone holder exposed sensitive: %s", holderData)
	}

	lowerData, err := snap.MarshalFilteredFields(policy.LevelRuntime, []string{"sensitive"})
	if err != nil {
		t.Fatal(err)
	}
	var lower map[string]any
	if err := json.Unmarshal(lowerData, &lower); err != nil {
		t.Fatal(err)
	}
	if _, ok := lower["withheld_reason"]; ok {
		t.Fatalf("narrowed lower level exposed withheld_reason: %s", lowerData)
	}
	if w, _ := lower["withheld"].([]any); len(w) != 0 {
		t.Fatalf("narrowed lower level exposed withheld path: %v", lower["withheld"])
	}
}
