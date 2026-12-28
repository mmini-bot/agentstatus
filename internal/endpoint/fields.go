package endpoint

import "github.com/mmini-bot/agentstatus/internal/policy"

// fieldLevels is the single table that assigns a permission level to every
// field in the status snapshot schema. Parent object paths carry the minimum
// level at which the object block appears. Unknown paths are never served.
var fieldLevels = map[string]policy.Level{
	// Level 0 receives server information only; status snapshot metadata starts
	// at level 1 alongside agent_id.
	"schema":          policy.LevelPresence,
	"level":           policy.LevelPresence,
	"withheld":        policy.LevelPresence,
	"withheld_reason": policy.LevelHolder,

	"agent_id": policy.LevelPresence,

	"availability":                  policy.LevelPresence,
	"availability.effective":        policy.LevelPresence,
	"availability.since":            policy.LevelPresence,
	"availability.heartbeat_age_ms": policy.LevelProgress,
	"availability.process":          policy.LevelProgress,
	"availability.hang_suspected":   policy.LevelProgress,

	"progress":                      policy.LevelProgress,
	"progress.phase":                policy.LevelProgress,
	"progress.step":                 policy.LevelProgress,
	"progress.steps_total":          policy.LevelProgress,
	"progress.last_progress_age_ms": policy.LevelProgress,

	"runtime":                 policy.LevelRuntime,
	"runtime.harness":         policy.LevelRuntime,
	"runtime.harness_version": policy.LevelRuntime,
	"runtime.model":           policy.LevelRuntime,
	"runtime.host":            policy.LevelRuntime,
	"runtime.pid":             policy.LevelRuntime,
	"runtime.started_at":      policy.LevelRuntime,
	"runtime.rss_bytes":       policy.LevelRuntime,
	"runtime.exit_code":       policy.LevelRuntime,
	"runtime.signal":          policy.LevelRuntime,

	"sensitive":                      policy.LevelHolder,
	"sensitive.conversation_summary": policy.LevelHolder,
	"sensitive.work_items":           policy.LevelHolder,
	"sensitive.operator":             policy.LevelHolder,
}

// FieldLevel returns the level assigned to a dotted schema field path.
func FieldLevel(path string) (policy.Level, bool) {
	l, ok := fieldLevels[path]
	return l, ok
}
