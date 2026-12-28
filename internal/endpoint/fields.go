package endpoint

import "github.com/mmini-bot/agentstatus/internal/policy"

// fieldSpec describes one schema field: the minimum permission level at which
// it is served and whether it is excluded from notification change keys.
type fieldSpec struct {
	level    policy.Level
	volatile *bool
}

func volatility(v bool) *bool { return &v }

// fieldLevels is the single table that assigns a permission level and
// volatility to every field in the status snapshot schema. Parent object paths
// carry the minimum level at which the object block appears. Unknown paths are
// never served and default to volatile for change-key safety.
var fieldLevels = map[string]fieldSpec{
	// Level 0 receives server information only; status snapshot metadata starts
	// at level 1 alongside agent_id.
	"schema":          {level: policy.LevelPresence, volatile: volatility(false)},
	"level":           {level: policy.LevelPresence, volatile: volatility(false)},
	"withheld":        {level: policy.LevelPresence, volatile: volatility(false)},
	"withheld_reason": {level: policy.LevelHolder, volatile: volatility(false)},

	"agent_id": {level: policy.LevelPresence, volatile: volatility(false)},

	"availability":                  {level: policy.LevelPresence, volatile: volatility(false)},
	"availability.effective":        {level: policy.LevelPresence, volatile: volatility(false)},
	"availability.since":            {level: policy.LevelPresence, volatile: volatility(false)},
	"availability.heartbeat_age_ms": {level: policy.LevelProgress, volatile: volatility(true)},
	"availability.process":          {level: policy.LevelProgress, volatile: volatility(false)},
	"availability.hang_suspected":   {level: policy.LevelProgress, volatile: volatility(false)},

	"progress":                      {level: policy.LevelProgress, volatile: volatility(false)},
	"progress.phase":                {level: policy.LevelProgress, volatile: volatility(false)},
	"progress.step":                 {level: policy.LevelProgress, volatile: volatility(false)},
	"progress.steps_total":          {level: policy.LevelProgress, volatile: volatility(false)},
	"progress.last_progress_age_ms": {level: policy.LevelProgress, volatile: volatility(true)},

	"runtime":                 {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.harness":         {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.harness_version": {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.model":           {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.host":            {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.pid":             {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.started_at":      {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.rss_bytes":       {level: policy.LevelRuntime, volatile: volatility(true)},
	"runtime.exit_code":       {level: policy.LevelRuntime, volatile: volatility(false)},
	"runtime.signal":          {level: policy.LevelRuntime, volatile: volatility(false)},

	"sensitive":                      {level: policy.LevelHolder, volatile: volatility(false)},
	"sensitive.conversation_summary": {level: policy.LevelHolder, volatile: volatility(false)},
	"sensitive.work_items":           {level: policy.LevelHolder, volatile: volatility(false)},
	"sensitive.operator":             {level: policy.LevelHolder, volatile: volatility(false)},
}

// FieldLevel returns the level assigned to a dotted schema field path.
func FieldLevel(path string) (policy.Level, bool) {
	spec, ok := fieldLevels[path]
	return spec.level, ok
}

// FieldVolatility returns the explicit volatility assigned to a dotted schema
// field path. ok is false for unknown paths.
func FieldVolatility(path string) (volatile bool, ok bool) {
	spec, ok := fieldLevels[path]
	if !ok {
		return false, false
	}
	if spec.volatile == nil {
		return false, false
	}
	return *spec.volatile, true
}

// volatileFieldPaths returns all schema paths marked volatile.
func volatileFieldPaths() []string {
	var out []string
	for path, spec := range fieldLevels {
		if spec.volatile != nil && *spec.volatile {
			out = append(out, path)
		}
	}
	return out
}

// isVolatilePath reports whether path is a volatile schema field. Unknown
// paths are treated as volatile so new fields cannot cause notifications by
// accident before they are added to the table.
func isVolatilePath(path string) bool {
	spec, ok := fieldLevels[path]
	if !ok || spec.volatile == nil {
		return true
	}
	return *spec.volatile
}
