package endpoint

import (
	"reflect"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

func collectSchemaPaths(t reflect.Type, prefix string, out map[string]bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if name == "" || name == "-" {
			continue
		}
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}
		out[path] = true
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			collectSchemaPaths(ft, path, out)
		}
	}
}

func TestFieldLevelsCoverEverySchemaField(t *testing.T) {
	schemaPaths := make(map[string]bool)
	collectSchemaPaths(reflect.TypeOf(Snapshot{}), "", schemaPaths)
	if len(schemaPaths) == 0 {
		t.Fatal("no schema paths discovered")
	}
	for path := range schemaPaths {
		if _, ok := fieldLevels[path]; !ok {
			t.Errorf("schema field %q is missing from fields.go table", path)
		}
		if spec, ok := fieldLevels[path]; !ok || spec.volatile == nil {
			t.Errorf("schema field %q is missing an explicit volatility", path)
		} else if _, ok := FieldVolatility(path); !ok {
			t.Errorf("schema field %q volatility is not exposed", path)
		}
	}
	for path := range fieldLevels {
		if !schemaPaths[path] {
			t.Errorf("fields.go table contains unknown schema field %q", path)
		}
	}
	// Only the three documented fields are volatile.
	wantVolatile := map[string]bool{
		"availability.heartbeat_age_ms": true,
		"progress.last_progress_age_ms": true,
		"runtime.rss_bytes":             true,
	}
	for path := range schemaPaths {
		got, _ := FieldVolatility(path)
		if got != wantVolatile[path] {
			t.Errorf("field %q volatile = %v, want %v", path, got, wantVolatile[path])
		}
	}
}

func TestFieldLevelsAssignedAsDesigned(t *testing.T) {
	want := map[string]policy.Level{
		"schema":                         policy.LevelPresence,
		"level":                          policy.LevelPresence,
		"withheld":                       policy.LevelPresence,
		"agent_id":                       policy.LevelPresence,
		"availability.effective":         policy.LevelPresence,
		"availability.since":             policy.LevelPresence,
		"availability.heartbeat_age_ms":  policy.LevelProgress,
		"availability.process":           policy.LevelProgress,
		"availability.hang_suspected":    policy.LevelProgress,
		"progress.phase":                 policy.LevelProgress,
		"progress.step":                  policy.LevelProgress,
		"progress.steps_total":           policy.LevelProgress,
		"progress.last_progress_age_ms":  policy.LevelProgress,
		"runtime.harness":                policy.LevelRuntime,
		"runtime.pid":                    policy.LevelRuntime,
		"runtime.exit_code":              policy.LevelRuntime,
		"sensitive.conversation_summary": policy.LevelHolder,
		"sensitive.work_items":           policy.LevelHolder,
		"sensitive.operator":             policy.LevelHolder,
	}
	for path, lv := range want {
		got, ok := FieldLevel(path)
		if !ok {
			t.Errorf("missing field level for %q", path)
			continue
		}
		if got != lv {
			t.Errorf("field %q level = %v, want %v", path, got, lv)
		}
	}
}
