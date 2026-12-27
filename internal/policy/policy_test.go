package policy

import (
	"bytes"
	"log/slog"
	"testing"
)

func TestEnforceInvariantsInvalidLevelFailsClosed(t *testing.T) {
	for _, lv := range []Level{Level(-1), Level(5), Level(100)} {
		d := EnforceInvariants(Principal{ID: "p", Holder: true}, Decision{Level: lv, Reason: "test"}, nil)
		if d.Level != LevelNone {
			t.Errorf("invalid level %d became %v, want none", int(lv), d.Level)
		}
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	d := EnforceInvariants(Principal{ID: "p"}, Decision{Level: Level(9)}, logger)
	if d.Level != LevelNone {
		t.Errorf("invalid level with logger = %v, want none", d.Level)
	}
	if buf.Len() == 0 {
		t.Error("expected invalid-level warning in log")
	}
	d = EnforceInvariants(Principal{ID: "p", Holder: false}, Decision{Level: LevelHolder}, logger)
	if d.Level != LevelRuntime {
		t.Errorf("holder level without holder flag = %v, want runtime", d.Level)
	}
}
