package adapter

import "testing"

func TestWorkItemsRejectsNullElementsAndConflictingAliases(t *testing.T) {
	declared := map[string]bool{SignalWorkItems: true, SignalOperator: true}
	bad := []string{
		`{"type":"work_items","items":[null]}`,
		`{"type":"work_items","items":["ok",null]}`,
		`{"type":"work_items","items":[1]}`,
		`{"type":"work_items","items":["a"],"work_items":["b"]}`,
		`{"type":"work_items","items":["a"],"work_items":["a"]}`,
		`{"type":"operator","operator":"a","name":"b"}`,
		`{"type":"operator","operator":"a","name":"a"}`,
	}
	for _, line := range bad {
		msg, rej := DecodeMessage([]byte(line), true, declared)
		if rej == nil {
			t.Errorf("%s: accepted as %#v, want rejection", line, msg)
		}
	}
	good := []string{
		`{"type":"work_items","items":[]}`,
		`{"type":"work_items","items":null}`,
		`{"type":"work_items","work_items":["a"]}`,
		`{"type":"operator","operator":"a"}`,
		`{"type":"operator","name":"a"}`,
	}
	for _, line := range good {
		msg, rej := DecodeMessage([]byte(line), true, declared)
		if rej != nil || msg == nil {
			t.Errorf("%s: rejected (%v), want acceptance", line, rej)
		}
	}
}
