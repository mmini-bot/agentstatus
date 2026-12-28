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

func TestSummaryTextRejectionReasons(t *testing.T) {
	declared := map[string]bool{SignalSummary: true}
	cases := []struct {
		name   string
		line   string
		reason string
	}{
		{name: "missing", line: `{"type":"summary"}`, reason: "text is required"},
		{name: "null", line: `{"type":"summary","text":null}`, reason: "text must be a string"},
		{name: "number", line: `{"type":"summary","text":7}`, reason: "text must be a string"},
		{name: "boolean", line: `{"type":"summary","text":false}`, reason: "text must be a string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, rej := DecodeMessage([]byte(tc.line), true, declared)
			if msg != nil || rej == nil {
				t.Fatalf("DecodeMessage(%s) = %#v, %#v; want rejection", tc.line, msg, rej)
			}
			if rej.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q", rej.Reason, tc.reason)
			}
			if len(rej.Rejected) != 1 || rej.Rejected[0] != "sensitive.conversation_summary" {
				t.Fatalf("rejected paths = %v, want [sensitive.conversation_summary]", rej.Rejected)
			}
		})
	}
}
