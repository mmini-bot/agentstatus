package adapter

import "testing"

func TestAttachTokenIdentitySourceAcceptedAdditively(t *testing.T) {
	hello := `{"type":"hello","adapter":"hermes-agent","version":"1","signals":["heartbeat","process","runtime","progress"],"agent_pid":10,"agent_start":"tok","supervision":"external","identity_source":"token","identity_corroborated":true,"observer_pid":20,"observer_start_token":"obs","observer_instance":"abc","session_seq":1,"generation":1}`
	msg, rej := DecodeMessage([]byte(hello), false, map[string]bool{
		SignalHeartbeat: true, SignalProcess: true, SignalRuntime: true, SignalProgress: true,
	})
	if rej != nil {
		t.Fatalf("token hello rejected: %+v", rej)
	}
	h, ok := msg.(*Hello)
	if !ok || h.IdentitySource != "token" {
		t.Fatalf("decoded hello = %#v", msg)
	}
	rt := `{"type":"runtime","observation":"full","identity_source":"token"}`
	msg, rej = DecodeMessage([]byte(rt), true, map[string]bool{
		SignalHeartbeat: true, SignalProcess: true, SignalRuntime: true, SignalProgress: true,
	})
	if rej != nil {
		t.Fatalf("token runtime rejected: %+v", rej)
	}
	r, ok := msg.(*Runtime)
	if !ok || r.IdentitySource != "token" || r.Observation != "full" {
		t.Fatalf("decoded runtime = %#v", msg)
	}
}
