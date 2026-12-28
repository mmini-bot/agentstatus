package serve

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSubscriptionsConfigDefaultsAndJSONAliases(t *testing.T) {
	cfg := Config{AgentID: "agent-m5-config"}
	if err := cfg.DefaultConfig(); err != nil {
		t.Fatal(err)
	}
	if !cfg.SubscriptionsEnabled() {
		t.Fatal("subscriptions must default to enabled")
	}
	s := cfg.Subscriptions
	if s == nil || s.MinInterval.Std() != time.Second ||
		s.MaxSubscriptionsPerPrincipal != 4 || s.MaxSubscriptionsPerEndpoint != 256 ||
		s.MaxSessions != 512 || s.IdleTimeout.Std() != 10*time.Minute ||
		s.MaxSendBlock.Std() != 10*time.Second || s.Workers != 8 {
		t.Fatalf("subscriptions defaults = %+v", s)
	}

	var parsed Config
	data := []byte(`{
		"agent_id":"agent-m5-json",
		"subscriptions":{
			"enabled":false,
			"subscription_min_interval":"2s",
			"max_per_principal":7,
			"max_per_endpoint":300,
			"max_sessions":600,
			"idle_session_timeout":"30m",
			"max_send_block":"12s",
			"notify_workers":4
		}
	}`)
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if parsed.SubscriptionsEnabled() {
		t.Fatal("enabled:false was not parsed")
	}
	s = parsed.Subscriptions
	if s.MinInterval.Std() != 2*time.Second || s.MaxSubscriptionsPerPrincipal != 7 ||
		s.MaxSubscriptionsPerEndpoint != 300 || s.MaxSessions != 600 ||
		s.IdleTimeout.Std() != 30*time.Minute || s.MaxSendBlock.Std() != 12*time.Second ||
		s.Workers != 4 {
		t.Fatalf("parsed subscriptions = %+v", s)
	}
	// Missing fields are filled with defaults while explicit values survive.
	if err := parsed.DefaultConfig(); err != nil {
		t.Fatal(err)
	}
	if parsed.Subscriptions.MaxSubscriptionsPerPrincipal != 7 || parsed.Subscriptions.Enabled == nil || *parsed.Subscriptions.Enabled {
		t.Fatalf("DefaultConfig overwrote explicit subscriptions values: %+v", parsed.Subscriptions)
	}

	// Bare boolean shorthand.
	var boolCfg Config
	if err := json.Unmarshal([]byte(`{"agent_id":"a","subscriptions":false}`), &boolCfg); err != nil {
		t.Fatal(err)
	}
	if boolCfg.SubscriptionsEnabled() {
		t.Fatal("subscriptions:false shorthand not parsed")
	}
	// Flat top-level aliases also feed the subscriptions block.
	var flat Config
	if err := json.Unmarshal([]byte(`{"agent_id":"a","subscriptions_enabled":false,"max_subscriptions_per_principal":9}`), &flat); err != nil {
		t.Fatal(err)
	}
	if flat.SubscriptionsEnabled() || flat.Subscriptions == nil || flat.Subscriptions.MaxSubscriptionsPerPrincipal != 9 {
		t.Fatalf("top-level subscription aliases = %+v", flat.Subscriptions)
	}
}
