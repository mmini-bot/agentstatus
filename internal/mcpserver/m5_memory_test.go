package mcpserver

import (
	"bytes"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

const subscriptionMemoryBudget = 16 * 1024

func rawInitSubscribe(t testing.TB, ts *httptest.Server, token string) string {
	t.Helper()
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw-m5","version":"1"}}}`
	resp, body := rawMCPPost(t, ts, token, "", initBody)
	if resp.StatusCode != 200 {
		t.Fatalf("initialize status=%d body=%s", resp.StatusCode, body)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatalf("initialize returned no session id: %s", body)
	}
	if resp, body := rawMCPPost(t, ts, token, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); resp.StatusCode != 202 && resp.StatusCode != 204 && resp.StatusCode != 200 {
		t.Fatalf("initialized status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = rawMCPPost(t, ts, token, sid, `{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"status://self"}}`)
	if resp.StatusCode != 200 || bytes.Contains(body, []byte(`"error"`)) {
		t.Fatalf("subscribe status=%d body=%s", resp.StatusCode, body)
	}
	return sid
}

func measureSubscriptionMemory(t testing.TB, n int) (float64, bool) {
	t.Helper()
	for attempt := 0; attempt < 3; attempt++ {
		store := testStore("agent-m5-bench")
		provider, _ := m5Policy(t, []policy.Entry{
			m5Entry("bench", "tok_m5_bench", policy.LevelProgress, "agent-m5-bench", nil),
		})
		svc, err := New(Config{
			AgentID:                      "agent-m5-bench",
			Store:                        store,
			Policy:                       provider,
			MaxSubscriptionsPerPrincipal: 8192,
			MaxSubscriptionsPerEndpoint:  4096,
			MaxSessions:                  8192,
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(svc.Handler())
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		ids := make([]string, 0, n)
		for i := 0; i < n; i++ {
			ids = append(ids, rawInitSubscribe(t, ts, "tok_m5_bench"))
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		runtime.KeepAlive(ids)
		ts.Close()
		svc.Close()
		delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		if delta > 0 {
			return float64(delta) / float64(n), true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, false
}

func TestM5SubscriptionMemoryBudget(t *testing.T) {
	perSub, conclusive := measureSubscriptionMemory(t, 256)
	if !conclusive {
		t.Fatal("inconclusive heap measurement: no positive growth across attempts")
	}
	if perSub >= subscriptionMemoryBudget {
		t.Fatalf("heap growth per subscription = %.0f bytes, want < %d", perSub, subscriptionMemoryBudget)
	}
	t.Logf("heap growth per real subscribed session = %.0f bytes", perSub)
}

func BenchmarkSubscriptionMemory(b *testing.B) {
	const n = 64
	var total float64
	for i := 0; i < b.N; i++ {
		perSub, conclusive := measureSubscriptionMemory(b, n)
		if !conclusive {
			b.Fatal("inconclusive heap measurement: no positive growth across attempts")
		}
		total += perSub * float64(n)
	}
	perSub := total / float64(b.N*n)
	b.ReportMetric(perSub, "bytes/sub")
	if perSub >= subscriptionMemoryBudget {
		b.Fatalf("heap growth per subscription = %.0f bytes, want < %d", perSub, subscriptionMemoryBudget)
	}
}
