//go:build darwin

package adapter

import (
	"os"
	"testing"
	"time"
)

var darwinCPUSink uint64

func TestDarwinProcessStartTimePIDReuseDetection(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatalf("ProcessStartTime: %v", err)
	}
	if start == "" {
		t.Fatal("empty start time")
	}
	if !ProcessAlive(pid, start) {
		t.Errorf("current process should match its own start time %q", start)
	}
	if ProcessAlive(pid, start+"999") {
		t.Errorf("fabricated start time must not match PID %d", pid)
	}
	if ProcessAlive(pid, "") {
		t.Errorf("ProcessAlive must fail closed without a recorded start time")
	}
	smp := sampleProcess(pid, start)
	if smp.state != processSampleAlive || smp.start != start {
		t.Fatalf("sample current process = %+v, want alive with start %q", smp, start)
	}
	if smp.rssBytes == 0 {
		t.Errorf("sample current process rss = 0, want positive")
	}
	mismatch := sampleProcess(pid, start+"999")
	if mismatch.state != processSampleGone {
		t.Errorf("start mismatch = %+v, want gone", mismatch)
	}
	absent := sampleProcess(1<<30, start)
	if absent.state != processSampleGone {
		t.Errorf("missing pid = %+v, want confirmed gone", absent)
	}
}

func TestDarwinCPUSampling(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcessStartTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	before := sampleProcess(pid, start)
	if before.state != processSampleAlive {
		t.Fatalf("initial sample = %+v", before)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		until := time.Now().Add(80 * time.Millisecond)
		for time.Now().Before(until) {
			for i := uint64(0); i < 10000; i++ {
				darwinCPUSink += i
			}
		}
		after := sampleProcess(pid, start)
		if after.state != processSampleAlive {
			t.Fatalf("sample while busy = %+v", after)
		}
		if after.cpuTicks > before.cpuTicks {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("CPU time did not advance: before=%d after=%d", before.cpuTicks, after.cpuTicks)
		}
	}
}

func TestParseDarwinCPUTime(t *testing.T) {
	cases := map[string]uint64{
		"0:01":          1000,
		"1:02":          62000,
		"1:02:03":       3723000,
		"0:00.05":       50,
		"1:02.50":       62500,
		"2-03:04:05":    ((2*24+3)*60+4)*60*1000 + 5000,
		"2-03:04:05.25": ((2*24+3)*60+4)*60*1000 + 5250,
	}
	for in, want := range cases {
		got, err := parseDarwinCPUTime(in)
		if err != nil {
			t.Errorf("parseDarwinCPUTime(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseDarwinCPUTime(%q) = %d, want %d", in, got, want)
		}
	}
	for _, bad := range []string{"", "abc", "1", "1:2:3:4", "1:xx"} {
		if _, err := parseDarwinCPUTime(bad); err == nil {
			t.Errorf("parseDarwinCPUTime(%q) should fail", bad)
		}
	}
}
