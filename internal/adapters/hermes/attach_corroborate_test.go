package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseSystemdMainPID(t *testing.T) {
	cases := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"1234\n", 1234, false},
		{"MainPID=4321\n", 4321, false},
		{" 99 ", 99, false},
		{"0\n", 0, true},
		{"", 0, true},
		{"-", 0, true},
		{"not-a-pid\n", 0, true},
		{"1234\n5678\n", 0, true},
		{"1234\nextra\n", 0, true},
		{"MainPID=123\nMainPID=456\n", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseSystemdMainPID(tc.in)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Fatalf("ParseSystemdMainPID(%q) = (%d, %v), want (%d, err=%v)", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestCgroupMatchesUnit(t *testing.T) {
	userCgroup := "0::/user.slice/user-1000.slice/user@1000.service/app.slice/agent-build.service\n"
	if !CgroupMatchesUnit(userCgroup, "agent-build.service") {
		t.Fatal("user unit full name did not match")
	}
	if !CgroupMatchesUnit(userCgroup, "agent-build") {
		t.Fatal("user unit bare name did not match")
	}
	systemCgroup := "0::/system.slice/my-harness.service\n"
	if !CgroupMatchesUnit(systemCgroup, "my-harness.service") {
		t.Fatal("system unit did not match")
	}
	if CgroupMatchesUnit("0::/system.slice/other.service\n", "my-harness.service") {
		t.Fatal("unrelated unit matched")
	}
	if CgroupMatchesUnit("", "my-harness.service") {
		t.Fatal("empty cgroup matched")
	}
	if CgroupMatchesUnit(systemCgroup, "") {
		t.Fatal("empty unit matched")
	}
	if !CgroupMatchesUnitForScope(userCgroup, "agent-build.service", "user", 1000) {
		t.Fatal("user scope own uid cgroup did not match")
	}
	if CgroupMatchesUnitForScope(userCgroup, "agent-build.service", "user", 2000) {
		t.Fatal("user scope wrong uid cgroup matched")
	}
	if CgroupMatchesUnitForScope(userCgroup, "agent-build.service", "system", 1000) {
		t.Fatal("system scope accepted user cgroup")
	}
	if CgroupMatchesUnitForScope(systemCgroup, "my-harness.service", "user", 1000) {
		t.Fatal("user scope accepted system cgroup")
	}
	if !CgroupMatchesUnitForScope(systemCgroup, "my-harness.service", "system", 1000) {
		t.Fatal("system scope system cgroup did not match")
	}
	if CgroupMatchesUnitForScope(systemCgroup, "my-harness.service", "bogus", 1000) {
		t.Fatal("invalid scope matched cgroup")
	}
}

func TestSystemdSupervisorReaderCorroboration(t *testing.T) {
	userCgroup := "0::/user.slice/user-1000.slice/user@1000.service/app.slice/agent-build.service\n"
	cases := []struct {
		name    string
		pid     int
		unit    string
		scope   string
		run     func(name string, args ...string) ([]byte, error)
		read    func(path string) ([]byte, error)
		want    bool
		wantErr bool
	}{
		{
			name: "main pid equals harness pid",
			pid:  4242, unit: "agent-build.service",
			run: func(name string, args ...string) ([]byte, error) {
				if name != "systemctl" || strings.Join(args, " ") != "--user show -p MainPID --value agent-build.service" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte("4242\n"), nil
			},
			read: func(path string) ([]byte, error) { return nil, errors.New("must not read cgroup on main pid match") },
			want: true,
		},
		{
			name: "systemctl unavailable falls back to cgroup",
			pid:  4243, unit: "agent-build",
			run: func(string, ...string) ([]byte, error) { return nil, errors.New("not found") },
			read: func(path string) ([]byte, error) {
				if path != "/proc/4243/cgroup" {
					t.Fatalf("read path = %q", path)
				}
				return []byte("0::/user.slice/user-1000.slice/user@1000.service/app.slice/agent-build.service\n"), nil
			},
			want: true,
		},
		{
			name: "main pid differs but cgroup matches unit",
			pid:  4244, unit: "agent-build.service",
			run: func(string, ...string) ([]byte, error) { return []byte("1000\n"), nil },
			read: func(string) ([]byte, error) {
				return []byte("0::/system.slice/agent-build.service\n"), nil
			},
			want: true,
		},
		{
			name: "unreadable supervisor and cgroup fails closed",
			pid:  4245, unit: "agent-build.service",
			run:     func(string, ...string) ([]byte, error) { return nil, errors.New("exec: systemctl: not found") },
			read:    func(string) ([]byte, error) { return nil, os.ErrPermission },
			want:    false,
			wantErr: true,
		},
		{
			name: "systemctl unavailable and cgroup mismatch fails closed",
			pid:  4246, unit: "agent-build.service",
			run:     func(string, ...string) ([]byte, error) { return nil, errors.New("unavailable") },
			read:    func(string) ([]byte, error) { return []byte("0::/system.slice/other.service\n"), nil },
			want:    false,
			wantErr: true,
		},
		{
			name: "readable cgroup mismatch with main pid mismatch is false",
			pid:  4247, unit: "agent-build.service",
			run:  func(string, ...string) ([]byte, error) { return []byte("1001\n"), nil },
			read: func(string) ([]byte, error) { return []byte("0::/system.slice/other.service\n"), nil },
			want: false,
		},
		{
			name: "scope system uses manager without --user",
			pid:  4248, unit: "agent-build.service", scope: "system",
			run: func(name string, args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "--user" {
					t.Fatalf("system scope used --user: %v", args)
				}
				return []byte("4248\n"), nil
			},
			read: func(string) ([]byte, error) { return nil, errors.New("unused") },
			want: true,
		},
		{
			name: "system scope rejects same-named user unit when main pid differs",
			pid:  4249, unit: "agent-build.service", scope: "system",
			run:  func(string, ...string) ([]byte, error) { return []byte("1000\n"), nil },
			read: func(string) ([]byte, error) { return []byte(userCgroup), nil },
			want: false,
		},
		{
			name: "system scope rejects same-named user unit when manager unreadable",
			pid:  4250, unit: "agent-build.service", scope: "system",
			run:     func(string, ...string) ([]byte, error) { return nil, errors.New("system manager unavailable") },
			read:    func(string) ([]byte, error) { return []byte(userCgroup), nil },
			want:    false,
			wantErr: true,
		},
		{
			name: "user scope rejects same-named system unit",
			pid:  4251, unit: "agent-build.service", scope: "user",
			run:  func(string, ...string) ([]byte, error) { return []byte("1000\n"), nil },
			read: func(string) ([]byte, error) { return []byte("0::/system.slice/agent-build.service\n"), nil },
			want: false,
		},
		{
			name: "user scope rejects different uid user slice",
			pid:  4252, unit: "agent-build.service", scope: "user",
			run: func(string, ...string) ([]byte, error) { return []byte("1000\n"), nil },
			read: func(string) ([]byte, error) {
				return []byte("0::/user.slice/user-2000.slice/user@2000.service/app.slice/agent-build.service\n"), nil
			},
			want: false,
		},
		{
			name: "user scope accepts own uid cgroup fallback",
			pid:  4253, unit: "agent-build", scope: "user",
			run:  func(string, ...string) ([]byte, error) { return nil, errors.New("user manager unavailable") },
			read: func(string) ([]byte, error) { return []byte(userCgroup), nil },
			want: true,
		},
		{
			name: "invalid scope rejected without switching to auto",
			pid:  4254, unit: "agent-build.service", scope: "rotten",
			run: func(string, ...string) ([]byte, error) {
				t.Fatal("invalid scope ran systemctl")
				return nil, nil
			},
			read: func(string) ([]byte, error) {
				t.Fatal("invalid scope read cgroup")
				return nil, nil
			},
			want:    false,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &SystemdSupervisorReader{
				Scope:      tc.scope,
				RunCommand: tc.run,
				ReadFile:   tc.read,
				ProcRoot:   "/proc",
				UID:        1000,
			}
			ok, err := r.Corroborate(tc.pid, tc.unit)
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("Corroborate = (%v, %v), want (%v, err=%v)", ok, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestParseLaunchctlPID(t *testing.T) {
	dict := `{
	"Label" = "svc.observer.agent";
	"LastExitStatus" = 0;
	"PID" = 5150;
	"Program" = "/usr/bin/agentstatus";
};`
	if pid, err := ParseLaunchctlPID(dict); err != nil || pid != 5150 {
		t.Fatalf("dict parse = (%d, %v)", pid, err)
	}
	if pid, err := ParseLaunchctlPID("5151\t0\tsvc.observer.agent\n"); err != nil || pid != 5151 {
		t.Fatalf("tabular parse = (%d, %v)", pid, err)
	}
	for _, bad := range []string{
		`{"Label" = "x";}`,
		"-\t1\tlabel\n",
		"",
		`"PID" = 0;`,
		`"PID" = 123junk;`,
		`Arguments = ( "PID=456" );`,
		`"PID" = 123;` + "\n" + `"PID" = 456;`,
	} {
		if _, err := ParseLaunchctlPID(bad); err == nil {
			t.Fatalf("ParseLaunchctlPID(%q) accepted", bad)
		}
	}
	if pid, err := ParseLaunchctlPIDForLabel("5151\t0\tsvc.observer.agent\n", "svc.observer.agent"); err != nil || pid != 5151 {
		t.Fatalf("matching tabular label = (%d, %v)", pid, err)
	}
	if _, err := ParseLaunchctlPIDForLabel("5151\t0\tother.label\n", "svc.observer.agent"); err == nil {
		t.Fatal("tabular row accepted for wrong label")
	}
	if _, err := ParseLaunchctlPIDForLabel(`{"Label" = "other"; "PID" = 12;}`, "svc.observer.agent"); err == nil {
		t.Fatal("dictionary output accepted for wrong label")
	}
	nestedOnly := `{
	"Label" = "svc.observer.agent";
	"Arguments" = {
		"PID" = 456;
	};
}`
	if _, err := ParseLaunchctlPIDForLabel(nestedOnly, "svc.observer.agent"); err == nil {
		t.Fatal("nested arguments PID accepted without a top-level PID")
	}
	topWithNested := `{
	"Label" = "svc.observer.agent";
	"PID" = 5152;
	"Arguments" = {
		"PID" = 456;
	};
}`
	if pid, err := ParseLaunchctlPIDForLabel(topWithNested, "svc.observer.agent"); err != nil || pid != 5152 {
		t.Fatalf("top-level PID with nested arguments = (%d, %v), want 5152", pid, err)
	}
	printOutput := `gui/501/svc.observer.agent = {
	arguments = {
		"PID" = 456;
	}
	PID = 5153
}`
	if pid, err := ParseLaunchctlPIDForLabel(printOutput, "svc.observer.agent"); err != nil || pid != 5153 {
		t.Fatalf("launchctl print top-level PID = (%d, %v), want 5153", pid, err)
	}
}

func TestIsDescendantWithinHopsAndUnreadable(t *testing.T) {
	parents := map[int]int{10: 5, 5: 3, 3: 2, 2: 1}
	parentOf := func(pid int) (int, error) {
		p, ok := parents[pid]
		if !ok {
			return 0, errors.New("gone")
		}
		return p, nil
	}
	if ok, err := IsDescendantWithin(2, 2, parentOf, 16); err != nil || !ok {
		t.Fatalf("same pid = (%v, %v)", ok, err)
	}
	if ok, err := IsDescendantWithin(10, 2, parentOf, 16); err != nil || !ok {
		t.Fatalf("descendant 3 hops = (%v, %v)", ok, err)
	}
	if ok, err := IsDescendantWithin(10, 2, parentOf, 2); err != nil || ok {
		t.Fatalf("descendant beyond 2 hops = (%v, %v)", ok, err)
	}
	if ok, err := IsDescendantWithin(10, 99, parentOf, 1); err != nil || ok {
		t.Fatalf("non-ancestor = (%v, %v)", ok, err)
	}
	// Exactly 16 hops accepted, 17 rejected.
	chain := map[int]int{}
	for i := 100; i < 117; i++ {
		chain[i] = i - 1
	}
	walk := func(pid int) (int, error) {
		if p, ok := chain[pid]; ok {
			return p, nil
		}
		return 0, errors.New("gone")
	}
	if ok, err := IsDescendantWithin(116, 100, walk, 16); err != nil || !ok {
		t.Fatalf("16 hops = (%v, %v)", ok, err)
	}
	if ok, err := IsDescendantWithin(116, 99, walk, 16); err != nil || ok {
		t.Fatalf("17 hops = (%v, %v), want (false, nil)", ok, err)
	}
	brokenWalk := func(pid int) (int, error) {
		if pid == 116 {
			return 115, nil
		}
		return 0, errors.New("gone")
	}
	if ok, err := IsDescendantWithin(116, 99, brokenWalk, 16); err == nil || ok {
		t.Fatalf("broken parent walk = (%v, %v), want fail-closed error", ok, err)
	}
	// Unreadable parent lookup fails closed.
	badParent := func(int) (int, error) { return 0, os.ErrPermission }
	if ok, err := IsDescendantWithin(50, 1, badParent, 16); err == nil || ok {
		t.Fatalf("unreadable parent = (%v, %v), want error", ok, err)
	}
}

func TestLaunchdSupervisorReader(t *testing.T) {
	readers := func(out string, err error, parents map[int]int) *LaunchdSupervisorReader {
		return &LaunchdSupervisorReader{
			RunCommand: func(name string, args ...string) ([]byte, error) {
				if name != "launchctl" || len(args) != 2 || args[0] != "list" || args[1] != "com.example.harness" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte(out), err
			},
			ParentOf: func(pid int) (int, error) {
				p, ok := parents[pid]
				if !ok {
					return 0, errors.New("no parent")
				}
				return p, nil
			},
		}
	}
	dict := "{\n\"PID\" = 700;\n}\n"
	if ok, err := readers(dict, nil, nil).Corroborate(700, "com.example.harness"); err != nil || !ok {
		t.Fatalf("pid itself = (%v, %v)", ok, err)
	}
	if ok, err := readers(dict, nil, map[int]int{705: 704, 704: 700}).Corroborate(705, "com.example.harness"); err != nil || !ok {
		t.Fatalf("descendant = (%v, %v)", ok, err)
	}
	if ok, err := readers(dict, nil, map[int]int{805: 804, 804: 1}).Corroborate(805, "com.example.harness"); err != nil || ok {
		t.Fatalf("unrelated = (%v, %v)", ok, err)
	}
	if ok, err := readers("", errors.New("launchctl unavailable"), nil).Corroborate(700, "com.example.harness"); err == nil || ok {
		t.Fatalf("unreadable launchctl = (%v, %v), want fail-closed", ok, err)
	}
	if ok, err := readers(`{"Label" = "x";}`, nil, nil).Corroborate(700, "com.example.harness"); err == nil || ok {
		t.Fatalf("no PID = (%v, %v), want fail-closed", ok, err)
	}
	if ok, err := readers("5151\t0\tcom.example.other\n", nil, nil).Corroborate(5151, "com.example.harness"); err == nil || ok {
		t.Fatalf("wrong tabular label = (%v, %v), want fail-closed", ok, err)
	}
	if ok, err := readers(`Arguments = ( "PID=700" );`, nil, nil).Corroborate(700, "com.example.harness"); err == nil || ok {
		t.Fatalf("PID-like argument = (%v, %v), want fail-closed", ok, err)
	}
}

func startCorroborationObserver(t *testing.T, agentID string, mode string, sup SupervisorReader) (ObserverRecord, *attRecordServer) {
	t.Helper()
	ep := startAttEndpoint(t)
	t.Cleanup(ep.close)
	reader := newFakeReader()
	myPID := os.Getpid()
	reader.set(myPID, "tok-test-process", true)
	rec := startTestObserver(t, ep, agentID, reader, func(c *AttachConfig) {
		c.HarnessRef = "agent-build.service"
		c.Corroborate = mode
		c.Supervisor = sup
	})
	return rec, ep
}

func dialCorroborationShim(t *testing.T, rec ObserverRecord, agentID string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	writeShimHello(t, conn, agentID, os.Getpid(), testShimTokenA)
	return conn, bufio.NewReader(conn)
}

func TestAttachCorroborationModes(t *testing.T) {
	t.Run("required rejects uncorroborated identity", func(t *testing.T) {
		var calls int32
		sup := SupervisorReaderFunc(func(pid int, ref string) (bool, error) {
			atomic.AddInt32(&calls, 1)
			if pid != os.Getpid() || ref != "agent-build.service" {
				t.Errorf("corroborate called with (%d, %q)", pid, ref)
			}
			return false, nil
		})
		rec, ep := startCorroborationObserver(t, "agent-corr-req-fail", CorroborateRequired, sup)
		conn, r := dialCorroborationShim(t, rec, "agent-corr-req-fail")
		line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
		if err != nil {
			t.Fatalf("read reject: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
			t.Fatalf("required rejection = %s", line)
		}
		if atomic.LoadInt32(&calls) == 0 {
			t.Fatal("supervisor reader was not consulted")
		}
		time.Sleep(80 * time.Millisecond)
		if len(ep.snapshot()) != 0 {
			t.Fatalf("rejected shim published adapter messages: %+v", ep.snapshot())
		}
	})

	t.Run("required rejects unreadable supervisor state", func(t *testing.T) {
		sup := SupervisorReaderFunc(func(int, string) (bool, error) { return false, errors.New("unreadable") })
		rec, ep := startCorroborationObserver(t, "agent-corr-req-err", CorroborateRequired, sup)
		conn, r := dialCorroborationShim(t, rec, "agent-corr-req-err")
		line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
		if err != nil {
			t.Fatalf("read reject: %v", err)
		}
		var rej map[string]any
		_ = json.Unmarshal([]byte(line), &rej)
		if rej["type"] != "shim_reject" || rej["reason"] != "identity" {
			t.Fatalf("unreadable supervisor rejection = %s", line)
		}
		time.Sleep(50 * time.Millisecond)
		if len(ep.snapshot()) != 0 {
			t.Fatalf("rejected shim published adapter messages: %+v", ep.snapshot())
		}
	})

	t.Run("required accepts corroborated identity and hello says true", func(t *testing.T) {
		sup := SupervisorReaderFunc(func(int, string) (bool, error) { return true, nil })
		rec, ep := startCorroborationObserver(t, "agent-corr-req-ok", CorroborateRequired, sup)
		conn, r := dialCorroborationShim(t, rec, "agent-corr-req-ok")
		line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
		if err != nil || !strings.Contains(line, "shim_welcome") {
			t.Fatalf("welcome = %q err=%v", line, err)
		}
		waitForAtt(t, 3*time.Second, "corroborated hello", func() bool {
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" {
					return m["identity_corroborated"] == true
				}
			}
			return false
		})
	})

	t.Run("preferred binds uncorroborated with false flag", func(t *testing.T) {
		sup := SupervisorReaderFunc(func(int, string) (bool, error) { return false, nil })
		rec, ep := startCorroborationObserver(t, "agent-corr-pref", CorroboratePreferred, sup)
		conn, r := dialCorroborationShim(t, rec, "agent-corr-pref")
		line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
		if err != nil || !strings.Contains(line, "shim_welcome") {
			t.Fatalf("welcome = %q err=%v", line, err)
		}
		waitForAtt(t, 3*time.Second, "preferred hello", func() bool {
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" {
					if m["identity_source"] != "peer_cred" || m["supervision"] != "external" {
						t.Fatalf("preferred hello = %v", m)
					}
					return m["identity_corroborated"] == false
				}
			}
			return false
		})
	})

	t.Run("off skips supervisor lookup", func(t *testing.T) {
		var calls int32
		sup := SupervisorReaderFunc(func(int, string) (bool, error) {
			atomic.AddInt32(&calls, 1)
			return false, errors.New("must not be called")
		})
		rec, ep := startCorroborationObserver(t, "agent-corr-off", CorroborateOff, sup)
		conn, r := dialCorroborationShim(t, rec, "agent-corr-off")
		line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
		if err != nil || !strings.Contains(line, "shim_welcome") {
			t.Fatalf("welcome = %q err=%v", line, err)
		}
		waitForAtt(t, 3*time.Second, "off hello", func() bool {
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" {
					return m["identity_corroborated"] == false
				}
			}
			return false
		})
		if atomic.LoadInt32(&calls) != 0 {
			t.Fatalf("off mode called supervisor %d times", calls)
		}
	})
}

func TestObserverConfReadWriteAndRunAttachWritesIt(t *testing.T) {
	ep := startAttEndpoint(t)
	defer ep.close()
	stateDir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "as-att-conf-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runtimeDir)
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := os.WriteFile(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newFakeReader()
	myPID := os.Getpid()
	reader.set(myPID, "tok-test-process", true)
	sup := SupervisorReaderFunc(func(int, string) (bool, error) { return true, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunAttach(ctx, AttachConfig{
			AgentID:           "agent-conf-run",
			AdapterSocket:     ep.path,
			RuntimeDir:        runtimeDir,
			StateDir:          stateDir,
			ShimTokenFile:     tokenPath,
			HarnessRef:        "agent-build.service",
			Corroborate:       CorroborateRequired,
			Supervisor:        sup,
			IdentityReader:    reader,
			HeartbeatInterval: 40 * time.Millisecond,
			PollInterval:      40 * time.Millisecond,
			ReconnectBase:     30 * time.Millisecond,
			ReconnectMax:      100 * time.Millisecond,
		})
	}()
	confPath := attachConfPath(stateDir, "agent-conf-run")
	waitForAtt(t, 3*time.Second, "observer config", func() bool {
		_, err := os.Lstat(confPath)
		return err == nil
	})
	info, err := os.Lstat(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("observer.conf.json mode = %04o, want 0600", info.Mode().Perm())
	}
	conf, err := ReadObserverConf(confPath)
	if err != nil {
		t.Fatalf("ReadObserverConf: %v", err)
	}
	if conf.AgentID != "agent-conf-run" || conf.HarnessRef != "agent-build.service" ||
		conf.Corroborate != "required" || conf.AdapterSocket != ep.path ||
		conf.RuntimeDir != runtimeDir || conf.ShimTokenFile != tokenPath {
		t.Fatalf("observer conf = %+v", conf)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunAttach: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunAttach did not stop")
	}
}
