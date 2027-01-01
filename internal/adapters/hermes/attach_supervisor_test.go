package hermes

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func newSupervisorTestRuntimeDir(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "as-sup-rt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSupervisorOnlyDiscoveryBindsPlatformReaderStubs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix attach endpoint test")
	}
	cases := []struct {
		name  string
		ref   string
		pid   int
		token string
		sup   SupervisorReader
	}{
		{
			name: "linux systemd reader stub", ref: "agent-build.service", pid: 700, token: "tok-700",
			sup: &SystemdSupervisorReader{
				RunCommand: func(name string, args ...string) ([]byte, error) {
					if name != "systemctl" || strings.Join(args, " ") != "--user show -p MainPID --value agent-build.service" {
						t.Fatalf("unexpected systemctl invocation %s %v", name, args)
					}
					return []byte("700\n"), nil
				},
				ReadFile: func(string) ([]byte, error) {
					t.Fatal("supervisor discovery read cgroup for an unambiguous MainPID")
					return nil, nil
				},
			},
		},
		{
			name: "darwin launchd reader stub", ref: "com.example.harness", pid: 701, token: "tok-701",
			sup: &LaunchdSupervisorReader{
				RunCommand: func(name string, args ...string) ([]byte, error) {
					if name != "launchctl" || len(args) != 2 || args[0] != "list" || args[1] != "com.example.harness" {
						t.Fatalf("unexpected launchctl invocation %s %v", name, args)
					}
					return []byte("{\n\"Label\" = \"com.example.harness\";\n\"PID\" = 701;\n}\n"), nil
				},
			},
		},
		{
			name: "windows reader seam", ref: "hermes", pid: 702, token: "tok-702",
			sup: &WindowsSupervisorReader{
				ImageGlob:      `C:\Hermes\python.exe`,
				ListProcesses:  func() ([]int, error) { return []int{10, 702, 20}, nil },
				ProcessSession: func(int) (uint32, error) { return windowsUnknownSessionID, nil },
				ProcessImage: func(pid int) (string, error) {
					switch pid {
					case 702:
						return `c:\hermes\python.exe`, nil
					default:
						return `c:\other\tool.exe`, nil
					}
				},
				CheckUser: func(pid int) error {
					if pid == 10 {
						return errWindowsOtherUser
					}
					return nil
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := startAttEndpoint(t)
			defer ep.close()
			reader := newFakeReader()
			reader.set(tc.pid, tc.token, true)
			agentID := "agent-sup-" + strings.ReplaceAll(tc.name, " ", "-")
			startTestObserver(t, ep, agentID, reader, func(c *AttachConfig) {
				c.HarnessRef = tc.ref
				c.HarnessImage = `C:\Hermes\python.exe`
				c.Corroborate = CorroborateRequired
				c.Supervisor = tc.sup
				c.SupervisorPollInterval = 25 * time.Millisecond
			})
			waitForAtt(t, 3*time.Second, "supervisor-only hello", func() bool {
				for _, m := range ep.snapshot() {
					if m["type"] == "hello" {
						if m["agent_pid"] != float64(tc.pid) || m["identity_source"] != "supervisor" ||
							m["supervision"] != "external" {
							t.Fatalf("hello = %v", m)
						}
						return true
					}
				}
				return false
			})
			waitForAtt(t, 3*time.Second, "liveness_only shim_missing runtime", func() bool {
				for _, m := range ep.snapshot() {
					if m["type"] == "runtime" && m["observation"] == "liveness_only" &&
						m["shim_missing"] == true && m["identity_source"] == "supervisor" {
						return true
					}
				}
				return false
			})
		})
	}
}

func TestSupervisorDiscoveryPersistsStateAndRejectsUnreadableOrUnstable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix attach endpoint test")
	}
	t.Run("persists observer state like any bind", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		reader.set(710, "tok-710", true)
		stateDir := t.TempDir()
		runtimeDir := newSupervisorTestRuntimeDir(t)
		tokenPath := filepath.Join(t.TempDir(), "shim-token")
		if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sup := &SystemdSupervisorReader{RunCommand: func(string, ...string) ([]byte, error) {
			return []byte("710\n"), nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunAttach(ctx, AttachConfig{
				AgentID:                "agent-sup-state",
				AdapterSocket:          ep.path,
				RuntimeDir:             runtimeDir,
				StateDir:               stateDir,
				ShimTokenFile:          tokenPath,
				HarnessRef:             "agent-build.service",
				Corroborate:            CorroborateRequired,
				Supervisor:             sup,
				IdentityReader:         reader,
				HeartbeatInterval:      30 * time.Millisecond,
				PollInterval:           25 * time.Millisecond,
				SupervisorPollInterval: 25 * time.Millisecond,
				ReconnectBase:          20 * time.Millisecond,
				ReconnectMax:           100 * time.Millisecond,
				DialTimeout:            300 * time.Millisecond,
			})
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("RunAttach: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("RunAttach did not stop")
			}
		})
		waitForAtt(t, 3*time.Second, "bound supervisor identity", func() bool {
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" && m["agent_pid"] == float64(710) && m["identity_source"] == "supervisor" {
					return true
				}
			}
			return false
		})
		waitForAtt(t, 3*time.Second, "persisted supervisor identity", func() bool {
			st, err := readObserverState(attachStatePath(stateDir, "agent-sup-state"))
			return err == nil && st.LastIdentity != nil && st.LastIdentity.PID == 710 &&
				st.LastIdentity.StartToken == "tok-710" && st.Generation == 1
		})
	})

	t.Run("unreadable reader fails closed", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		reader.set(711, "tok-711", true)
		stateDir := t.TempDir()
		runtimeDir := newSupervisorTestRuntimeDir(t)
		tokenPath := filepath.Join(t.TempDir(), "shim-token")
		if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sup := &SystemdSupervisorReader{RunCommand: func(string, ...string) ([]byte, error) {
			return nil, errors.New("systemctl unavailable")
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunAttach(ctx, AttachConfig{
				AgentID:                "agent-sup-unreadable",
				AdapterSocket:          ep.path,
				RuntimeDir:             runtimeDir,
				StateDir:               stateDir,
				ShimTokenFile:          tokenPath,
				HarnessRef:             "agent-build.service",
				Corroborate:            CorroborateRequired,
				Supervisor:             sup,
				IdentityReader:         reader,
				PollInterval:           20 * time.Millisecond,
				SupervisorPollInterval: 20 * time.Millisecond,
				ReconnectBase:          20 * time.Millisecond,
				ReconnectMax:           100 * time.Millisecond,
				DialTimeout:            300 * time.Millisecond,
			})
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("RunAttach: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("RunAttach did not stop")
			}
		})
		// Let the observer publish its discovery record before checking it did
		// not bind anything.
		waitForAtt(t, 3*time.Second, "discovery record", func() bool {
			_, err := os.Lstat(attachRecordPath(stateDir, "agent-sup-unreadable"))
			return err == nil
		})
		time.Sleep(120 * time.Millisecond)
		if msgs := ep.snapshot(); len(msgs) != 0 {
			t.Fatalf("unreadable supervisor published messages: %+v", msgs)
		}
		st, err := readObserverState(attachStatePath(stateDir, "agent-sup-unreadable"))
		if err != nil {
			t.Fatal(err)
		}
		if st.Generation != 0 || st.LastIdentity != nil {
			t.Fatalf("unreadable supervisor bound state: %+v", st)
		}
	})

	t.Run("mismatched start tokens fail closed", func(t *testing.T) {
		ep := startAttEndpoint(t)
		defer ep.close()
		reader := newFakeReader()
		reader.script(712, "tok-a", "tok-b")
		stateDir := t.TempDir()
		runtimeDir := newSupervisorTestRuntimeDir(t)
		tokenPath := filepath.Join(t.TempDir(), "shim-token")
		if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sup := &SystemdSupervisorReader{RunCommand: func(string, ...string) ([]byte, error) {
			return []byte("712\n"), nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunAttach(ctx, AttachConfig{
				AgentID:                "agent-sup-token",
				AdapterSocket:          ep.path,
				RuntimeDir:             runtimeDir,
				StateDir:               stateDir,
				ShimTokenFile:          tokenPath,
				HarnessRef:             "agent-build.service",
				Corroborate:            CorroborateRequired,
				Supervisor:             sup,
				IdentityReader:         reader,
				PollInterval:           20 * time.Millisecond,
				SupervisorPollInterval: time.Hour,
				ReconnectBase:          20 * time.Millisecond,
				ReconnectMax:           100 * time.Millisecond,
				DialTimeout:            300 * time.Millisecond,
			})
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("RunAttach: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Errorf("RunAttach did not stop")
			}
		})
		waitForAtt(t, 3*time.Second, "discovery record", func() bool {
			_, err := os.Lstat(attachRecordPath(stateDir, "agent-sup-token"))
			return err == nil
		})
		time.Sleep(120 * time.Millisecond)
		if msgs := ep.snapshot(); len(msgs) != 0 {
			t.Fatalf("token mismatch published messages: %+v", msgs)
		}
		st, err := readObserverState(attachStatePath(stateDir, "agent-sup-token"))
		if err != nil {
			t.Fatal(err)
		}
		if st.Generation != 0 || st.LastIdentity != nil {
			t.Fatalf("token mismatch bound state: %+v", st)
		}
	})
}

func TestSupervisorDiscoveryRestartAndNextLaunch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix attach endpoint test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	stateDir := t.TempDir()
	runtimeDir := newSupervisorTestRuntimeDir(t)
	tokenPath := filepath.Join(t.TempDir(), "shim-token")
	if err := writeFileAtomic(tokenPath, []byte(testShimTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newFakeReader()
	reader.set(810, "tok-810", true)
	reader.set(811, "tok-811", true)
	var mu sync.Mutex
	currentPID := 810
	setPID := func(pid int) {
		mu.Lock()
		currentPID = pid
		mu.Unlock()
	}
	sup := &SystemdSupervisorReader{RunCommand: func(string, ...string) ([]byte, error) {
		mu.Lock()
		pid := currentPID
		mu.Unlock()
		return []byte(strconv.Itoa(pid) + "\n"), nil
	}}
	start := func(agentID string) (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- RunAttach(ctx, AttachConfig{
				AgentID:                agentID,
				AdapterSocket:          ep.path,
				RuntimeDir:             runtimeDir,
				StateDir:               stateDir,
				ShimTokenFile:          tokenPath,
				HarnessRef:             "agent-build.service",
				Corroborate:            CorroborateRequired,
				Supervisor:             sup,
				IdentityReader:         reader,
				HeartbeatInterval:      30 * time.Millisecond,
				PollInterval:           20 * time.Millisecond,
				SupervisorPollInterval: 25 * time.Millisecond,
				ReconnectBase:          20 * time.Millisecond,
				ReconnectMax:           100 * time.Millisecond,
				DialTimeout:            300 * time.Millisecond,
			})
		}()
		return cancel, done
	}
	stop := func(cancel context.CancelFunc, done chan error) {
		t.Helper()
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
	waitHello := func(pid int, minCount int) {
		t.Helper()
		waitForAtt(t, 3*time.Second, "supervisor hello for pid", func() bool {
			count := 0
			for _, m := range ep.snapshot() {
				if m["type"] == "hello" && m["agent_pid"] == float64(pid) && m["identity_source"] == "supervisor" {
					count++
				}
			}
			return count >= minCount
		})
	}

	agentID := "agent-sup-restart"
	cancel1, done1 := start(agentID)
	waitHello(810, 1)
	rec1, err := ReadObserverRecord(attachRecordPath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	stop(cancel1, done1)

	// Observer restart while the same harness stays up binds the same H again
	// with a fresh observer instance.
	cancel2, done2 := start(agentID)
	waitHello(810, 2)
	rec2, err := ReadObserverRecord(attachRecordPath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	if rec2.ObserverInstance == rec1.ObserverInstance {
		t.Fatalf("observer restart reused instance %q", rec2.ObserverInstance)
	}
	st, err := readObserverState(attachStatePath(stateDir, agentID))
	if err != nil {
		t.Fatal(err)
	}
	if st.LastIdentity == nil || st.LastIdentity.PID != 810 || st.LastIdentity.StartToken != "tok-810" {
		t.Fatalf("state after restart = %+v", st)
	}

	// The bound harness exits and the next launch is discovered from the
	// supervisor with a new identity and generation.
	genBefore := st.Generation
	reader.setAlive(810, false)
	setPID(811)
	waitHello(811, 1)
	waitForAtt(t, 3*time.Second, "new state generation", func() bool {
		st, err := readObserverState(attachStatePath(stateDir, agentID))
		return err == nil && st.LastIdentity != nil && st.LastIdentity.PID == 811 &&
			st.LastIdentity.StartToken == "tok-811" && st.Generation > genBefore
	})
	stop(cancel2, done2)
}

func TestSupervisorDiscoveryStopsWhileBoundAndShimUpgradesSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer credential shim test")
	}
	ep := startAttEndpoint(t)
	defer ep.close()
	reader := newFakeReader()
	myPID := os.Getpid()
	reader.set(myPID, "tok-self", true)
	var resolveCalls int32
	sup := &SystemdSupervisorReader{RunCommand: func(string, ...string) ([]byte, error) {
		atomic.AddInt32(&resolveCalls, 1)
		return []byte(strconv.Itoa(myPID) + "\n"), nil
	}}
	agentID := "agent-sup-upgrade"
	rec := startTestObserver(t, ep, agentID, reader, func(c *AttachConfig) {
		c.HarnessRef = "agent-build.service"
		c.Corroborate = CorroborateRequired
		c.Supervisor = sup
		c.SupervisorPollInterval = 20 * time.Millisecond
	})
	waitForAtt(t, 3*time.Second, "supervisor hello", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "hello" && m["agent_pid"] == float64(myPID) && m["identity_source"] == "supervisor" {
				return true
			}
		}
		return false
	})
	callsAfterBind := atomic.LoadInt32(&resolveCalls)
	time.Sleep(150 * time.Millisecond)
	if got := atomic.LoadInt32(&resolveCalls); got != callsAfterBind {
		t.Fatalf("supervisor scan kept calling while bound: calls %d -> %d", callsAfterBind, got)
	}

	conn, err := net.Dial("unix", rec.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	writeShimHello(t, conn, agentID, myPID, testShimTokenA)
	r := bufio.NewReader(conn)
	line, err := readShimLineWithDeadline(t, r, conn, 2*time.Second)
	if err != nil || !strings.Contains(line, "shim_welcome") {
		t.Fatalf("shim welcome = %q err=%v", line, err)
	}
	waitForAtt(t, 3*time.Second, "peer_cred full runtime", func() bool {
		for _, m := range ep.snapshot() {
			if m["type"] == "runtime" && m["identity_source"] == "peer_cred" &&
				m["observation"] == "full" && m["shim_missing"] == false {
				return true
			}
		}
		return false
	})
	hellos := 0
	for _, m := range ep.snapshot() {
		if m["type"] == "hello" {
			hellos++
		}
	}
	if hellos != 1 {
		t.Fatalf("source upgrade sent %d hellos, want 1", hellos)
	}
}

func TestWindowsSupervisorReaderDiscoverySeam(t *testing.T) {
	reader := &WindowsSupervisorReader{
		ImageGlob: `C:\Hermes\*.exe`,
		ListProcesses: func() ([]int, error) {
			return []int{10, 20, 30}, nil
		},
		ProcessSession: func(int) (uint32, error) { return windowsUnknownSessionID, nil },
		ProcessImage: func(pid int) (string, error) {
			switch pid {
			case 10:
				return `C:\Hermes\python.exe`, nil
			case 20:
				return `C:\Other\tool.exe`, nil
			case 30:
				return `C:\Hermes\python.exe`, nil
			default:
				return "", errors.New("gone")
			}
		},
		CheckUser: func(pid int) error {
			if pid == 30 {
				return errWindowsOtherUser
			}
			return nil
		},
	}
	pid, err := reader.ResolveHarnessPID("hermes")
	if err != nil || pid != 10 {
		t.Fatalf("ResolveHarnessPID = (%d, %v), want 10", pid, err)
	}
	reader.CheckUser = func(int) error { return nil }
	if _, err := reader.ResolveHarnessPID("hermes"); err == nil {
		t.Fatal("ambiguous Windows scan accepted")
	}
	reader.ListProcesses = func() ([]int, error) { return nil, errors.New("snapshot failed") }
	if _, err := reader.ResolveHarnessPID("hermes"); err == nil {
		t.Fatal("unreadable Windows scan accepted")
	}
	reader.ListProcesses = func() ([]int, error) { return []int{20}, nil }
	if _, err := reader.ResolveHarnessPID("hermes"); err == nil {
		t.Fatal("Windows scan with no image match accepted")
	}
	reader.ImageGlob = ""
	if _, err := reader.ResolveHarnessPID("hermes"); err == nil {
		t.Fatal("Windows discovery without harness image accepted")
	}
}

func TestSupervisorToTokenSourceUpgrade(t *testing.T) {
	now := time.Unix(13000, 0)
	reader := newFakeReader()
	reader.set(720, "tok-720", true)
	core, _ := newTestCore(t, reader, &now)
	id := AttachIdentity{PID: 720, StartToken: "tok-720", StartedAt: now}
	if out := core.bindSupervisor(id); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	if out := core.admitShimIdentity(id, "token"); out != bindUpgrade {
		t.Fatalf("token source upgrade = %v", out)
	}
	snap := core.snapshot()
	if snap.Bound == nil || snap.Bound.Source != "token" || snap.Generation != 2 {
		t.Fatalf("after token upgrade: %+v", snap)
	}
}

type scriptedSupervisor struct {
	resolve     func(harnessRef string) (int, error)
	corroborate func(pid int, harnessRef string) (bool, error)
}

func (s *scriptedSupervisor) Corroborate(pid int, harnessRef string) (bool, error) {
	if s.corroborate != nil {
		return s.corroborate(pid, harnessRef)
	}
	return true, nil
}

func (s *scriptedSupervisor) ResolveHarnessPID(harnessRef string) (int, error) {
	return s.resolve(harnessRef)
}

func newSupervisorScanRuntime(core *attachCore, now *time.Time, sup *scriptedSupervisor) *attachRuntime {
	return &attachRuntime{
		cfg: &AttachConfig{
			HarnessRef:  "agent-build.service",
			Corroborate: CorroborateRequired,
			Supervisor:  sup,
			Now:         func() time.Time { return *now },
			Logger:      slog.Default(),
		},
		sidecar: &Sidecar{},
		core:    core,
	}
}

func TestSupervisorDiscoveryRejectsChangedCandidateBetweenTokenReads(t *testing.T) {
	cases := []struct {
		name        string
		secondPID   int
		secondErr   error
		expectCalls int32
	}{
		{name: "supervisor moves to another pid", secondPID: 901, expectCalls: 2},
		{name: "supervisor revalidation fails", secondErr: errors.New("unreadable"), expectCalls: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(21000, 0)
			reader := newFakeReader()
			reader.set(900, "tok-900", true)
			reader.set(901, "tok-901", true)
			core, _ := newTestCore(t, reader, &now)
			var calls int32
			sup := &scriptedSupervisor{resolve: func(string) (int, error) {
				n := atomic.AddInt32(&calls, 1)
				if n == 1 {
					return 900, nil
				}
				return tc.secondPID, tc.secondErr
			}}
			rt := newSupervisorScanRuntime(core, &now, sup)
			rt.supervisorScanOnce()
			snap := core.snapshot()
			if snap.Bound != nil || snap.Generation != 0 {
				t.Fatalf("changed supervisor candidate bound: %+v", snap)
			}
			if got := atomic.LoadInt32(&calls); got < tc.expectCalls {
				t.Fatalf("ResolveHarnessPID calls = %d, want at least %d", got, tc.expectCalls)
			}
		})
	}
}

func TestSupervisorScanRejectsStaleGenerationAfterBindAndExit(t *testing.T) {
	now := time.Unix(22000, 0)
	reader := newFakeReader()
	reader.set(910, "tok-910", true)
	reader.set(911, "tok-911", true)
	core, _ := newTestCore(t, reader, &now)
	staleID := AttachIdentity{PID: 910, StartToken: "tok-910", StartedAt: now}
	shimID := AttachIdentity{PID: 911, StartToken: "tok-911", StartedAt: now}
	var calls int32
	sup := &scriptedSupervisor{resolve: func(string) (int, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			// Interleave a shim bind and exit after the scan captured its
			// initial unbound generation and before admission takes the lock.
			if out := core.admitShimIdentity(shimID, "peer_cred"); out != bindNew {
				t.Fatalf("interleaved shim bind = %v", out)
			}
			reader.setAlive(911, false)
			if !core.pollExit(now.Add(time.Second)) {
				t.Fatal("interleaved shim exit was not observed")
			}
		}
		return staleID.PID, nil
	}}
	rt := newSupervisorScanRuntime(core, &now, sup)
	rt.supervisorScanOnce()
	snap := core.snapshot()
	if snap.Bound != nil {
		t.Fatalf("stale scan admitted %+v after generation changed", snap.Bound)
	}
	if snap.Generation != 2 {
		t.Fatalf("generation after stale scan = %d, want 2", snap.Generation)
	}
	notices := core.takeExitNotices()
	if len(notices) != 1 || !notices[0].Identity.sameProcess(shimID) {
		t.Fatalf("exit notices after stale scan = %+v, want shim exit", notices)
	}
}

func TestWindowsSupervisorReaderFailsClosedOnUnreadableCandidate(t *testing.T) {
	reader := &WindowsSupervisorReader{
		ImageGlob:      `C:\Hermes\*.exe`,
		ListProcesses:  func() ([]int, error) { return []int{10, 20}, nil },
		ProcessSession: func(int) (uint32, error) { return windowsUnknownSessionID, nil },
		ProcessImage: func(pid int) (string, error) {
			if pid == 10 {
				return `C:\Hermes\python.exe`, nil
			}
			return "", errors.New("access denied")
		},
		CheckUser: func(int) error { return nil },
	}
	if pid, err := reader.ResolveHarnessPID("hermes"); err == nil || pid != 0 {
		t.Fatalf("unreadable same-user candidate accepted: ResolveHarnessPID = (%d, %v)", pid, err)
	}

	// An unreadable owner on a matching image is also unresolved.
	reader.ProcessImage = func(pid int) (string, error) {
		return `C:\Hermes\python.exe`, nil
	}
	reader.CheckUser = func(pid int) error {
		if pid == 20 {
			return errors.New("cannot read process owner")
		}
		return nil
	}
	if pid, err := reader.ResolveHarnessPID("hermes"); err == nil || pid != 0 {
		t.Fatalf("unreadable owner on matching image accepted: ResolveHarnessPID = (%d, %v)", pid, err)
	}

	// An indeterminate error whose text mentions "other user" is not the
	// dedicated sentinel and must still fail closed.
	reader.CheckUser = func(pid int) error {
		if pid == 20 {
			return errors.New("cannot determine whether process belongs to another user")
		}
		return nil
	}
	if pid, err := reader.ResolveHarnessPID("hermes"); err == nil || pid != 0 {
		t.Fatalf("indeterminate other-user error accepted: ResolveHarnessPID = (%d, %v)", pid, err)
	}

	// A confirmed different-user candidate is an exclusion, not unresolved.
	reader.CheckUser = func(pid int) error {
		if pid == 20 {
			return errors.Join(errWindowsOtherUser, errors.New("SID mismatch"))
		}
		return nil
	}
	if pid, err := reader.ResolveHarnessPID("hermes"); err != nil || pid != 10 {
		t.Fatalf("confirmed other-user exclusion = (%d, %v), want 10", pid, err)
	}

	// A readable non-matching image is excluded even when its owner is unknown.
	reader.ProcessImage = func(pid int) (string, error) {
		if pid == 10 {
			return `C:\Hermes\python.exe`, nil
		}
		return `C:\Other\tool.exe`, nil
	}
	reader.CheckUser = func(pid int) error {
		if pid == 20 {
			return errors.New("cannot read process owner")
		}
		return nil
	}
	if pid, err := reader.ResolveHarnessPID("hermes"); err != nil || pid != 10 {
		t.Fatalf("non-matching image with unknown owner = (%d, %v), want 10", pid, err)
	}
}

func TestWindowsSupervisorReaderSystemProcessExclusions(t *testing.T) {
	t.Run("protected session 0 process skipped", func(t *testing.T) {
		reader := &WindowsSupervisorReader{
			ImageGlob:     `C:\Hermes\*.exe`,
			ListProcesses: func() ([]int, error) { return []int{0, 4, 100, 200}, nil },
			ProcessSession: func(pid int) (uint32, error) {
				switch pid {
				case 4:
					t.Fatal("session lookup called for PID 4 System")
				case 200:
					return 0, nil
				case 100:
					return 1, nil
				default:
					return 0, errors.New("unexpected pid")
				}
				return 0, nil
			},
			CheckUser: func(pid int) error {
				if pid == 200 {
					t.Fatal("owner lookup called for session 0 process")
				}
				return nil
			},
			ProcessImage: func(pid int) (string, error) {
				switch pid {
				case 100:
					return `C:\Hermes\python.exe`, nil
				case 200:
					t.Fatal("image lookup called for session 0 process")
				}
				return "", errors.New("access denied")
			},
		}
		pid, err := reader.ResolveHarnessPID("hermes")
		if err != nil || pid != 100 {
			t.Fatalf("ResolveHarnessPID = (%d, %v), want 100", pid, err)
		}
	})

	t.Run("system account owner excluded", func(t *testing.T) {
		reader := &WindowsSupervisorReader{
			ImageGlob:     `C:\Hermes\*.exe`,
			ListProcesses: func() ([]int, error) { return []int{100, 200}, nil },
			ProcessSession: func(int) (uint32, error) {
				return 1, nil
			},
			CheckUser: func(pid int) error {
				if pid == 200 {
					return errors.Join(errWindowsSystemProcess, errors.New("SID S-1-5-18"))
				}
				return nil
			},
			ProcessImage: func(int) (string, error) {
				return `C:\Hermes\python.exe`, nil
			},
		}
		pid, err := reader.ResolveHarnessPID("hermes")
		if err != nil || pid != 100 {
			t.Fatalf("ResolveHarnessPID = (%d, %v), want 100", pid, err)
		}
	})

	t.Run("indeterminate same-session candidate fails closed", func(t *testing.T) {
		reader := &WindowsSupervisorReader{
			ImageGlob:     `C:\Hermes\*.exe`,
			ListProcesses: func() ([]int, error) { return []int{100, 200}, nil },
			ProcessSession: func(int) (uint32, error) {
				return 1, nil
			},
			CheckUser: func(pid int) error {
				if pid == 200 {
					return errors.New("cannot determine whether process belongs to another user")
				}
				return nil
			},
			ProcessImage: func(int) (string, error) {
				return `C:\Hermes\python.exe`, nil
			},
		}
		if pid, err := reader.ResolveHarnessPID("hermes"); err == nil || pid != 0 {
			t.Fatalf("indeterminate same-session candidate accepted: ResolveHarnessPID = (%d, %v)", pid, err)
		}
	})

	t.Run("unreadable same-session image fails closed", func(t *testing.T) {
		reader := &WindowsSupervisorReader{
			ImageGlob:     `C:\Hermes\*.exe`,
			ListProcesses: func() ([]int, error) { return []int{100, 200}, nil },
			ProcessSession: func(int) (uint32, error) {
				return 1, nil
			},
			CheckUser: func(int) error { return nil },
			ProcessImage: func(pid int) (string, error) {
				if pid == 100 {
					return `C:\Hermes\python.exe`, nil
				}
				return "", errors.New("access denied")
			},
		}
		if pid, err := reader.ResolveHarnessPID("hermes"); err == nil || pid != 0 {
			t.Fatalf("unreadable same-session candidate accepted: ResolveHarnessPID = (%d, %v)", pid, err)
		}
	})
}

type attachCapabilitySink struct {
	mu       sync.Mutex
	hellos   []adapter.Hello
	runtimes []adapter.Runtime
	progress int
}

func (s *attachCapabilitySink) OnAdapterHello(_ adapter.Peer, msg *adapter.Hello, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hellos = append(s.hellos, *msg)
	return nil
}

func (s *attachCapabilitySink) OnAdapterHeartbeat(adapter.Peer, *adapter.Heartbeat, time.Time) error {
	return nil
}

func (s *attachCapabilitySink) OnAdapterProgress(adapter.Peer, *adapter.Progress, time.Time) error {
	s.mu.Lock()
	s.progress++
	s.mu.Unlock()
	return nil
}

func (s *attachCapabilitySink) OnAdapterRuntime(_ adapter.Peer, msg *adapter.Runtime, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runtimes = append(s.runtimes, *msg)
	return nil
}

func (s *attachCapabilitySink) OnAdapterSummary(adapter.Peer, *adapter.Summary, time.Time) error {
	return nil
}

func (s *attachCapabilitySink) OnAdapterWorkItems(adapter.Peer, *adapter.WorkItems, time.Time) error {
	return nil
}

func (s *attachCapabilitySink) OnAdapterOperator(adapter.Peer, *adapter.Operator, time.Time) error {
	return nil
}

func (s *attachCapabilitySink) OnAdapterDisconnect(adapter.Peer) {}

func (s *attachCapabilitySink) helloCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hellos)
}

func (s *attachCapabilitySink) helloSignals() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hellos) == 0 {
		return nil
	}
	return append([]string(nil), s.hellos[0].Signals...)
}

func (s *attachCapabilitySink) hasRuntime(source, observation string, shimMissing bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rt := range s.runtimes {
		if rt.IdentitySource == source && rt.Observation == observation &&
			rt.ShimMissing != nil && *rt.ShimMissing == shimMissing {
			return true
		}
	}
	return false
}

func (s *attachCapabilitySink) progressCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.progress
}

func TestAttachSourceUpgradeDoesNotSendUndeclaredProgress(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix adapter endpoint test")
	}
	dir, err := os.MkdirTemp("/tmp", "as-strict-ep-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "adapter.sock")
	sink := &attachCapabilitySink{}
	srv := adapter.NewServer(sock, sink, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("strict endpoint start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	now := time.Unix(23000, 0)
	r := newFakeReader()
	r.set(920, "tok-920", true)
	core, _ := newTestCore(t, r, &now)
	id := AttachIdentity{PID: 920, StartToken: "tok-920", StartedAt: now}
	if out := core.bindSupervisor(id); out != bindNew {
		t.Fatalf("supervisor bind = %v", out)
	}
	s, stop := startTestAttachSender(t, sock, core, now)
	defer stop()

	waitForAtt(t, 3*time.Second, "supervisor hello", func() bool {
		return sink.helloCount() >= 1
	})
	for _, sig := range sink.helloSignals() {
		if sig == adapter.SignalProgress {
			t.Fatalf("supervisor-only hello advertised progress: %v", sink.helloSignals())
		}
	}
	waitForAtt(t, 3*time.Second, "supervisor liveness_only runtime", func() bool {
		return sink.hasRuntime("supervisor", "liveness_only", true)
	})

	// Same-H shim connection upgrades supervisor to peer_cred in-session.
	if out, _, _ := core.admitShimConnection(id, "peer_cred", 1, "sess-1", now, nil, func() {
		s.attachNoteShimConnected()
	}); out != bindUpgrade {
		t.Fatalf("source upgrade = %v", out)
	}
	core.notifyChange()
	waitForAtt(t, 3*time.Second, "peer_cred full runtime", func() bool {
		return sink.hasRuntime("peer_cred", "full", false)
	})
	// Progress is due (the sender has forceProgress set), but this session's
	// hello never negotiated progress. Give the sender time to attempt it if
	// the upgrade wrongly claimed the capability.
	time.Sleep(150 * time.Millisecond)
	if sink.progressCount() != 0 {
		t.Fatalf("progress delivered without hello negotiation: %d", sink.progressCount())
	}
	if stats := s.StatsSnapshot(); stats.Rejections != 0 {
		t.Fatalf("strict endpoint rejected %d undeclared message(s)", stats.Rejections)
	}
	if sink.helloCount() != 1 {
		t.Fatalf("source upgrade sent %d hellos, want 1", sink.helloCount())
	}
}
