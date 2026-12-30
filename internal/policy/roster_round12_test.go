package policy

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

func installRosterFilePoolForTest(t *testing.T, pool *rosterFileReadPool, release func()) {
	t.Helper()
	prev := rosterFilePool
	rosterFilePool = pool
	t.Cleanup(func() {
		if release != nil {
			release()
		}
		waitRosterFileCondition(t, "test roster file pool drain", func() bool {
			return len(pool.slots) == 0
		})
		rosterFilePool = prev
	})
}

func TestRosterFileProbeBoundedCoversFilesystemStages(t *testing.T) {
	for _, stage := range []string{"open", "stat"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "roster.json")
			if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
				t.Fatal(err)
			}
			release := make(chan struct{})
			started := make(chan struct{}, 1)
			var active atomic.Int32
			stall := func() {
				active.Add(1)
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				active.Add(-1)
			}
			ops := rosterFileOps{}
			switch stage {
			case "open":
				ops.open = func(string) (*os.File, error) {
					stall()
					return nil, errors.New("open released")
				}
			case "stat":
				ops.open = openRosterFileNoBlock
				ops.stat = func(f *os.File) (os.FileInfo, error) {
					stall()
					return f.Stat()
				}
			}
			p := newRosterFileReadPool(1, 30*time.Millisecond, ops)
			info, err := p.probe(path)
			if !errors.Is(err, errRosterFileTimeout) {
				t.Fatalf("stalled %s probe error = %v, want timeout", stage, err)
			}
			if info != nil {
				t.Fatalf("stalled %s probe returned file info", stage)
			}
			select {
			case <-started:
			default:
				t.Fatalf("%s probe did not start on a worker", stage)
			}

			// The timed-out probe still owns its slot.
			if _, err := p.probe(path); !errors.Is(err, errRosterFileReadBusy) {
				t.Fatalf("probe while %s slot occupied = %v, want busy", stage, err)
			}

			close(release)
			waitRosterFileCondition(t, "probe slot release after "+stage, func() bool {
				return active.Load() == 0 && len(p.slots) == 0
			})
			info, err = p.probe(path)
			if stage == "open" {
				if err == nil || err.Error() != "open released" {
					t.Fatalf("post-release open probe error = %v, want released error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("post-release %s probe: %v", stage, err)
			}
			if info == nil || info.Size() != int64(len("payload")) {
				t.Fatalf("post-release %s probe info = %v, want size 7", stage, info)
			}
		})
	}
}

func TestRosterProviderMetadataProbeStalledIsBounded(t *testing.T) {
	ctx := context.Background()
	env := newRosterTestEnv(t, nil)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	started := make(chan struct{}, 1)
	var active atomic.Int32
	ops := rosterFileOps{
		open: func(path string) (*os.File, error) {
			active.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			active.Add(-1)
			return openRosterFileNoBlock(path)
		},
		stat:    func(f *os.File) (os.FileInfo, error) { return f.Stat() },
		readAll: io.ReadAll,
	}
	const timeout = 200 * time.Millisecond
	pool := newRosterFileReadPool(1, timeout, ops)
	installRosterFilePoolForTest(t, pool, releaseAll)

	type audienceResult struct {
		aud     string
		elapsed time.Duration
	}
	done := make(chan audienceResult, 1)
	go func() {
		start := time.Now()
		aud := env.provider.ExpectedAudience()
		done <- audienceResult{aud: aud, elapsed: time.Since(start)}
	}()
	select {
	case res := <-done:
		if res.elapsed < timeout {
			t.Fatalf("stalled metadata probe returned after %v, want at least %v", res.elapsed, timeout)
		}
		if res.aud != "" {
			t.Fatalf("audience with stalled metadata probe = %q, want empty", res.aud)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ExpectedAudience blocked on stalled metadata probe")
	}
	select {
	case <-started:
	default:
		t.Fatal("metadata probe did not start on a worker")
	}
	if got := len(pool.slots); got != 1 {
		t.Fatalf("timed-out metadata probe holds %d slots, want 1", got)
	}

	// Saturation fails fast and does not start another worker.
	start := time.Now()
	if aud := env.provider.ExpectedAudience(); aud != "" {
		t.Fatalf("saturated audience = %q, want empty", aud)
	}
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated ExpectedAudience took %v, want fail-fast before %v", elapsed, timeout)
	}
	start = time.Now()
	if err := env.provider.Reload(); roster.ErrorCode(err) != roster.CodeIOError {
		t.Fatalf("saturated Reload error = %v, want io_error", err)
	}
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated Reload took %v, want fail-fast before %v", elapsed, timeout)
	}
	if _, d, err := env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000090",
	}), LevelRuntime); err == nil || d.Level != LevelNone {
		t.Fatalf("authorization with saturated metadata probe: level=%v err=%v, want denial", d.Level, err)
	} else {
		requireAuthCode(t, err, roster.CodeIOError, 401)
	}
	if got := active.Load(); got != 1 {
		t.Fatalf("active stalled probe workers = %d, want 1", got)
	}

	releaseAll()
	waitRosterFileCondition(t, "stalled metadata probe drain", func() bool {
		return active.Load() == 0 && len(pool.slots) == 0
	})
	if aud := env.provider.ExpectedAudience(); aud != rosterTestAud {
		t.Fatalf("recovered audience = %q, want %q", aud, rosterTestAud)
	}
	if _, d, err := env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000093",
	}), LevelRuntime); err != nil || d.Level != LevelRuntime {
		t.Fatalf("authorization after metadata probe recovery: level=%v err=%v", d.Level, err)
	}
}

func TestRosterProviderPersistedHistoryReadsBounded(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{"accepted_state", "fork_state"} {
		t.Run(target, func(t *testing.T) {
			env := newRosterTestEnv(t, nil)
			stalledPath := acceptedStatePath(env.forkPath)
			if target == "fork_state" {
				stalledPath = env.forkPath
			}
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
			started := make(chan struct{}, 1)
			ops := rosterFileOps{
				open: func(path string) (*os.File, error) {
					if path == stalledPath {
						select {
						case started <- struct{}{}:
						default:
						}
						<-release
					}
					return openRosterFileNoBlock(path)
				},
				stat:    func(f *os.File) (os.FileInfo, error) { return f.Stat() },
				readAll: io.ReadAll,
			}
			const timeout = 60 * time.Millisecond
			pool := newRosterFileReadPool(2, timeout, ops)
			installRosterFilePoolForTest(t, pool, releaseAll)

			type providerResult struct {
				p       *RosterProvider
				err     error
				elapsed time.Duration
			}
			done := make(chan providerResult, 1)
			go func() {
				start := time.Now()
				p, err := NewRosterProvider(env.cfg)
				done <- providerResult{p: p, err: err, elapsed: time.Since(start)}
			}()
			select {
			case res := <-done:
				if res.elapsed < timeout {
					t.Fatalf("persisted history read returned after %v, want at least %v", res.elapsed, timeout)
				}
				if res.p == nil {
					t.Fatalf("provider nil after bounded history read failure: %v", res.err)
				}
				select {
				case <-started:
				default:
					t.Fatal("persisted history read did not run on a worker")
				}
				if forked, seq := res.p.verifier.ForkState(); !forked || seq != roster.MaxSequence {
					t.Fatalf("fork state after stalled %s read = (%v, %d), want (true, %d)",
						target, forked, seq, roster.MaxSequence)
				}
				_, err := res.p.Authenticate(ctx, makeSignedRequest(t, signedReqOpts{
					node: "node-b", nonce: "00000000000000000000000000000091",
				}))
				requireAuthCode(t, err, "roster_fork", 401)
			case <-time.After(2 * time.Second):
				t.Fatalf("NewRosterProvider blocked on stalled %s read", target)
			}
			if got := len(pool.slots); got != 1 {
				t.Fatalf("timed-out %s read holds %d slots, want 1", target, got)
			}
			releaseAll()
			waitRosterFileCondition(t, "stalled history read drain", func() bool {
				return len(pool.slots) == 0
			})
		})
	}
}

func TestRosterProviderMetadataAndHistorySaturationFailsFast(t *testing.T) {
	ctx := context.Background()
	env := newRosterTestEnv(t, nil)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	started := make(chan struct{}, rosterFileReadPoolSize)
	var active atomic.Int32
	var openCalls atomic.Int32
	ops := rosterFileOps{
		open: func(path string) (*os.File, error) {
			openCalls.Add(1)
			active.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			active.Add(-1)
			return openRosterFileNoBlock(path)
		},
		stat:    func(f *os.File) (os.FileInfo, error) { return f.Stat() },
		readAll: io.ReadAll,
	}
	const timeout = 250 * time.Millisecond
	pool := newRosterFileReadPool(rosterFileReadPoolSize, timeout, ops)
	installRosterFilePoolForTest(t, pool, releaseAll)

	var wg sync.WaitGroup
	errs := make(chan error, rosterFileReadPoolSize)
	for i := 0; i < rosterFileReadPoolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := pool.probe("stalled")
			errs <- err
		}()
	}
	for i := 0; i < rosterFileReadPoolSize; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled probes did not occupy all pool slots")
		}
	}
	wg.Wait()
	for i := 0; i < rosterFileReadPoolSize; i++ {
		if err := <-errs; !errors.Is(err, errRosterFileTimeout) {
			t.Fatalf("stalled probe %d error = %v, want timeout", i, err)
		}
	}
	if got := len(pool.slots); got != rosterFileReadPoolSize {
		t.Fatalf("occupied slots = %d, want %d", got, rosterFileReadPoolSize)
	}
	baselineOpen := openCalls.Load()

	start := time.Now()
	if aud := env.provider.ExpectedAudience(); aud != "" {
		t.Fatalf("saturated audience = %q, want empty", aud)
	}
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated ExpectedAudience took %v, want fail-fast before %v", elapsed, timeout)
	}

	start = time.Now()
	if err := env.provider.Reload(); roster.ErrorCode(err) != roster.CodeIOError {
		t.Fatalf("saturated Reload error = %v, want io_error", err)
	}
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated Reload took %v, want fail-fast before %v", elapsed, timeout)
	}

	if _, d, err := env.provider.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000094",
	}), LevelRuntime); err == nil || d.Level != LevelNone {
		t.Fatalf("authorization with saturated pool: level=%v err=%v, want denial", d.Level, err)
	} else {
		requireAuthCode(t, err, roster.CodeIOError, 401)
	}

	start = time.Now()
	env.provider.mu.Lock()
	env.provider.loadStateLocked()
	env.provider.mu.Unlock()
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated history read took %v, want fail-fast before %v", elapsed, timeout)
	}
	if forked, seq := env.provider.verifier.ForkState(); !forked || seq != roster.MaxSequence {
		t.Fatalf("fork state after saturated history read = (%v, %d), want (true, %d)",
			forked, seq, roster.MaxSequence)
	}

	start = time.Now()
	created, err := NewRosterProvider(env.cfg)
	if elapsed := time.Since(start); elapsed >= timeout {
		t.Fatalf("saturated provider initialization took %v, want fail-fast before %v", elapsed, timeout)
	}
	if created == nil {
		t.Fatal("saturated provider initialization returned nil provider")
	}
	if roster.ErrorCode(err) != roster.CodeNoAnchor {
		t.Fatalf("saturated provider initialization error = %v, want no_anchor", err)
	}
	_, err = created.Authenticate(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000092",
	}))
	requireAuthCode(t, err, roster.CodeNoAnchor, 401)

	if got := openCalls.Load(); got != baselineOpen {
		t.Fatalf("saturated provider operations started %d extra workers, want 0", got-baselineOpen)
	}
	if got := active.Load(); got != rosterFileReadPoolSize {
		t.Fatalf("active stalled workers = %d, want %d", got, rosterFileReadPoolSize)
	}

	releaseAll()
	waitRosterFileCondition(t, "saturated pool drain", func() bool {
		return active.Load() == 0 && len(pool.slots) == 0
	})
	recovered, err := NewRosterProvider(env.cfg)
	if err != nil {
		t.Fatalf("provider recovery after saturation: %v", err)
	}
	if _, d, err := recovered.VerifyRequest(ctx, makeSignedRequest(t, signedReqOpts{
		node: "node-b", nonce: "00000000000000000000000000000095",
	}), LevelRuntime); err != nil || d.Level != LevelRuntime {
		t.Fatalf("authorization after saturation recovery: level=%v err=%v", d.Level, err)
	}
}
