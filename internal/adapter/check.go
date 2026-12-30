package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// AdapterSocketEnv is the environment variable adapter-check uses to pass the
// temporary endpoint socket path to the adapter command.
const AdapterSocketEnv = "AGENTSTATUS_ADAPTER_SOCKET"

const (
	checkDefaultDuration       = 30 * time.Second
	checkMaxHeartbeatInterval  = endpoint.DefaultStaleAfter / 3
	checkHeartbeatTolerance    = 100 * time.Millisecond
	checkCoalesceMinInterval   = time.Second
	checkCoalesceTolerance     = 100 * time.Millisecond
	checkChildShutdownGrace    = 2 * time.Second
	checkChildKillWait         = time.Second
	checkRejectionWindow       = time.Second
	checkRejectionHotLoopCount = 3
)

// CheckConfig configures one adapter-check run.
type CheckConfig struct {
	Command   []string
	Duration  time.Duration
	Strict    bool
	Reject    []string
	DropAfter int
	// Stdout and Stderr receive the adapter command's output. A nil writer
	// discards that stream.
	Stdout io.Writer
	Stderr io.Writer
}

// CheckResult is the PASS/FAIL result of one contract check.
type CheckResult struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// CheckReport is the complete result of an adapter-check run.
type CheckReport struct {
	Pass       bool          `json:"pass"`
	Strict     bool          `json:"strict"`
	DurationMS int64         `json:"duration_ms"`
	Checks     []CheckResult `json:"checks"`
}

type checkRun struct {
	cfg        CheckConfig
	ingest     *Ingest
	store      *endpoint.Store
	credential *socketauth.ServerCredential

	rejectPaths map[string]bool
	rejectOrder []string

	mu             sync.Mutex
	failures       map[string][]string
	conns          map[uint64]net.Conn
	nextGen        uint64
	activeConn     uint64
	helloSeen      bool
	heartbeatSeen  bool
	activeHelloAt  time.Time
	activeHBAt     time.Time
	activeAlive    bool
	dropCount      int
	dropFired      bool
	reconnectHello bool

	rejectSeen  map[string]map[string]bool
	rejectTimes map[string][]time.Time
}

// RunCheck runs an adapter command against a temporary fake endpoint socket
// and validates its protocol behaviour.
func RunCheck(ctx context.Context, cfg CheckConfig) (report *CheckReport, runErr error) {
	if len(cfg.Command) == 0 || cfg.Command[0] == "" {
		return nil, errors.New("adapter-check: empty adapter command")
	}
	if cfg.Duration <= 0 {
		cfg.Duration = checkDefaultDuration
	}
	if cfg.DropAfter < 0 {
		return nil, errors.New("adapter-check: --drop-after must not be negative")
	}
	rejectPaths := make(map[string]bool, len(cfg.Reject))
	rejectOrder := make([]string, 0, len(cfg.Reject))
	for _, path := range cfg.Reject {
		path = strings.TrimSpace(path)
		if path == "" {
			return nil, errors.New("adapter-check: --reject path must not be empty")
		}
		if !rejectPaths[path] {
			rejectPaths[path] = true
			rejectOrder = append(rejectOrder, path)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	dir, sock, ln, credential, err := listenCheckSocket()
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = ln.Close()
		var cleanupErr error
		if credential != nil {
			cleanupErr = credential.Close()
		}
		if err := os.RemoveAll(dir); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("removing temporary directory: %w", err))
		}
		if cleanupErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("adapter-check: cleanup: %w", cleanupErr))
		}
	}()

	store := endpoint.NewStore(endpoint.Config{
		AgentID:         "adapter-check",
		AdapterTracking: true,
	})
	run := &checkRun{
		cfg:         cfg,
		store:       store,
		ingest:      NewIngest(IngestConfig{Store: store}),
		credential:  credential,
		rejectPaths: rejectPaths,
		rejectOrder: rejectOrder,
		failures:    make(map[string][]string),
		conns:       make(map[uint64]net.Conn),
		rejectSeen:  make(map[string]map[string]bool),
		rejectTimes: make(map[string][]time.Time),
	}

	acceptDone := make(chan struct{})
	var connWG sync.WaitGroup
	go run.acceptLoop(ln, &connWG, acceptDone)

	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Env = append(os.Environ(), AdapterSocketEnv+"="+sock)
	if cfg.Stdout == nil {
		cmd.Stdout = io.Discard
	} else {
		cmd.Stdout = cfg.Stdout
	}
	if cfg.Stderr == nil {
		cmd.Stderr = io.Discard
	} else {
		cmd.Stderr = cfg.Stderr
	}
	cmd.SysProcAttr = configureProcessGroup()
	startAt := time.Now()
	if err := cmd.Start(); err != nil {
		_ = ln.Close()
		<-acceptDone
		return nil, fmt.Errorf("adapter-check: starting %q: %w", cfg.Command[0], err)
	}
	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	timer := time.NewTimer(cfg.Duration)
	defer timer.Stop()
	var waitErr error
	childExited := false
	ctxErr := error(nil)
	endAt := startAt
	select {
	case <-timer.C:
		endAt = time.Now()
	case waitErr = <-exitCh:
		childExited = true
		endAt = time.Now()
	case <-ctx.Done():
		endAt = time.Now()
		ctxErr = ctx.Err()
	}
	if !childExited {
		_ = SignalProcessHandle(cmd.Process, syscall.SIGTERM)
		select {
		case waitErr = <-exitCh:
			childExited = true
		case <-time.After(checkChildShutdownGrace):
			_ = SignalProcessHandle(cmd.Process, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			select {
			case waitErr = <-exitCh:
				childExited = true
			case <-time.After(checkChildKillWait):
			}
		}
	}
	_ = waitErr
	_ = childExited

	_ = ln.Close()
	<-acceptDone
	drainDone := make(chan struct{})
	go func() {
		connWG.Wait()
		close(drainDone)
	}()
	select {
	case <-drainDone:
	case <-time.After(300 * time.Millisecond):
		run.closeConns()
		<-drainDone
	}

	report = run.report(startAt, endAt)
	if ctxErr != nil {
		return report, ctxErr
	}
	return report, nil
}

func listenCheckSocket() (string, string, *net.UnixListener, *socketauth.ServerCredential, error) {
	bases := []string{""}
	if runtime.GOOS == "darwin" {
		bases = []string{"/tmp"}
	} else {
		bases = []string{os.TempDir(), "/tmp"}
	}
	var lastErr error
	for _, base := range bases {
		dir, err := socketauth.MkdirTempPrivate(base, "asck-")
		if err != nil {
			lastErr = err
			continue
		}
		sock := filepath.Join(dir, "a.sock")
		if len(sock) > 103 {
			_ = os.RemoveAll(dir)
			lastErr = fmt.Errorf("temporary socket path %q is too long", sock)
			continue
		}
		var credential *socketauth.ServerCredential
		if socketauth.Enabled() {
			credential, err = socketauth.NewServerCredential(sock)
			if err != nil {
				_ = os.RemoveAll(dir)
				lastErr = err
				continue
			}
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			lastErr = err
			if credential != nil {
				if cerr := credential.Close(); cerr != nil {
					lastErr = errors.Join(err, fmt.Errorf("adapter-check: removing socket credential: %w", cerr))
				}
			}
			_ = os.RemoveAll(dir)
			continue
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			_ = ln.Close()
			lastErr = err
			if credential != nil {
				if cerr := credential.Close(); cerr != nil {
					lastErr = errors.Join(err, fmt.Errorf("adapter-check: removing socket credential: %w", cerr))
				}
			}
			_ = os.RemoveAll(dir)
			continue
		}
		return dir, sock, ln, credential, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no usable temporary directory")
	}
	return "", "", nil, nil, fmt.Errorf("adapter-check: creating temporary socket: %w", lastErr)
}

func (r *checkRun) fail(name, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.failures[name] {
		if existing == detail {
			return
		}
	}
	if len(r.failures[name]) >= 5 {
		return
	}
	r.failures[name] = append(r.failures[name], detail)
}

func (r *checkRun) closeConns() {
	r.mu.Lock()
	conns := make([]net.Conn, 0, len(r.conns))
	for _, conn := range r.conns {
		conns = append(conns, conn)
	}
	r.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (r *checkRun) acceptLoop(ln *net.UnixListener, wg *sync.WaitGroup, done chan struct{}) {
	defer close(done)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		var peer Peer
		if socketauth.Enabled() {
			if err := r.credential.AuthenticateConn(conn); err != nil {
				_ = conn.Close()
				continue
			}
		} else {
			var err error
			peer, err = PeerCredentials(conn)
			if err != nil || !peer.SameUser() {
				_ = conn.Close()
				continue
			}
		}
		r.mu.Lock()
		r.nextGen++
		gen := r.nextGen
		r.conns[gen] = conn
		reconnect := r.dropFired
		r.mu.Unlock()
		peer.Generation = gen
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.handleConn(conn, peer, gen, reconnect)
		}()
	}
}

type checkConn struct {
	gen       uint64
	peer      Peer
	reconnect bool
	helloDone bool
	declared  map[string]bool
	helloAt   time.Time
	lastHB    time.Time
	lastField map[string]time.Time
}

func (r *checkRun) handleConn(conn net.Conn, peer Peer, gen uint64, reconnect bool) {
	cs := &checkConn{
		gen:       gen,
		peer:      peer,
		reconnect: reconnect,
		declared:  make(map[string]bool),
		lastField: make(map[string]time.Time),
	}
	defer func() {
		r.mu.Lock()
		delete(r.conns, gen)
		wasActive := r.activeConn == gen
		if wasActive {
			r.activeConn = 0
			r.activeAlive = false
		}
		r.mu.Unlock()
		_ = conn.Close()
		if wasActive && cs.helloDone {
			r.ingest.OnAdapterDisconnect(peer)
		}
	}()
	reader := bufio.NewReaderSize(conn, 4096)
	writer := bufio.NewWriter(conn)
	writeReply := func(rep Reply) error {
		data, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		if _, err := writer.Write(append(data, '\n')); err != nil {
			return err
		}
		return writer.Flush()
	}
	for {
		line, err := readLineLimited(reader, MaxLineBytes)
		if err != nil {
			if errors.Is(err, ErrLineTooLong) {
				r.fail("schema", "message exceeds line limit")
				if writeReply(Reply{Rejected: []string{"message"}, Reason: "message exceeds line limit"}) != nil {
					return
				}
			}
			break
		}
		if len(line) == 0 {
			continue
		}
		now := time.Now()
		dropNow := r.countForDrop()
		msg, reject := DecodeMessage(line, cs.helloDone, cs.declared)
		if reject != nil {
			r.classifyDecodeReject(cs, reject)
			if writeReply(*reject) != nil {
				break
			}
			if dropNow {
				_ = conn.Close()
				break
			}
			continue
		}
		raw := map[string]json.RawMessage{}
		if err := json.Unmarshal(bytes.TrimSpace(line), &raw); err != nil {
			r.fail("schema", "invalid JSON")
			if writeReply(Reply{Rejected: []string{"message"}, Reason: "invalid JSON"}) != nil {
				break
			}
			if dropNow {
				_ = conn.Close()
				break
			}
			continue
		}
		fields := resolveMessageFields(msg.MessageType(), raw)
		if r.cfg.Strict && msg.MessageType() != "hello" {
			r.checkCoalescing(cs, fields, now)
		}
		if len(r.rejectPaths) > 0 {
			matched := r.matchRejected(msg.MessageType(), raw, fields)
			if len(matched) > 0 {
				paths := make([]string, 0, len(matched))
				for path := range matched {
					paths = append(paths, path)
				}
				sort.Strings(paths)
				r.recordInjectedRejection(matched, now)
				rep := Reply{Rejected: paths, Reason: "injected rejection"}
				if writeReply(rep) != nil {
					break
				}
				if dropNow {
					_ = conn.Close()
					break
				}
				continue
			}
		}
		herr := r.ingestMessage(cs, msg, now)
		if herr != nil {
			var rej *RejectError
			if errors.As(herr, &rej) {
				r.fail("ingestion", fmt.Sprintf("%s: %s (%s)", strings.Join(rej.Rejected, ", "), rej.Reason, msg.MessageType()))
				if writeReply(Reply{Rejected: rej.Rejected, Reason: rej.Reason}) != nil {
					break
				}
			} else {
				r.fail("ingestion", fmt.Sprintf("%s: %v", msg.MessageType(), herr))
				if writeReply(Reply{Reason: herr.Error()}) != nil {
					break
				}
			}
			if dropNow {
				_ = conn.Close()
				break
			}
			continue
		}
		if _, ok := msg.(*Hello); ok {
			hello := msg.(*Hello)
			cs.helloDone = true
			cs.helloAt = now
			cs.lastHB = time.Time{}
			cs.declared = make(map[string]bool, len(hello.Signals))
			for _, sig := range hello.Signals {
				cs.declared[sig] = true
			}
			cs.lastField = make(map[string]time.Time)
			r.markHello(now, cs)
		} else {
			if _, ok := msg.(*Heartbeat); ok {
				r.observeHeartbeat(cs, now)
			}
		}
		if writeReply(Reply{OK: true}) != nil {
			break
		}
		if dropNow {
			_ = conn.Close()
			break
		}
	}
}

func (r *checkRun) countForDrop() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.DropAfter <= 0 || r.dropFired {
		return false
	}
	r.dropCount++
	if r.dropCount >= r.cfg.DropAfter {
		r.dropFired = true
		return true
	}
	return false
}

func (r *checkRun) classifyDecodeReject(cs *checkConn, reject *Reply) {
	reason := reject.Reason
	switch {
	case reason == "hello must be the first message" || reason == "hello already received":
		r.fail("hello_first", reason)
		if cs.reconnect && !cs.helloDone {
			r.fail("reconnect", "reconnected without a fresh hello")
		}
	case reason == "undeclared signal":
		r.fail("declared_signals", fmt.Sprintf("%s rejected: %s", strings.Join(reject.Rejected, ","), reason))
	case reason == "signals are required" || reason == "signals must not be empty" ||
		reason == "too many signals" || reason == "heartbeat signal is required" ||
		reason == "unknown signal" || reason == "duplicate signal" ||
		reason == "signal name length limit":
		r.fail("declared_signals", reason)
	default:
		r.fail("schema", reason)
	}
}

func (r *checkRun) ingestMessage(cs *checkConn, msg Message, at time.Time) error {
	switch m := msg.(type) {
	case *Hello:
		return r.ingest.OnAdapterHello(cs.peer, m, at)
	case *Heartbeat:
		return r.ingest.OnAdapterHeartbeat(cs.peer, m, at)
	case *Progress:
		return r.ingest.OnAdapterProgress(cs.peer, m, at)
	case *Runtime:
		return r.ingest.OnAdapterRuntime(cs.peer, m, at)
	case *Summary:
		return r.ingest.OnAdapterSummary(cs.peer, m, at)
	case *WorkItems:
		return r.ingest.OnAdapterWorkItems(cs.peer, m, at)
	case *Operator:
		return r.ingest.OnAdapterOperator(cs.peer, m, at)
	default:
		return fmt.Errorf("unknown message type %T", msg)
	}
}

func (r *checkRun) markHello(at time.Time, cs *checkConn) {
	var old net.Conn
	r.mu.Lock()
	if r.activeConn != 0 && r.activeConn != cs.gen {
		old = r.conns[r.activeConn]
	}
	r.activeConn = cs.gen
	r.activeAlive = true
	r.activeHelloAt = at
	r.activeHBAt = time.Time{}
	r.helloSeen = true
	if cs.reconnect {
		r.reconnectHello = true
	}
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

func (r *checkRun) observeHeartbeat(cs *checkConn, at time.Time) {
	ref := cs.lastHB
	if ref.IsZero() {
		ref = cs.helloAt
	}
	if !ref.IsZero() {
		gap := at.Sub(ref)
		limit := checkMaxHeartbeatInterval + checkHeartbeatTolerance
		if gap > limit {
			r.fail("heartbeat_interval", fmt.Sprintf(
				"heartbeat gap %s exceeds %s (stale/3 plus %s scheduling tolerance)",
				gap.Round(time.Millisecond), limit, checkHeartbeatTolerance))
		}
	}
	cs.lastHB = at
	r.mu.Lock()
	r.heartbeatSeen = true
	if r.activeConn == cs.gen {
		r.activeHBAt = at
	}
	r.mu.Unlock()
}

type resolvedField struct {
	doc      messageFieldDoc
	wire     string
	value    string
	path     string
	volatile bool
}

func resolveMessageFields(typ string, raw map[string]json.RawMessage) []resolvedField {
	var fields []resolvedField
	keys := make([]string, 0, len(raw))
	for key := range raw {
		if key == "type" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		doc, ok := messageDocFor(typ, key)
		if !ok {
			continue
		}
		path := doc.SnapshotPath
		if path == "" || path == "-" {
			path = typ + "." + doc.Name
		}
		volatile := false
		if doc.SnapshotPath != "" && doc.SnapshotPath != "-" {
			if v, ok := endpoint.FieldVolatility(doc.SnapshotPath); ok {
				volatile = v
			}
		}
		fields = append(fields, resolvedField{
			doc:      doc,
			wire:     key,
			value:    strings.TrimSpace(string(raw[key])),
			path:     path,
			volatile: volatile,
		})
	}
	return fields
}

func (r *checkRun) checkCoalescing(cs *checkConn, fields []resolvedField, now time.Time) {
	seen := make(map[string]bool)
	for _, field := range fields {
		if field.volatile || field.doc.SnapshotPath == "" || field.doc.SnapshotPath == "-" {
			continue
		}
		key := field.doc.SnapshotPath
		if seen[key] {
			continue
		}
		seen[key] = true
		if last, ok := cs.lastField[key]; ok {
			elapsed := now.Sub(last)
			if elapsed < checkCoalesceMinInterval-checkCoalesceTolerance {
				r.fail("coalescing", fmt.Sprintf(
					"%s sent again after %s (minimum interval %s)",
					key, elapsed.Round(time.Millisecond), checkCoalesceMinInterval))
			}
		}
		cs.lastField[key] = now
	}
}

func (r *checkRun) matchRejected(typ string, raw map[string]json.RawMessage, fields []resolvedField) map[string]string {
	matched := make(map[string]string)
	if r.rejectPaths[typ] {
		matched[typ] = strings.TrimSpace(string(rawValue(raw)))
	}
	for _, field := range fields {
		candidates := []string{
			field.doc.SnapshotPath,
			typ + "." + field.doc.Name,
			typ + "." + field.wire,
		}
		for _, candidate := range candidates {
			if candidate == "" || candidate == "-" {
				continue
			}
			if r.rejectPaths[candidate] {
				if _, exists := matched[candidate]; !exists {
					matched[candidate] = field.value
				}
			}
		}
	}
	return matched
}

func rawValue(raw map[string]json.RawMessage) json.RawMessage {
	data, _ := json.Marshal(raw)
	return data
}

func (r *checkRun) recordInjectedRejection(matched map[string]string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for path, value := range matched {
		values := r.rejectSeen[path]
		if values == nil {
			values = make(map[string]bool)
			r.rejectSeen[path] = values
		}
		if values[value] {
			r.addFailureLocked("rejection", fmt.Sprintf("adapter resent the rejected value for %s", path))
		} else {
			values[value] = true
		}
		times := append(r.rejectTimes[path], now)
		cutoff := now.Add(-checkRejectionWindow)
		kept := times[:0]
		for _, t := range times {
			if !t.Before(cutoff) {
				kept = append(kept, t)
			}
		}
		r.rejectTimes[path] = kept
		if len(kept) >= checkRejectionHotLoopCount {
			r.addFailureLocked("rejection", fmt.Sprintf(
				"adapter hot-looped on %s: %d rejections within %s",
				path, len(kept), checkRejectionWindow))
		}
	}
}

func (r *checkRun) report(startAt, endAt time.Time) *CheckReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.helloSeen {
		r.addFailureLocked("hello_first", "no hello received")
	}
	if r.helloSeen && !r.heartbeatSeen {
		r.addFailureLocked("heartbeat_interval", "no heartbeat received")
	}
	if r.helloSeen {
		ref := r.activeHBAt
		if ref.IsZero() {
			ref = r.activeHelloAt
		}
		if !ref.IsZero() {
			gap := endAt.Sub(ref)
			limit := checkMaxHeartbeatInterval + checkHeartbeatTolerance
			if gap > limit {
				r.addFailureLocked("heartbeat_interval", fmt.Sprintf(
					"no heartbeat for %s at end of run (maximum %s)",
					gap.Round(time.Millisecond), limit))
			}
		}
	}
	if r.cfg.DropAfter > 0 {
		if !r.dropFired {
			r.addFailureLocked("reconnect", fmt.Sprintf(
				"adapter sent fewer than %d messages; drop was not triggered", r.cfg.DropAfter))
		} else if !r.reconnectHello {
			r.addFailureLocked("reconnect", "no reconnect with fresh hello after socket drop")
		}
	}
	for _, path := range r.rejectOrder {
		if len(r.rejectSeen[path]) == 0 {
			r.addFailureLocked("rejection", fmt.Sprintf(
				"requested rejection path %s was never exercised", path))
		}
	}
	names := []string{"hello_first", "schema", "ingestion", "declared_signals", "heartbeat_interval"}
	if r.cfg.Strict {
		names = append(names, "coalescing")
	}
	if len(r.rejectPaths) > 0 {
		names = append(names, "rejection")
	}
	if r.cfg.DropAfter > 0 {
		names = append(names, "reconnect")
	}
	report := &CheckReport{
		Pass:       true,
		Strict:     r.cfg.Strict,
		DurationMS: endAt.Sub(startAt).Milliseconds(),
		Checks:     make([]CheckResult, 0, len(names)),
	}
	for _, name := range names {
		fails := r.failures[name]
		res := CheckResult{Name: name, Pass: len(fails) == 0}
		if len(fails) > 0 {
			res.Detail = strings.Join(fails, "; ")
			report.Pass = false
		}
		report.Checks = append(report.Checks, res)
	}
	return report
}

func (r *checkRun) addFailureLocked(name, detail string) {
	for _, existing := range r.failures[name] {
		if existing == detail {
			return
		}
	}
	if len(r.failures[name]) < 5 {
		r.failures[name] = append(r.failures[name], detail)
	}
}
