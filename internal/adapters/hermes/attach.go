package hermes

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

// AttachConfig configures one attach-mode observer.
type AttachConfig struct {
	AgentID       string
	AdapterSocket string
	RuntimeDir    string
	StateDir      string
	ShimTokenFile string
	HarnessRef    string
	// Corroborate is required, preferred, or off. Empty defaults to required
	// when HarnessRef is set and off for legacy direct-API callers without a
	// harness ref.
	Corroborate     string
	SupervisorScope string

	Logger *slog.Logger

	// Optional tunables and test injection points.
	IdentityReader      IdentityReader
	Supervisor          SupervisorReader
	PeerCredentials     func(net.Conn) (adapter.Peer, error)
	Now                 func() time.Time
	Notify              func()
	HeartbeatInterval   time.Duration
	PollInterval        time.Duration
	ShimHelloTimeout    time.Duration
	EventsStaleAfter    time.Duration
	ReconnectBase       time.Duration
	ReconnectMax        time.Duration
	DialTimeout         time.Duration
	ProgressMinInterval time.Duration
}

func (c *AttachConfig) normalize() error {
	if strings.TrimSpace(c.AgentID) == "" {
		return errors.New("--agent-id is required")
	}
	if err := validateAttachAgentID(c.AgentID); err != nil {
		return err
	}
	if strings.TrimSpace(c.AdapterSocket) == "" {
		return errors.New("--adapter-socket is required")
	}
	if strings.TrimSpace(c.ShimTokenFile) == "" {
		return errors.New("--shim-token-file is required")
	}
	if c.RuntimeDir == "" {
		c.RuntimeDir = DefaultAttachRuntimeDir()
	}
	if c.StateDir == "" {
		c.StateDir = DefaultAttachStateDir()
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.IdentityReader == nil {
		c.IdentityReader = OSIdentityReader{}
	}
	if c.PeerCredentials == nil {
		c.PeerCredentials = adapter.PeerCredentials
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if c.PollInterval <= 0 {
		c.PollInterval = time.Second
	}
	if c.ShimHelloTimeout <= 0 {
		c.ShimHelloTimeout = 5 * time.Second
	}
	if c.EventsStaleAfter <= 0 {
		c.EventsStaleAfter = 15 * time.Second
	}
	if c.ReconnectBase <= 0 {
		c.ReconnectBase = time.Second
	}
	if c.ReconnectMax <= 0 {
		c.ReconnectMax = 30 * time.Second
	}
	if c.ReconnectMax < c.ReconnectBase {
		c.ReconnectMax = c.ReconnectBase
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.ProgressMinInterval <= 0 {
		c.ProgressMinInterval = ProgressMinInterval
	}
	if err := ValidateSupervisorScope(c.SupervisorScope); err != nil {
		return err
	}
	c.HarnessRef = strings.TrimSpace(c.HarnessRef)
	if c.HarnessRef != "" {
		c.HarnessRef = normalizeSystemdUnitRefIfLinux(runtime.GOOS, c.HarnessRef)
		if err := validateHarnessRef(runtime.GOOS, c.HarnessRef); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.Corroborate) == "" {
		if strings.TrimSpace(c.HarnessRef) != "" {
			c.Corroborate = DefaultCorroborateMode
		} else {
			c.Corroborate = CorroborateOff
		}
	}
	mode, err := ParseCorroborateMode(c.Corroborate)
	if err != nil {
		return err
	}
	c.Corroborate = mode
	if c.Supervisor == nil {
		c.Supervisor = DefaultSupervisorReader(c.SupervisorScope)
	}
	return nil
}

func (c *AttachConfig) confPath() string {
	return attachConfPath(c.StateDir, c.AgentID)
}

func (c *AttachConfig) agentDir() string {
	return attachAgentDir(c.StateDir, c.AgentID)
}

func (c *AttachConfig) recordPath() string {
	return attachRecordPath(c.StateDir, c.AgentID)
}

func (c *AttachConfig) statePath() string {
	return attachStatePath(c.StateDir, c.AgentID)
}

func (c *AttachConfig) lockPath() string {
	return attachLockPath(c.StateDir, c.AgentID)
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func normalizeSystemdUnitRefIfLinux(goos, ref string) string {
	if goos == "linux" {
		return normalizeSystemdUnitRef(ref)
	}
	return ref
}

func validateAttachAgentID(id string) error {
	if id == "" {
		return errors.New("agent id must not be empty")
	}
	if len(id) > 128 {
		return errors.New("agent id must be at most 128 bytes")
	}
	if id == "." || id == ".." {
		return errors.New("agent id must not be . or ..")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("agent id %q contains invalid character %q", id, c)
	}
	return nil
}

func attachSocketLimit() int {
	if runtime.GOOS == "linux" {
		return 107
	}
	return 103
}

func verifyAttachSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a unix socket", path)
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("socket %s has mode %04o, want 0600", path, info.Mode().Perm())
	}
	return checkOwnerUID(path, info)
}

func initObserverState(path string) (ObserverStateFile, error) {
	if _, err := os.Lstat(path); err == nil {
		return readObserverState(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return ObserverStateFile{}, err
	}
	id, err := randomHexBytes(16)
	if err != nil {
		return ObserverStateFile{}, err
	}
	st := ObserverStateFile{ObserverID: id, Generation: 0}
	if err := writeObserverState(path, st); err != nil {
		return ObserverStateFile{}, err
	}
	return st, nil
}

// ensureAttachStateRoot creates or validates the state root itself. Existing
// user state directories may have broader modes; the per-agent directory that
// holds the discovery record and state file is always created 0700.
func ensureAttachStateRoot(path string) error {
	if path == "" {
		return errors.New("empty state directory path")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("state directory %s is not a real directory", path)
	}
	return checkOwnerUID(path, info)
}

type attachRuntime struct {
	cfg      *AttachConfig
	sidecar  *Sidecar
	core     *attachCore
	token    string
	ln       *net.UnixListener
	socket   string
	instance string
	recordAt time.Time

	mu     sync.Mutex
	nextID uint64
	conns  map[uint64]net.Conn
	closed bool
	wg     sync.WaitGroup
}

// RunAttach starts the Unix attach-mode observer and blocks until ctx is
// cancelled. When another observer holds the per-agent lock it logs and
// returns nil so the service supervisor does not count a failure.
func RunAttach(ctx context.Context, cfg AttachConfig) error {
	if err := cfg.normalize(); err != nil {
		return fmt.Errorf("hermes attach: %w", err)
	}
	log := cfg.Logger
	if err := ensureAttachStateRoot(cfg.StateDir); err != nil {
		return fmt.Errorf("hermes attach: state directory: %w", err)
	}
	if err := ensurePrivateDir(cfg.agentDir()); err != nil {
		return fmt.Errorf("hermes attach: agent state directory: %w", err)
	}
	lock, ok, err := acquireObserverLock(cfg.lockPath())
	if err != nil {
		return fmt.Errorf("hermes attach: observer lock: %w", err)
	}
	if !ok {
		log.Info("observer lock is held by another process; exiting", "agent_id", cfg.AgentID)
		return nil
	}
	defer func() { _ = lock.Close() }()
	token, err := readShimTokenFile(cfg.ShimTokenFile)
	if err != nil {
		return fmt.Errorf("hermes attach: shim token file: %w", err)
	}

	state, err := initObserverState(cfg.statePath())
	if err != nil {
		return fmt.Errorf("hermes attach: state file: %w", err)
	}
	if err := ensurePrivateDir(cfg.RuntimeDir); err != nil {
		return fmt.Errorf("hermes attach: runtime directory: %w", err)
	}
	socketPath := AttachEventSocketPath(cfg.RuntimeDir, cfg.AgentID)
	if len(socketPath)+1 > attachSocketLimit() {
		return fmt.Errorf("hermes attach: event socket path %q is too long", socketPath)
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("hermes attach: refusing to replace non-socket %s", socketPath)
		}
		conn, dialErr := net.DialTimeout("unix", socketPath, 150*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return fmt.Errorf("hermes attach: event socket %s is already in use", socketPath)
		}
		if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("hermes attach: removing stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("hermes attach: checking event socket: %w", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return fmt.Errorf("hermes attach: listening on %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("hermes attach: securing event socket: %w", err)
	}
	if err := verifyAttachSocket(socketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("hermes attach: event socket verification: %w", err)
	}

	var sidecar *Sidecar
	cfgCopy := cfg
	cfgCopy.Notify = func() {
		if sidecar != nil {
			sidecar.notify()
		}
	}
	core, err := newAttachCore(&cfgCopy, log, state)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return err
	}
	host, _ := os.Hostname()
	sidecarCfg := Config{
		AgentID:              cfg.AgentID,
		SocketPath:           cfg.AdapterSocket,
		Hostname:             host,
		Logger:               log,
		HeartbeatInterval:    cfg.HeartbeatInterval,
		IdleAfter:            adapter.DefaultIdleAfter,
		ProcessCheckInterval: adapter.DefaultProcessCheckInterval,
		ProgressMinInterval:  cfg.ProgressMinInterval,
		ReconnectBase:        cfg.ReconnectBase,
		ReconnectMax:         cfg.ReconnectMax,
		DialTimeout:          cfg.DialTimeout,
		AdapterVersion:       AdapterVersion,
	}
	sidecar = &Sidecar{
		cfg:        sidecarCfg,
		log:        log,
		activity:   newActivityTracker(cfg.Now()),
		wakeCh:     make(chan struct{}, 1),
		senderStop: make(chan struct{}),
		sessions:   make(map[string]*sessionState),
		rejLog:     make(map[string]time.Time),
		attach:     core,
	}
	sidecar.adapterSocket = cfg.AdapterSocket

	rt := &attachRuntime{
		cfg:      &cfg,
		sidecar:  sidecar,
		core:     core,
		token:    token,
		ln:       ln,
		socket:   socketPath,
		instance: core.instance,
		recordAt: cfg.Now(),
		conns:    make(map[uint64]net.Conn),
	}
	conf := ObserverConf{
		V:               AttachRecordVersion,
		AgentID:         cfg.AgentID,
		AdapterSocket:   cfg.AdapterSocket,
		RuntimeDir:      cfg.RuntimeDir,
		StateDir:        cfg.StateDir,
		ShimTokenFile:   cfg.ShimTokenFile,
		HarnessRef:      cfg.HarnessRef,
		Corroborate:     cfg.Corroborate,
		SupervisorScope: cfg.SupervisorScope,
	}
	if err := writeObserverConf(cfg.confPath(), conf); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("hermes attach: writing observer configuration: %w", err)
	}
	rec := newObserverRecord(cfg.AgentID, socketPath, core.instance, core.observerStart, cfg.Now())
	if err := writeObserverRecord(cfg.recordPath(), rec); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("hermes attach: writing discovery record: %w", err)
	}

	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		rt.acceptLoop()
	}()
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		rt.pollLoop(ctx)
	}()
	endpointDone := make(chan struct{})
	go func() {
		defer close(endpointDone)
		sidecar.attachEndpointLoop()
	}()

	<-ctx.Done()
	rt.shutdown()
	close(sidecar.senderStop)
	<-pollDone
	rt.wg.Wait()
	<-endpointDone
	_ = ln.Close()
	_ = os.Remove(socketPath)
	if cur, err := ReadObserverRecord(cfg.recordPath()); err == nil && cur.ObserverInstance == core.instance {
		_ = os.Remove(cfg.recordPath())
	}
	return nil
}

func (rt *attachRuntime) shutdown() {
	rt.mu.Lock()
	rt.closed = true
	conns := make([]net.Conn, 0, len(rt.conns))
	for _, c := range rt.conns {
		conns = append(conns, c)
	}
	rt.mu.Unlock()
	_ = rt.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (rt *attachRuntime) acceptLoop() {
	for {
		conn, err := rt.ln.AcceptUnix()
		if err != nil {
			return
		}
		rt.mu.Lock()
		if rt.closed {
			rt.mu.Unlock()
			_ = conn.Close()
			return
		}
		rt.nextID++
		id := rt.nextID
		rt.conns[id] = conn
		rt.wg.Add(1)
		rt.mu.Unlock()
		go func() {
			defer rt.wg.Done()
			rt.handleShimConn(conn, id)
		}()
	}
}

func (rt *attachRuntime) closeConn(id uint64) {
	rt.mu.Lock()
	conn := rt.conns[id]
	delete(rt.conns, id)
	rt.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func writeShimLine(conn net.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(data)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (rt *attachRuntime) reject(conn net.Conn, reason string) {
	_ = writeShimLine(conn, shimReject{Type: "shim_reject", V: AttachRecordVersion, Reason: reason})
}

func (rt *attachRuntime) handleShimConn(conn net.Conn, id uint64) {
	defer func() {
		_ = conn.Close()
		rt.mu.Lock()
		delete(rt.conns, id)
		rt.mu.Unlock()
	}()
	peer, err := rt.cfg.PeerCredentials(conn)
	if err != nil || peer.PID <= 0 || !peer.SameUser() {
		return
	}
	// T0 is captured immediately after OS peer credentials and before any
	// shim_hello bytes are trusted, so PID reuse during the handshake cannot
	// escape both identity reads.
	startToken, ok := rt.core.captureShimIdentity(peer.PID)
	if !ok {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	reader := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(rt.cfg.ShimHelloTimeout))
	line, err := readShimLine(reader, maxShimEventLineBytes)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	hello, err := parseShimHello(line)
	if err != nil {
		return
	}
	reason := validateShimHello(hello, rt.cfg.AgentID, peer.PID, rt.token)
	if reason != "" {
		rt.reject(conn, reason)
		return
	}
	if !rt.core.confirmShimIdentity(peer.PID, startToken) || !connectionStillOpen(conn) {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	now := rt.cfg.Now()
	identity := AttachIdentity{PID: peer.PID, StartToken: startToken, StartedAt: now}
	nonce, err := randomHexBytes(16)
	if err != nil {
		return
	}
	corroborated := false
	switch rt.cfg.Corroborate {
	case CorroborateOff:
		// Skip supervisor lookup entirely.
	case CorroborateRequired, CorroboratePreferred:
		ok, cerr := rt.cfg.Supervisor.Corroborate(peer.PID, rt.cfg.HarnessRef)
		if cerr != nil {
			rt.cfg.Logger.Warn("supervisor corroboration unreadable", "peer_pid", peer.PID, "harness_ref", rt.cfg.HarnessRef, "error", cerr)
			ok = false
		}
		if !ok {
			if rt.cfg.Corroborate == CorroborateRequired {
				rt.cfg.Logger.Warn("shim identity rejected: not corroborated by supervisor", "peer_pid", peer.PID, "harness_ref", rt.cfg.HarnessRef)
				rt.reject(conn, shimRejectIdentity)
				return
			}
			rt.cfg.Logger.Warn("shim identity bound without supervisor corroboration", "peer_pid", peer.PID, "harness_ref", rt.cfg.HarnessRef)
		} else {
			corroborated = true
		}
	}
	outcome, oldID, hadOld := rt.core.admitShimConnectionCorroborated(identity, "peer_cred", id, nonce, now, corroborated,
		func() { rt.sidecar.attachResetEvents(now, true) },
		func() { rt.sidecar.attachNoteShimConnected() })
	switch outcome {
	case bindConflict:
		rt.core.notifyChange()
		rt.cfg.Logger.Warn("shim identity conflict rejected", "peer_pid", peer.PID, "peer_start_token", startToken)
		rt.reject(conn, shimRejectConflict)
		return
	case bindPersistFailed:
		rt.cfg.Logger.Error("shim binding rejected because observer state could not be persisted", "peer_pid", peer.PID)
		rt.reject(conn, shimRejectIdentity)
		return
	}
	if hadOld && oldID != id {
		rt.closeConn(oldID)
	}
	rt.core.notifyChange()
	snap := rt.core.snapshot()
	if err := writeShimLine(conn, shimWelcome{
		Type:             "shim_welcome",
		V:                AttachRecordVersion,
		ObserverInstance: snap.Instance,
		Bound:            true,
	}); err != nil {
		rt.core.disconnectShim(id, identity, func() {
			rt.sidecar.attachNoteShimDisconnected()
		})
		return
	}
	for {
		line, err := readShimLine(reader, maxShimEventLineBytes)
		if err != nil {
			break
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if !rt.core.isActiveShim(id) {
			break
		}
		var env struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(line, &env)
		if env.Type == "shim_ping" {
			var ping shimPing
			if err := json.Unmarshal(line, &ping); err == nil && ping.Seq != nil && *ping.Seq >= 0 {
				dropped := ping.Dropped
				if dropped < 0 {
					dropped = 0
				}
				rt.core.noteShimPing(id, *ping.Seq, dropped, rt.cfg.Now())
			}
			continue
		}
		if env.Type == "shim_hello" {
			break
		}
		ev, result := DecodeEventLine(line)
		now := rt.cfg.Now()
		committed := rt.core.commitShimEvent(id, now, result == EventOK, func() {
			rt.sidecar.ingestDecoded(ev, result, now)
		})
		if !committed {
			break
		}
	}
	rt.core.disconnectShim(id, identity, func() {
		rt.sidecar.attachNoteShimDisconnected()
	})
}

func (rt *attachRuntime) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(rt.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := rt.cfg.Now()
			exited, activeID := rt.core.pollExitAndReset(now, func() {
				rt.sidecar.attachResetEvents(now, false)
			}, func() {
				rt.sidecar.attachNoteShimDisconnected()
			})
			if exited && activeID != 0 {
				rt.closeConn(activeID)
			}
		}
	}
}
