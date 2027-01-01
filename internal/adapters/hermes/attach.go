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
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// AttachConfig configures one attach-mode observer.
type AttachConfig struct {
	AgentID        string
	AdapterSocket  string
	RuntimeDir     string
	StateDir       string
	ShimTokenFile  string
	HarnessRef     string
	HarnessImage   string
	IdentitySource string
	ServiceName    string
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
	// SupervisorPollInterval bounds how often an unbound observer scans the
	// native supervisor for the harness identity. Zero defaults to 2s.
	SupervisorPollInterval time.Duration

	// Internal test hooks. testTransport forces a listener transport on any
	// host ("tcp"), testTCPPeerPID injects the TCP owning-pid lookup, and
	// testParentOf injects the parent-pid lookup used for supervisor-bound
	// descendant admission.
	testTransport  string
	testTCPPeerPID func(net.Conn) (int, error)
	testParentOf   func(pid int) (int, error)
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
	if c.SupervisorPollInterval <= 0 {
		c.SupervisorPollInterval = DefaultSupervisorPollInterval
	}
	if err := ValidateSupervisorScope(c.SupervisorScope); err != nil {
		return err
	}
	c.HarnessRef = strings.TrimSpace(c.HarnessRef)
	c.HarnessImage = strings.TrimSpace(c.HarnessImage)
	if c.HarnessRef != "" {
		if runtime.GOOS == "linux" {
			switch c.Supervisor.(type) {
			case *LaunchdSupervisorReader, *WindowsSupervisorReader:
				// Test seams for other platforms keep their literal ref.
			default:
				c.HarnessRef = normalizeSystemdUnitRefIfLinux(runtime.GOOS, c.HarnessRef)
			}
		}
		if err := validateHarnessRef(runtime.GOOS, c.HarnessRef); err != nil {
			return err
		}
	}
	c.IdentitySource = strings.ToLower(strings.TrimSpace(c.IdentitySource))
	switch c.IdentitySource {
	case "", "peer_cred":
	case "token":
		if runtime.GOOS != "windows" && c.testTransport != "tcp" {
			return errors.New("--identity-source token is only supported on Windows")
		}
	default:
		return fmt.Errorf("invalid --identity-source %q (want token)", c.IdentitySource)
	}
	if strings.TrimSpace(c.Corroborate) == "" {
		if strings.TrimSpace(c.HarnessRef) != "" {
			c.Corroborate = defaultCorroborateModeForPlatform(runtime.GOOS)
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
		if runtime.GOOS == "windows" {
			c.Supervisor = &WindowsSupervisorReader{ImageGlob: c.HarnessImage}
		} else {
			c.Supervisor = DefaultSupervisorReader(c.SupervisorScope)
		}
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
	if platformModeChecksEnabled() && info.Mode().Perm() != 0o600 {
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
	if runtime.GOOS == "windows" {
		if err := socketauth.SecurePrivateDir(path); err != nil {
			return err
		}
		return socketauth.VerifyPrivateDir(path)
	}
	return checkOwnerUID(path, info)
}

type attachRuntime struct {
	cfg        *AttachConfig
	sidecar    *Sidecar
	core       *attachCore
	token      string
	ln         net.Listener
	transport  string
	socket     string
	tokenFile  string
	credential *socketauth.ServerCredential
	instance   string
	recordAt   time.Time

	mu     sync.Mutex
	nextID uint64
	conns  map[uint64]net.Conn
	closed bool
	wg     sync.WaitGroup

	pollWake chan struct{}
	// supervisorWake wakes supervisor discovery after an exit or state change.
	supervisorWake chan struct{}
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
	listener, err := startAttachListener(&cfg)
	if err != nil {
		return err
	}
	cleanupListener := func() { listener.close() }

	var sidecar *Sidecar
	var rt *attachRuntime
	cfgCopy := cfg
	cfgCopy.Notify = func() {
		if sidecar != nil {
			sidecar.notify()
		}
		if rt != nil {
			select {
			case rt.pollWake <- struct{}{}:
			default:
			}
			select {
			case rt.supervisorWake <- struct{}{}:
			default:
			}
		}
	}
	core, err := newAttachCore(&cfgCopy, log, state)
	if err != nil {
		cleanupListener()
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

	rt = &attachRuntime{
		cfg:            &cfg,
		sidecar:        sidecar,
		core:           core,
		token:          token,
		ln:             listener.ln,
		transport:      listener.transport,
		socket:         listener.socket,
		tokenFile:      listener.tokenFile,
		credential:     listener.credential,
		instance:       core.instance,
		recordAt:       cfg.Now(),
		conns:          make(map[uint64]net.Conn),
		pollWake:       make(chan struct{}, 1),
		supervisorWake: make(chan struct{}, 1),
	}
	conf := ObserverConf{
		V:               AttachRecordVersion,
		AgentID:         cfg.AgentID,
		ServiceName:     cfg.ServiceName,
		AdapterSocket:   cfg.AdapterSocket,
		RuntimeDir:      cfg.RuntimeDir,
		StateDir:        cfg.StateDir,
		ShimTokenFile:   cfg.ShimTokenFile,
		HarnessRef:      cfg.HarnessRef,
		HarnessImage:    cfg.HarnessImage,
		IdentitySource:  cfg.IdentitySource,
		Corroborate:     cfg.Corroborate,
		SupervisorScope: cfg.SupervisorScope,
	}
	if err := writeObserverConf(cfg.confPath(), conf); err != nil {
		cleanupListener()
		return fmt.Errorf("hermes attach: writing observer configuration: %w", err)
	}
	var rec ObserverRecord
	if listener.transport == "tcp" {
		rec = newObserverRecordTCP(cfg.AgentID, listener.address, listener.tokenFile, core.instance, core.observerStart, cfg.Now())
	} else {
		rec = newObserverRecord(cfg.AgentID, listener.address, core.instance, core.observerStart, cfg.Now())
	}
	if err := writeObserverRecord(cfg.recordPath(), rec); err != nil {
		cleanupListener()
		return fmt.Errorf("hermes attach: writing discovery record: %w", err)
	}

	// Run the initial supervisor discovery pass before serving shim
	// connections. On an observer restart with a surviving supervisor-bound
	// wrapper P, this rebinds P (restoring any persisted accepted descendant)
	// before a reconnecting descendant shim Q is admitted. Q then takes the
	// accepted-descendant path on P instead of binding itself as the reported
	// identity. When no supervisor identity is found, or corroboration is off,
	// acceptLoop still starts afterwards and unbound shim admission works as
	// before.
	if rt.supervisorDiscoveryEnabled() {
		rt.supervisorScanOnce()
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
	supervisorDone := make(chan struct{})
	go func() {
		defer close(supervisorDone)
		rt.supervisorLoop(ctx)
	}()

	<-ctx.Done()
	rt.shutdown()
	close(sidecar.senderStop)
	<-pollDone
	rt.wg.Wait()
	<-endpointDone
	<-supervisorDone
	cleanupListener()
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
		conn, err := rt.ln.Accept()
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
	switch rt.transport {
	case "tcp":
		rt.handleTCPShimConn(conn, id)
	default:
		rt.handleUnixShimConn(conn, id)
	}
}

func (rt *attachRuntime) readShimHello(reader *bufio.Reader, conn net.Conn) (shimHello, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(rt.cfg.ShimHelloTimeout))
	line, err := readShimLine(reader, maxShimEventLineBytes)
	if err != nil {
		return shimHello{}, false
	}
	_ = conn.SetReadDeadline(time.Time{})
	hello, err := parseShimHello(line)
	if err != nil {
		return shimHello{}, false
	}
	return hello, true
}

func (rt *attachRuntime) readShimPrelude(reader *bufio.Reader, conn net.Conn) (shimPrelude, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(rt.cfg.ShimHelloTimeout))
	line, err := readShimLine(reader, maxShimEventLineBytes)
	if err != nil {
		return shimPrelude{}, false
	}
	_ = conn.SetReadDeadline(time.Time{})
	prelude, err := parseShimPrelude(line)
	if err != nil {
		return shimPrelude{}, false
	}
	return prelude, true
}

func (rt *attachRuntime) handleUnixShimConn(conn net.Conn, id uint64) {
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
	hello, ok := rt.readShimHello(reader, conn)
	if !ok {
		return
	}
	reason := validateShimHello(hello, rt.cfg.AgentID, peer.PID, rt.token)
	if reason != "" {
		rt.reject(conn, reason)
		return
	}
	rt.completeShimConnection(conn, reader, id, peer.PID, "peer_cred", startToken, hello)
}

func (rt *attachRuntime) handleTCPShimConn(conn net.Conn, id uint64) {
	if rt.credential != nil {
		if err := rt.credential.AuthenticateConn(conn); err != nil {
			rt.cfg.Logger.Warn("event transport token rejected; closing connection")
			return
		}
	}
	reader := bufio.NewReaderSize(conn, 4096)
	if rt.cfg.IdentitySource == "token" {
		// The TCP shim first sends a preliminary PID line (after the
		// transport token) and then the bracketed shim_hello. Capture T0
		// before any shim_hello bytes are read.
		prelude, ok := rt.readShimPrelude(reader, conn)
		if !ok {
			rt.reject(conn, shimRejectIdentity)
			return
		}
		startToken, ok := rt.core.captureShimIdentity(prelude.PID)
		if !ok {
			rt.reject(conn, shimRejectIdentity)
			return
		}
		hello, ok := rt.readShimHello(reader, conn)
		if !ok {
			return
		}
		// In token mode the shim claims its own pid and must keep it
		// consistent between the preliminary PID line and shim_hello.
		reason := validateShimHello(hello, rt.cfg.AgentID, prelude.PID, rt.token)
		if reason != "" {
			rt.reject(conn, reason)
			return
		}
		rt.completeShimConnection(conn, reader, id, prelude.PID, "token", startToken, hello)
		return
	}
	peerPID, err := rt.tcpPeerPID(conn)
	if err != nil || peerPID <= 0 {
		r := rt.cfg.Logger
		r.Warn("TCP shim peer pid lookup failed; closing connection", "error", err)
		return
	}
	startToken, ok := rt.core.captureShimIdentity(peerPID)
	if !ok {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	prelude, ok := rt.readShimPrelude(reader, conn)
	if !ok {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	if prelude.PID != peerPID {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	hello, ok := rt.readShimHello(reader, conn)
	if !ok {
		return
	}
	reason := validateShimHello(hello, rt.cfg.AgentID, peerPID, rt.token)
	if reason != "" {
		rt.reject(conn, reason)
		return
	}
	rt.completeShimConnection(conn, reader, id, peerPID, "peer_cred", startToken, hello)
}

func (rt *attachRuntime) tcpPeerPID(conn net.Conn) (int, error) {
	if rt.cfg.testTCPPeerPID != nil {
		return rt.cfg.testTCPPeerPID(conn)
	}
	return resolveTCPPeerPID(conn)
}

func (rt *attachRuntime) completeShimConnection(conn net.Conn, reader *bufio.Reader, id uint64, pid int, source, startToken string, hello shimHello) {
	if !rt.core.confirmShimIdentity(pid, startToken) || !connectionStillOpen(conn) {
		rt.reject(conn, shimRejectIdentity)
		return
	}
	now := rt.cfg.Now()
	identity := AttachIdentity{PID: pid, StartToken: startToken, StartedAt: now}
	nonce, err := randomHexBytes(16)
	if err != nil {
		return
	}
	corroborated := false
	if source == "token" {
		// Token-mode identity has no kernel peer pid, so supervisor
		// corroboration is mandatory regardless of --corroborate.
		ok, cerr := rt.cfg.Supervisor.Corroborate(pid, rt.cfg.HarnessRef)
		if cerr != nil {
			rt.cfg.Logger.Warn("supervisor corroboration unreadable", "peer_pid", pid, "harness_ref", rt.cfg.HarnessRef, "error", cerr)
			ok = false
		}
		if !ok {
			rt.cfg.Logger.Warn("token shim identity rejected: not corroborated by supervisor", "peer_pid", pid, "harness_ref", rt.cfg.HarnessRef)
			rt.reject(conn, shimRejectIdentity)
			return
		}
		corroborated = true
	} else {
		switch rt.cfg.Corroborate {
		case CorroborateOff:
			// Skip supervisor lookup entirely.
		case CorroborateRequired, CorroboratePreferred:
			ok, cerr := rt.cfg.Supervisor.Corroborate(pid, rt.cfg.HarnessRef)
			if cerr != nil {
				rt.cfg.Logger.Warn("supervisor corroboration unreadable", "peer_pid", pid, "harness_ref", rt.cfg.HarnessRef, "error", cerr)
				ok = false
			}
			if !ok {
				if rt.cfg.Corroborate == CorroborateRequired {
					rt.cfg.Logger.Warn("shim identity rejected: not corroborated by supervisor", "peer_pid", pid, "harness_ref", rt.cfg.HarnessRef)
					rt.reject(conn, shimRejectIdentity)
					return
				}
				rt.cfg.Logger.Warn("shim identity bound without supervisor corroboration", "peer_pid", pid, "harness_ref", rt.cfg.HarnessRef)
			} else {
				corroborated = true
			}
		}
	}
	outcome, oldID, hadOld := rt.core.admitShimConnectionCorroborated(identity, source, id, nonce, now, corroborated,
		func() { rt.sidecar.attachResetEvents(now, true) },
		func() { rt.sidecar.attachNoteShimConnected() })
	switch outcome {
	case bindConflict:
		rt.core.notifyChange()
		rt.cfg.Logger.Warn("shim identity conflict rejected", "peer_pid", pid, "peer_start_token", startToken)
		rt.reject(conn, shimRejectConflict)
		return
	case bindPersistFailed:
		rt.cfg.Logger.Error("shim binding rejected because observer state could not be persisted", "peer_pid", pid)
		rt.reject(conn, shimRejectIdentity)
		return
	case bindInvalidState:
		rt.cfg.Logger.Error("shim binding rejected because observer state has an invalid persisted started_at", "peer_pid", pid)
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
	type exitKey struct {
		pid   int
		token string
	}
	wake := make(chan struct{}, 1)
	var watchStop chan struct{}
	var watchKey exitKey
	stopWatcher := func() {
		if watchStop != nil {
			close(watchStop)
			watchStop = nil
		}
		watchKey = exitKey{}
	}
	defer stopWatcher()
	reconcileWatcher := func() {
		watcher, ok := rt.cfg.IdentityReader.(ExitWatcher)
		if !ok {
			return
		}
		snap := rt.core.snapshot()
		var key exitKey
		if snap.Bound != nil {
			key = exitKey{pid: snap.Bound.Identity.PID, token: snap.Bound.Identity.StartToken}
		}
		if key == watchKey {
			return
		}
		stopWatcher()
		if key.pid <= 0 {
			return
		}
		watchKey = key
		watchStop = make(chan struct{})
		stop := watchStop
		go func(k exitKey) {
			if watcher.WaitExit(k.pid, k.token, stop) {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}(key)
	}
	pollOnce := func() {
		now := rt.cfg.Now()
		exited, activeID := rt.core.pollExitAndReset(now, func() {
			rt.sidecar.attachResetEvents(now, false)
		}, func() {
			rt.sidecar.attachNoteShimDisconnected()
		})
		if exited && activeID != 0 {
			rt.closeConn(activeID)
		}
		reconcileWatcher()
	}
	reconcileWatcher()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollOnce()
		case <-wake:
			pollOnce()
		case <-rt.pollWake:
			pollOnce()
		}
	}
}
