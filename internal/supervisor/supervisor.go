package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/serve"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

const (
	StatusStarting = "starting"
	StatusRunning  = "running"
	StatusFailed   = "failed"
	StatusRetired  = "retired"
)

const maxControlLineBytes = 64 * 1024

type agentState struct {
	reg    Registration
	layout serve.Layout

	status  string
	reason  string
	pid     int
	start   string
	cmd     *exec.Cmd
	adopted bool

	failures  []time.Time
	lastSpawn time.Time

	ready     chan struct{}
	readyOnce sync.Once
	readyErr  error

	done   chan struct{}
	cancel context.CancelFunc
}

// pendingRegistration is a recovery waiting for its reserved listen address
// to become available. The reservation holds both the agent ID and listen
// address until recovery succeeds, fails, or is cancelled.
type pendingRegistration struct {
	reg    Registration
	layout serve.Layout
	listen string
}

// registrationLock serializes registration transitions for one agent ID. The
// map entry is reference counted so idle IDs do not accumulate.
type registrationLock struct {
	mu   sync.Mutex
	refs int
}

// Supervisor manages endpoint processes for one host.
type Supervisor struct {
	opts           Options
	logger         *slog.Logger
	now            func() time.Time
	ownershipCheck func(policy.RosterConfig) error

	mu          sync.Mutex
	lifecycleMu sync.Mutex
	regLocksMu  sync.Mutex
	regLocks    map[string]*registrationLock
	agents      map[string]*agentState
	pending     map[string]*pendingRegistration
	ctx         context.Context
	cancel      context.CancelFunc
	ln          *net.UnixListener
	nextPort    int
	indexPath   string
}

// New builds a Supervisor. Run starts it.
func New(opts Options) (*Supervisor, error) {
	opts = defaultOptions(opts)
	if err := validateRosterOptions(opts); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.RuntimeDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(opts.RuntimeDir, 0o700); err != nil {
		return nil, err
	}
	if opts.PortMin != 0 || opts.PortMax != 0 {
		if opts.PortMin <= 0 || opts.PortMax <= 0 || opts.PortMin > opts.PortMax || opts.PortMax > 65535 {
			return nil, fmt.Errorf("invalid port range %d-%d", opts.PortMin, opts.PortMax)
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := &Supervisor{
		opts:           opts,
		logger:         logger,
		now:            now,
		ownershipCheck: policy.CheckRosterAgentOwnership,
		regLocks:       make(map[string]*registrationLock),
		agents:         make(map[string]*agentState),
		pending:        make(map[string]*pendingRegistration),
		nextPort:       opts.PortMin,
		indexPath:      filepath.Join(opts.RuntimeDir, "index.json"),
	}
	return s, nil
}

// acquireRegistrationLock takes the per-agent registration lock for agentID
// and returns its release function. Unrelated agent IDs proceed independently.
func (s *Supervisor) acquireRegistrationLock(agentID string) func() {
	s.regLocksMu.Lock()
	if s.regLocks == nil {
		s.regLocks = make(map[string]*registrationLock)
	}
	lock := s.regLocks[agentID]
	if lock == nil {
		lock = &registrationLock{}
		s.regLocks[agentID] = lock
	}
	lock.refs++
	s.regLocksMu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.regLocksMu.Lock()
		lock.refs--
		if lock.refs == 0 && s.regLocks[agentID] == lock {
			delete(s.regLocks, agentID)
		}
		s.regLocksMu.Unlock()
	}
}

// Options returns the effective options.
func (s *Supervisor) Options() Options { return s.opts }

// Index returns a copy of the current local index mapping agent ids to
// endpoint addresses and status.
func (s *Supervisor) Index() map[string]IndexEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]IndexEntry, len(s.agents))
	for id, st := range s.agents {
		out[id] = s.indexEntryLocked(st)
	}
	return out
}

func (s *Supervisor) indexEntryLocked(st *agentState) IndexEntry {
	addr := ""
	if st.reg.Listen != "" {
		addr = st.reg.Listen
	}
	return IndexEntry{
		AgentID:       st.reg.AgentID,
		Address:       addr,
		Listen:        addr,
		URL:           endpointURL(st.reg, addr),
		AdapterSocket: st.layout.AdapterSocket,
		PID:           st.pid,
		Status:        st.status,
		Reason:        st.reason,
	}
}

func (s *Supervisor) writeIndexLocked() {
	idx := make(map[string]IndexEntry, len(s.agents))
	for id, st := range s.agents {
		idx[id] = s.indexEntryLocked(st)
	}
	if err := writeJSONAtomic(s.indexPath, idx); err != nil {
		s.logger.Warn("writing supervisor index failed", "error", err)
	}
}

func (s *Supervisor) defaultRegistration(reg *Registration) error {
	if err := reg.Policy.Validate(); err != nil {
		return err
	}
	if reg.AgentPID < 0 {
		return fmt.Errorf("agent_pid must not be negative")
	}
	if reg.AgentPID == 0 && strings.TrimSpace(reg.AgentStart) != "" {
		return fmt.Errorf("agent_start requires a positive agent_pid")
	}
	if reg.agentPIDPresent && reg.AgentPID <= 0 {
		return fmt.Errorf("agent_pid must be positive when present")
	}
	if reg.agentStartPresent && strings.TrimSpace(reg.AgentStart) == "" {
		return fmt.Errorf("agent_start must not be empty when present")
	}
	if reg.Harness == "" {
		reg.Harness = "generic-wrapper"
	}
	if reg.Retention <= 0 {
		reg.Retention = s.opts.Retention
	}
	if reg.StaleAfter <= 0 {
		reg.StaleAfter = s.opts.StaleAfter
	}
	if reg.LostAfter <= 0 {
		reg.LostAfter = s.opts.LostAfter
	}
	if reg.HangAfter <= 0 {
		reg.HangAfter = s.opts.HangAfter
	}
	if reg.ToolHangAfter <= 0 {
		reg.ToolHangAfter = s.opts.ToolHangAfter
	}

	policyRoster := reg.Policy != nil && reg.Policy.IsRoster()
	policyToken := reg.Policy != nil && reg.Policy.IsStaticToken()
	explicitToken := strings.TrimSpace(reg.TokenFile) != "" || policyToken
	rosterByReg := policyRoster || reg.flatRosterSet()
	if explicitToken && rosterByReg {
		return fmt.Errorf("registration selects both roster and static-token policy")
	}
	rosterDefaults := rosterOptionsConfigured(s.opts)
	selectedRoster := rosterByReg || (rosterDefaults && !explicitToken)
	if selectedRoster {
		hasPolicyString := func(value string) bool { return strings.TrimSpace(value) != "" }
		policyRosterFile := ""
		policyAnchorFile := ""
		policyNodeID := ""
		policySkew := serve.Duration(0)
		var policyScope, policyRole map[string]int
		policyNonce, policyPerNode, policyBody := 0, 0, 0
		policySuppress := false
		if policyRoster {
			policyRosterFile = reg.Policy.RosterPath()
			if strings.TrimSpace(reg.Policy.AnchorFile) != "" {
				policyAnchorFile = reg.Policy.AnchorFile
			} else {
				policyAnchorFile = reg.Policy.Anchor
			}
			if strings.TrimSpace(reg.Policy.NodeID) != "" {
				policyNodeID = reg.Policy.NodeID
			} else {
				policyNodeID = reg.Policy.Node
			}
			policySkew = reg.Policy.Skew
			policyScope = reg.Policy.ScopeTable
			policyRole = reg.Policy.RoleBaseline
			policyNonce = reg.Policy.NonceCapacity
			policyPerNode = reg.Policy.NoncePerNodeCapacity
			policyBody = reg.Policy.BodyLimit
			policySuppress = reg.Policy.SuppressErrorCodes
		}
		if !hasPolicyString(reg.RosterFile) && !hasPolicyString(policyRosterFile) &&
			strings.TrimSpace(s.opts.RosterFile) != "" {
			reg.RosterFile = s.opts.RosterFile
		}
		if !hasPolicyString(reg.AnchorFile) && !hasPolicyString(policyAnchorFile) &&
			strings.TrimSpace(s.opts.AnchorFile) != "" {
			reg.AnchorFile = s.opts.AnchorFile
		}
		if !hasPolicyString(reg.NodeID) && !hasPolicyString(policyNodeID) &&
			strings.TrimSpace(s.opts.NodeID) != "" {
			reg.NodeID = s.opts.NodeID
		}
		if reg.ScopeTable == nil && policyScope == nil && s.opts.ScopeTable != nil {
			reg.ScopeTable = cloneIntMap(s.opts.ScopeTable)
		}
		if reg.RoleBaseline == nil && policyRole == nil && s.opts.RoleBaseline != nil {
			reg.RoleBaseline = cloneIntMap(s.opts.RoleBaseline)
		}
		if reg.RosterSkew == 0 && policySkew == 0 {
			if s.opts.RosterSkew != 0 {
				reg.RosterSkew = s.opts.RosterSkew
			} else {
				reg.RosterSkew = serve.Duration(60 * time.Second)
			}
		}
		if reg.NonceCapacity == 0 && policyNonce == 0 {
			if s.opts.NonceCapacity != 0 {
				reg.NonceCapacity = s.opts.NonceCapacity
			} else {
				reg.NonceCapacity = 65536
			}
		}
		if reg.NoncePerNodeCapacity == 0 && policyPerNode == 0 {
			if s.opts.NoncePerNodeCapacity != 0 {
				reg.NoncePerNodeCapacity = s.opts.NoncePerNodeCapacity
			} else {
				reg.NoncePerNodeCapacity = 4096
			}
		}
		if reg.RequestBodyLimit == 0 && policyBody == 0 {
			if s.opts.RequestBodyLimit != 0 {
				reg.RequestBodyLimit = s.opts.RequestBodyLimit
			} else {
				reg.RequestBodyLimit = 1 << 20
			}
		}
		if !reg.SuppressErrorCodes && !policySuppress && s.opts.SuppressErrorCodes {
			reg.SuppressErrorCodes = true
		}
		// Copy effective Policy fallbacks into the flat fields so generated
		// config.json and persisted registration.json carry the merged values.
		if policyRoster {
			if strings.TrimSpace(reg.RosterFile) == "" {
				reg.RosterFile = policyRosterFile
			}
			if strings.TrimSpace(reg.AnchorFile) == "" {
				reg.AnchorFile = policyAnchorFile
			}
			if strings.TrimSpace(reg.NodeID) == "" {
				reg.NodeID = policyNodeID
			}
			if reg.ScopeTable == nil && policyScope != nil {
				reg.ScopeTable = cloneIntMap(policyScope)
			}
			if reg.RoleBaseline == nil && policyRole != nil {
				reg.RoleBaseline = cloneIntMap(policyRole)
			}
			if reg.RosterSkew == 0 && policySkew != 0 {
				reg.RosterSkew = policySkew
			}
			if reg.NonceCapacity == 0 && policyNonce != 0 {
				reg.NonceCapacity = policyNonce
			}
			if reg.NoncePerNodeCapacity == 0 && policyPerNode != 0 {
				reg.NoncePerNodeCapacity = policyPerNode
			}
			if reg.RequestBodyLimit == 0 && policyBody != 0 {
				reg.RequestBodyLimit = policyBody
			}
			if policySuppress {
				reg.SuppressErrorCodes = true
			}
		}
	} else if reg.TokenFile == "" && reg.Policy == nil && s.opts.TokenFile != "" {
		reg.TokenFile = s.opts.TokenFile
	}
	if strings.TrimSpace(reg.TLSCertFile) == "" && strings.TrimSpace(s.opts.TLSCertFile) != "" {
		reg.TLSCertFile = s.opts.TLSCertFile
	}
	if strings.TrimSpace(reg.TLSKeyFile) == "" && strings.TrimSpace(s.opts.TLSKeyFile) != "" {
		reg.TLSKeyFile = s.opts.TLSKeyFile
	}
	if err := validateRosterRegistration(*reg); err != nil {
		return err
	}
	if reg.CreatedAt.IsZero() {
		reg.CreatedAt = s.now().UTC()
	}
	return nil
}

func (s *Supervisor) buildServeConfig(reg Registration, layout serve.Layout, addr string) serve.Config {
	return serve.Config{
		AgentID:              reg.AgentID,
		Harness:              reg.Harness,
		Listen:               addr,
		TLSCertFile:          reg.TLSCertFile,
		TLSKeyFile:           reg.TLSKeyFile,
		AllowedHosts:         append([]string(nil), reg.AllowedHosts...),
		AllowedOrigins:       append([]string(nil), reg.AllowedOrigins...),
		TokenFile:            reg.TokenFile,
		Policy:               reg.Policy,
		RosterFile:           reg.RosterFile,
		AnchorFile:           reg.AnchorFile,
		NodeID:               reg.NodeID,
		ScopeTable:           cloneIntMap(reg.ScopeTable),
		RoleBaseline:         cloneIntMap(reg.RoleBaseline),
		RosterSkew:           reg.RosterSkew,
		NonceCapacity:        reg.NonceCapacity,
		NoncePerNodeCapacity: reg.NoncePerNodeCapacity,
		RequestBodyLimit:     reg.RequestBodyLimit,
		SuppressErrorCodes:   reg.SuppressErrorCodes,
		Retention:            reg.Retention,
		StaleAfter:           reg.StaleAfter,
		LostAfter:            reg.LostAfter,
		HangAfter:            reg.HangAfter,
		ToolHangAfter:        reg.ToolHangAfter,
		Subscriptions:        reg.Subscriptions,
		AdapterSocket:        layout.AdapterSocket,
		RuntimeDir:           s.opts.RuntimeDir,
		StateFile:            layout.StateFile,
		PidFile:              layout.PidFile,
		StatusSocket:         layout.StatusSocket,
		AgentPID:             reg.AgentPID,
		AgentStart:           reg.AgentStart,
		ReattachOnGone:       reg.elasticStaticEligible(),
	}
}

func (s *Supervisor) writeAgentFiles(st *agentState) error {
	if err := os.MkdirAll(st.layout.AgentDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(st.layout.AgentDir, 0o700)
	cfg := s.buildServeConfig(st.reg, st.layout, st.reg.Listen)
	if err := writeJSONAtomic(st.layout.ConfigFile, cfg); err != nil {
		return err
	}
	if err := writeJSONAtomic(st.layout.RegistrationFile, st.reg); err != nil {
		return err
	}
	return nil
}

// Run starts the supervisor and blocks until ctx is cancelled. Endpoint
// processes are intentionally left running when the supervisor stops.
func (s *Supervisor) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.ctx = runCtx
	s.cancel = cancel
	s.mu.Unlock()

	if err := os.MkdirAll(s.opts.RuntimeDir, 0o700); err != nil {
		return err
	}
	// Enforce exclusive supervisor ownership before touching the control
	// socket. A second supervisor must fail without disturbing the first.
	lock, err := lockExclusive(filepath.Join(s.opts.RuntimeDir, "supervisor.lock"))
	if err != nil {
		return fmt.Errorf("another supervisor is already running for %s: %w", s.opts.RuntimeDir, err)
	}
	defer lock.Close()
	controlPath := s.opts.ControlSocket
	if err := os.MkdirAll(filepath.Dir(controlPath), 0o700); err != nil {
		return err
	}
	if err := os.Remove(controlPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cleanupCredential := func() error { return nil }
	var credential *socketauth.ServerCredential
	if socketauth.Enabled() {
		credential, err = socketauth.NewServerCredential(controlPath)
		if err != nil {
			return fmt.Errorf("creating control socket credential: %w", err)
		}
		cleanupCredential = func() error { return credential.Close() }
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: controlPath, Net: "unix"})
	if err != nil {
		if cerr := cleanupCredential(); cerr != nil {
			return errors.Join(fmt.Errorf("listening on control socket: %w", err),
				fmt.Errorf("removing control socket credential: %w", cerr))
		}
		return fmt.Errorf("listening on control socket: %w", err)
	}
	if err := os.Chmod(controlPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(controlPath)
		if cerr := cleanupCredential(); cerr != nil {
			return errors.Join(err, fmt.Errorf("removing control socket credential: %w", cerr))
		}
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	if err := s.loadAndAdopt(runCtx); err != nil {
		_ = ln.Close()
		_ = os.Remove(controlPath)
		if cerr := cleanupCredential(); cerr != nil {
			return errors.Join(err, fmt.Errorf("removing control socket credential: %w", cerr))
		}
		return err
	}
	s.mu.Lock()
	s.writeIndexLocked()
	s.mu.Unlock()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		s.acceptLoop(runCtx, ln, credential)
	}()

	<-runCtx.Done()
	_ = ln.Close()
	_ = os.Remove(controlPath)
	<-acceptDone
	if err := cleanupCredential(); err != nil {
		return fmt.Errorf("removing control socket credential: %w", err)
	}
	return nil
}

func (s *Supervisor) launch(ctx context.Context, st *agentState) {
	agentCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	st.cancel = cancel
	s.mu.Unlock()
	go s.manage(agentCtx, st)
}

func (s *Supervisor) newState(reg Registration, layout serve.Layout) *agentState {
	return &agentState{
		reg:    reg,
		layout: layout,
		status: StatusStarting,
		ready:  make(chan struct{}),
		done:   make(chan struct{}),
	}
}

func (s *Supervisor) adoptState(reg Registration, layout serve.Layout, id serve.EndpointIdentity) *agentState {
	st := s.newState(reg, layout)
	st.status = StatusRunning
	st.pid = id.PID
	st.start = id.Start
	st.adopted = true
	return st
}

func (s *Supervisor) registerAdopted(ctx context.Context, st *agentState) {
	_ = ctx
	s.mu.Lock()
	s.agents[st.reg.AgentID] = st
	s.mu.Unlock()
	s.logger.Info("re-adopted running endpoint", "agent_id", st.reg.AgentID, "pid", st.pid)
}

// liveEndpointEligibilityCompatible reports whether a running endpoint's
// persisted configuration matches the registration's desired elastic
// eligibility and configured identity. Incompatible endpoints must be restarted
// with the correct eligibility instead of being adopted live.
func liveEndpointEligibilityCompatible(layout serve.Layout, reg Registration) bool {
	cfg, err := serve.LoadConfig(layout.ConfigFile)
	if err != nil {
		return false
	}
	if cfg.AgentPID != reg.AgentPID || cfg.AgentStart != reg.AgentStart {
		return false
	}
	if cfg.ReattachOnGone && (cfg.AgentPID != 0 || strings.TrimSpace(cfg.AgentStart) != "") {
		return false
	}
	return cfg.ReattachOnGone == reg.elasticStaticEligible()
}

func endpointReadyIdentity(layout serve.Layout, identity serve.EndpointIdentity, agentID, listen string) bool {
	if identity.AgentID != agentID || identity.Address != listen || identity.PID <= 0 || identity.Start == "" {
		return false
	}
	if !adapter.ProcessAlive(identity.PID, identity.Start) {
		return false
	}
	if !fileExists(layout.AdapterSocket) || !fileExists(layout.StatusSocket) {
		return false
	}
	if ownerPID, ok := socketPeerPID(layout.StatusSocket); !ok || ownerPID != identity.PID {
		return false
	}
	conn, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Supervisor) loadAndAdopt(ctx context.Context) error {
	persisted := map[string]Registration{}
	var order []string
	agentsRoot := filepath.Join(s.opts.RuntimeDir, "agents")
	if entries, err := os.ReadDir(agentsRoot); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			dir := filepath.Join(agentsRoot, ent.Name())
			data, err := os.ReadFile(filepath.Join(dir, "registration.json"))
			if err != nil {
				continue
			}
			var reg Registration
			if err := json.Unmarshal(data, &reg); err != nil {
				s.logger.Warn("ignoring invalid persisted registration", "dir", dir, "error", err)
				continue
			}
			if err := serve.ValidateAgentID(reg.AgentID); err != nil {
				continue
			}
			if err := s.defaultRegistration(&reg); err != nil {
				s.logger.Warn("ignoring invalid persisted registration", "agent_id", reg.AgentID, "error", err)
				continue
			}
			persisted[reg.AgentID] = reg
			order = append(order, reg.AgentID)
		}
	}
	static, err := loadStaticRegistrations(s.opts.ConfigDir)
	if err != nil {
		return err
	}
	staticByID := make(map[string]Registration, len(static))
	var staticOrder []string
	for _, reg := range static {
		if err := s.defaultRegistration(&reg); err != nil {
			return fmt.Errorf("static registration %s: %w", reg.AgentID, err)
		}
		staticByID[reg.AgentID] = reg
		staticOrder = append(staticOrder, reg.AgentID)
	}

	var toLaunch []*agentState
	var pending []*pendingRegistration
	seen := map[string]bool{}

	// Helper to process one registration in deterministic order. All map and
	// file operations happen before any management goroutine starts.
	process := func(id string, reg Registration, isStatic bool, hasPersisted bool, oldReg Registration) {
		if seen[id] {
			return
		}
		seen[id] = true
		layout := serve.LayoutFor(s.opts.RuntimeDir, id)
		marker := fileExists(layout.RetentionMarker)
		identity, idErr := serve.ReadIdentityFile(layout)
		identityValid := idErr == nil && identity.AgentID == id &&
			identity.PID > 0 && identity.Start != "" &&
			adapter.ProcessAlive(identity.PID, identity.Start)
		pidf, startf := readPIDFiles(layout.PidFile, layout.PidStartFile)
		pidFileAlive := pidf > 0 && startf != "" && adapter.ProcessAlive(pidf, startf)

		if isStatic {
			reg.staticSource = true
			if reg.Listen == "" {
				if identityValid && identity.Address != "" {
					reg.Listen = identity.Address
				} else if hasPersisted {
					reg.Listen = oldReg.Listen
				}
			}
			// Elastic eligibility comes from the static source, never from a
			// persisted registration.json.
			if err := s.defaultRegistration(&reg); err != nil {
				s.logger.Error("registering static agent failed", "agent_id", id, "error", err)
				return
			}
			if marker {
				if identityValid {
					s.stopVerifiedEndpoint(identity.PID, identity.Start)
				} else if pidFileAlive {
					s.stopVerifiedEndpoint(pidf, startf)
				}
				cleanupEndpointDirForFreshGeneration(layout)
			} else if identityValid {
				oldForCompare := oldReg
				if oldForCompare.Listen == "" {
					oldForCompare.Listen = identity.Address
				}
				configMatches := sameEndpointConfig(oldForCompare, reg)
				identityMatches := identity.Address == reg.Listen &&
					endpointReadyIdentity(layout, identity, id, reg.Listen) &&
					!s.addressReserved(id, reg.Listen)
				if configMatches && identityMatches && liveEndpointEligibilityCompatible(layout, reg) {
					st := s.adoptState(reg, layout, identity)
					s.registerAdopted(ctx, st)
					toLaunch = append(toLaunch, st)
					return
				}
				// Adopted endpoint does not match the current static
				// configuration or identity/address, or its live elastic
				// eligibility differs. Stop it. If only eligibility differs,
				// restart the same generation with the correct eligibility while
				// preserving compatible identity and retention state.
				s.stopVerifiedEndpoint(identity.PID, identity.Start)
				if configMatches && identityMatches {
					if err := cleanupEndpointDirForOrdinaryRecovery(layout); err != nil {
						s.logger.Warn("cleaning stale endpoint files failed", "agent_id", id, "error", err)
					}
				} else {
					cleanupEndpointDirForFreshGeneration(layout)
				}
			} else {
				if pidFileAlive {
					s.stopVerifiedEndpoint(pidf, startf)
				}
				if hasPersisted && sameEndpointConfig(oldReg, reg) {
					// Ordinary recovery of the same generation: keep
					// compatible persisted state, including gone metadata.
					if err := cleanupEndpointDirForOrdinaryRecovery(layout); err != nil {
						s.logger.Warn("cleaning stale endpoint files failed", "agent_id", id, "error", err)
					}
				} else {
					cleanupEndpointDirForFreshGeneration(layout)
				}
			}
			_ = os.Remove(layout.RetentionMarker)
			st, err := s.initFreshState(reg, layout)
			if err != nil {
				if isListenProbeFailure(err) {
					s.logger.Warn("listen address unavailable during recovery; will retry",
						"agent_id", id, "listen", reg.Listen, "error", err)
					pending = append(pending, s.reservePending(reg, layout, err))
					return
				}
				s.logger.Error("registering static agent failed", "agent_id", id, "error", err)
				return
			}
			toLaunch = append(toLaunch, st)
			return
		}

		// Persisted dynamic registration.
		if marker {
			if identityValid {
				s.stopVerifiedEndpoint(identity.PID, identity.Start)
			} else if pidFileAlive {
				s.stopVerifiedEndpoint(pidf, startf)
			}
			s.removeAgentDirPreservingRosterHistory(id, layout)
			return
		}
		if identityValid && identity.Address == reg.Listen &&
			endpointReadyIdentity(layout, identity, id, reg.Listen) && !s.addressReserved(id, reg.Listen) &&
			liveEndpointEligibilityCompatible(layout, reg) {
			st := s.adoptState(reg, layout, identity)
			s.registerAdopted(ctx, st)
			toLaunch = append(toLaunch, st)
			return
		}
		if identityValid {
			s.stopVerifiedEndpoint(identity.PID, identity.Start)
		} else if pidFileAlive {
			s.stopVerifiedEndpoint(pidf, startf)
		}
		// Ordinary recovery of a persisted registration keeps compatible
		// persisted endpoint state; only stale runtime files are removed.
		if err := cleanupEndpointDirForOrdinaryRecovery(layout); err != nil {
			s.logger.Warn("cleaning stale endpoint files failed", "agent_id", id, "error", err)
		}
		_ = os.Remove(layout.RetentionMarker)
		st, err := s.initFreshState(reg, layout)
		if err != nil {
			if isListenProbeFailure(err) {
				s.logger.Warn("listen address unavailable during recovery; will retry",
					"agent_id", id, "listen", reg.Listen, "error", err)
				pending = append(pending, s.reservePending(reg, layout, err))
				return
			}
			s.logger.Error("restarting persisted agent failed", "agent_id", id, "error", err)
			return
		}
		toLaunch = append(toLaunch, st)
	}

	for _, id := range order {
		if staticReg, isStatic := staticByID[id]; isStatic {
			process(id, staticReg, true, true, persisted[id])
		} else {
			// A persisted-only record no longer has static-source membership:
			// treat it as dynamic/pinned and never elastic.
			reg := persisted[id]
			reg.Dynamic = true
			reg.staticSource = false
			process(id, reg, false, true, Registration{})
		}
	}
	for _, id := range staticOrder {
		if seen[id] {
			continue
		}
		process(id, staticByID[id], true, false, Registration{})
	}

	// Start management goroutines only after every map/file mutation is done.
	for _, st := range toLaunch {
		s.launch(ctx, st)
	}
	for _, p := range pending {
		go s.recoverPendingRegistration(ctx, p)
	}
	return nil
}

// recoverPendingRegistration retries a registration whose explicit persisted
// listen address was transiently unavailable during recovery. It keeps the
// same listen address and never allocates an alternate port.
func (s *Supervisor) recoverPendingRegistration(ctx context.Context, p *pendingRegistration) {
	defer s.releasePendingRegistration(p)
	reg, layout := p.reg, p.layout
	backoff := s.opts.BackoffBase
	for {
		if !sleepContext(ctx, backoff) {
			return
		}
		st, err := s.initFreshState(reg, layout)
		if err == nil {
			s.launch(ctx, st)
			return
		}
		if !isListenProbeFailure(err) {
			s.logger.Error("registering recovered agent failed", "agent_id", reg.AgentID, "error", err)
			return
		}
		s.logger.Warn("listen address still unavailable during recovery; retrying",
			"agent_id", reg.AgentID, "listen", reg.Listen, "error", err)
		backoff = nextBackoff(backoff, s.opts.BackoffMax)
	}
}

func (s *Supervisor) reservePending(reg Registration, layout serve.Layout, probeErr error) *pendingRegistration {
	listen := strings.TrimSpace(reg.Listen)
	var probe *listenProbeError
	if errors.As(probeErr, &probe) && probe.address != "" {
		listen = probe.address
	}
	p := &pendingRegistration{reg: reg, layout: layout, listen: listen}
	s.mu.Lock()
	if s.pending == nil {
		s.pending = make(map[string]*pendingRegistration)
	}
	s.pending[reg.AgentID] = p
	s.mu.Unlock()
	return p
}

func (s *Supervisor) releasePendingRegistration(p *pendingRegistration) {
	if p == nil {
		return
	}
	s.mu.Lock()
	if cur := s.pending[p.reg.AgentID]; cur == p {
		delete(s.pending, p.reg.AgentID)
	}
	s.mu.Unlock()
}

// pendingReservationConflict reports whether a registration conflicts with a
// pending recovery reservation for its agent ID or requested listen address.
func (s *Supervisor) pendingReservationConflict(agentID, listen string) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[agentID]; ok {
		return true, "agent already registered"
	}
	requested := strings.TrimSpace(listen)
	if requested == "" {
		return false, ""
	}
	for _, p := range s.pending {
		if p.listen != "" && sameListenAddress(p.listen, requested) {
			return true, fmt.Sprintf("listen address %s is already reserved", requested)
		}
	}
	return false, ""
}

func sameEndpointConfig(a, b Registration) bool {
	return a.AgentID == b.AgentID &&
		a.Harness == b.Harness &&
		a.Listen == b.Listen &&
		a.TLSCertFile == b.TLSCertFile &&
		a.TLSKeyFile == b.TLSKeyFile &&
		reflect.DeepEqual(a.AllowedHosts, b.AllowedHosts) &&
		reflect.DeepEqual(a.AllowedOrigins, b.AllowedOrigins) &&
		a.TokenFile == b.TokenFile &&
		reflect.DeepEqual(a.Policy, b.Policy) &&
		a.RosterFile == b.RosterFile &&
		a.AnchorFile == b.AnchorFile &&
		a.NodeID == b.NodeID &&
		reflect.DeepEqual(a.ScopeTable, b.ScopeTable) &&
		reflect.DeepEqual(a.RoleBaseline, b.RoleBaseline) &&
		a.RosterSkew == b.RosterSkew &&
		a.NonceCapacity == b.NonceCapacity &&
		a.NoncePerNodeCapacity == b.NoncePerNodeCapacity &&
		a.RequestBodyLimit == b.RequestBodyLimit &&
		a.SuppressErrorCodes == b.SuppressErrorCodes &&
		a.Retention == b.Retention &&
		a.StaleAfter == b.StaleAfter &&
		a.LostAfter == b.LostAfter &&
		a.HangAfter == b.HangAfter &&
		a.ToolHangAfter == b.ToolHangAfter &&
		reflect.DeepEqual(a.Subscriptions, b.Subscriptions) &&
		a.AgentPID == b.AgentPID &&
		a.AgentStart == b.AgentStart
}

func (s *Supervisor) addressReserved(agentID, addr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, st := range s.agents {
		if id != agentID && sameListenAddress(st.reg.Listen, addr) {
			return true
		}
	}
	for id, p := range s.pending {
		if id != agentID && p.listen != "" && sameListenAddress(p.listen, addr) {
			return true
		}
	}
	return false
}

const (
	rosterHistoryFile      = "roster-fork.json"
	rosterHistoryStateFile = rosterHistoryFile + ".state"
)

func isRosterHistoryFile(name string) bool {
	return name == rosterHistoryFile || name == rosterHistoryStateFile
}

// removeAgentDirPreservingRosterHistory deletes the disposable per-agent
// runtime directory contents while keeping the roster verification history
// files in place. If no roster history exists the now-empty directory is
// removed as well.
func removeAgentDirPreservingRosterHistory(layout serve.Layout) error {
	entries, err := os.ReadDir(layout.AgentDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	preserved := false
	for _, entry := range entries {
		if isRosterHistoryFile(entry.Name()) {
			preserved = true
			continue
		}
		if err := os.RemoveAll(filepath.Join(layout.AgentDir, entry.Name())); err != nil {
			return err
		}
	}
	if !preserved {
		if err := os.Remove(layout.AgentDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Supervisor) removeAgentDirPreservingRosterHistory(agentID string, layout serve.Layout) {
	if err := removeAgentDirPreservingRosterHistory(layout); err != nil {
		s.logger.Warn("removing agent runtime directory failed", "agent_id", agentID, "error", err)
	}
}

// cleanupEndpointDirForOrdinaryRecovery removes stale runtime coordination
// files for a dead endpoint of the same generation while preserving state.json
// so gone metadata and compatible persisted state survive a supervisor restart.
func cleanupEndpointDirForOrdinaryRecovery(layout serve.Layout) error {
	removePIDFiles(layout.PidFile, layout.PidStartFile)
	_ = os.Remove(layout.IdentityFile)
	_ = os.Remove(layout.AdapterSocket)
	_ = os.Remove(layout.StatusSocket)
	var err error
	if socketauth.Enabled() {
		if rerr := socketauth.RemoveTokenFile(layout.AdapterSocket); rerr != nil {
			err = errors.Join(err, fmt.Errorf("removing adapter socket credential: %w", rerr))
		}
		if rerr := socketauth.RemoveTokenFile(layout.StatusSocket); rerr != nil {
			err = errors.Join(err, fmt.Errorf("removing status socket credential: %w", rerr))
		}
	}
	return err
}

// cleanupEndpointDirForFreshGeneration removes everything in the disposable
// endpoint directory except roster verification history before a new
// generation starts.
func cleanupEndpointDirForFreshGeneration(layout serve.Layout) {
	_ = removeAgentDirPreservingRosterHistory(layout)
}

func cleanupEndpointDirForRestart(layout serve.Layout) {
	cleanupEndpointDirForFreshGeneration(layout)
}

func (s *Supervisor) initFreshState(reg Registration, layout serve.Layout) (*agentState, error) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if err := serve.ValidateAgentID(reg.AgentID); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if _, exists := s.agents[reg.AgentID]; exists {
		s.mu.Unlock()
		return nil, errors.New("agent already registered")
	}
	addr, err := s.allocateListenLockedFor(reg.AgentID, reg.Listen, registrationTLSConfigured(reg))
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	reg.Listen = addr
	st := s.newState(reg, layout)
	if err := s.writeAgentFiles(st); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.agents[reg.AgentID] = st
	s.writeIndexLocked()
	s.mu.Unlock()
	return st, nil
}

func (s *Supervisor) registerExisting(ctx context.Context, reg Registration, layout serve.Layout) {
	st, err := s.initFreshState(reg, layout)
	if err != nil {
		s.logger.Error("registering agent failed", "agent_id", reg.AgentID, "error", err)
		return
	}
	s.launch(ctx, st)
}

func portIsZero(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n == 0
}

func registrationTLSConfigured(reg Registration) bool {
	return strings.TrimSpace(reg.TLSCertFile) != "" || strings.TrimSpace(reg.TLSKeyFile) != ""
}

func endpointURL(reg Registration, addr string) string {
	scheme := "http"
	if registrationTLSConfigured(reg) {
		scheme = "https"
	}
	return scheme + "://" + addr + "/mcp"
}

// listenProbeError reports that the supervisor could not bind an explicit
// listen address while probing availability. Recovery retries this failure
// with backoff using the same address.
type listenProbeError struct {
	address string
	err     error
}

func (e *listenProbeError) Error() string {
	return fmt.Sprintf("listen address %s is unavailable: %v", e.address, e.err)
}

func (e *listenProbeError) Unwrap() error { return e.err }

func isListenProbeFailure(err error) bool {
	var target *listenProbeError
	return errors.As(err, &target)
}

func (s *Supervisor) allocateListenLocked(requested string, tlsConfigured bool) (string, error) {
	return s.allocateListenLockedFor("", requested, tlsConfigured)
}

func (s *Supervisor) allocateListenLockedFor(agentID, requested string, tlsConfigured bool) (string, error) {
	// Parse an explicit listen address, if any, and keep only its host.
	host := s.opts.ListenHost
	if strings.TrimSpace(requested) != "" {
		h, p, err := net.SplitHostPort(strings.TrimSpace(requested))
		if err != nil {
			return "", fmt.Errorf("invalid listen address %q: %w", requested, err)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 {
			return "", fmt.Errorf("invalid listen port in %q", requested)
		}
		if h != "" && h != "localhost" {
			host = h
		} else if h == "localhost" {
			host = "127.0.0.1"
		}
		if n != 0 {
			var normalized string
			var err error
			if tlsConfigured {
				normalized, err = serve.NormalizeTLSListenAddr(net.JoinHostPort(host, strconv.Itoa(n)))
			} else {
				normalized, err = mcpserver.ValidateLoopbackListenAddr(net.JoinHostPort(host, strconv.Itoa(n)))
			}
			if err != nil {
				return "", err
			}
			if s.addressInUseByOtherLocked(agentID, normalized) {
				return "", fmt.Errorf("listen address %s is already reserved", normalized)
			}
			ln, err := net.Listen("tcp", normalized)
			if err != nil {
				return "", &listenProbeError{address: normalized, err: err}
			}
			_ = ln.Close()
			return normalized, nil
		}
	}
	if s.opts.PortMin > 0 && s.opts.PortMax >= s.opts.PortMin {
		total := s.opts.PortMax - s.opts.PortMin + 1
		if s.nextPort < s.opts.PortMin || s.nextPort > s.opts.PortMax {
			s.nextPort = s.opts.PortMin
		}
		for i := 0; i < total; i++ {
			p := s.nextPort
			s.nextPort++
			if s.nextPort > s.opts.PortMax {
				s.nextPort = s.opts.PortMin
			}
			addr := net.JoinHostPort(host, strconv.Itoa(p))
			var err error
			if tlsConfigured {
				addr, err = serve.NormalizeTLSListenAddr(addr)
			} else {
				addr, err = mcpserver.ValidateLoopbackListenAddr(addr)
			}
			if err != nil {
				return "", err
			}
			if s.addressInUseByOtherLocked(agentID, addr) {
				continue
			}
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				continue
			}
			_ = ln.Close()
			return addr, nil
		}
		return "", errors.New("no free port in configured range")
	}
	for attempt := 0; attempt < 32; attempt++ {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			return "", err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if s.addressInUseByOtherLocked(agentID, addr) {
			continue
		}
		if !tlsConfigured {
			if err := mcpserver.VerifyLoopbackListenerAddr(&net.TCPAddr{IP: net.ParseIP(host), Port: port}); err != nil {
				return "", err
			}
		}
		return addr, nil
	}
	return "", errors.New("no free ephemeral port found")
}

func (s *Supervisor) addressInUseLocked(addr string) bool {
	return s.addressInUseByOtherLocked("", addr)
}

func (s *Supervisor) addressInUseByOtherLocked(agentID, addr string) bool {
	for id, st := range s.agents {
		if id != agentID && sameListenAddress(st.reg.Listen, addr) {
			return true
		}
	}
	for id, p := range s.pending {
		if id != agentID && p.listen != "" && sameListenAddress(p.listen, addr) {
			return true
		}
	}
	return false
}

func (s *Supervisor) acceptLoop(ctx context.Context, ln *net.UnixListener, credential *socketauth.ServerCredential) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		if socketauth.Enabled() {
			if err := credential.AuthenticateConn(conn); err != nil {
				_ = conn.Close()
				continue
			}
		}
		go s.handleControlConn(ctx, conn)
	}
}

func (s *Supervisor) handleControlConn(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	if !socketauth.Enabled() {
		peer, err := adapter.PeerCredentials(conn)
		if err != nil || !peer.SameUser() {
			return
		}
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Bound the request read before any large allocation.
	limited := io.LimitReader(conn, maxControlLineBytes+1)
	reader := bufio.NewReaderSize(limited, 4096)
	line, err := reader.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	if len(line) > maxControlLineBytes {
		writeControlReply(conn, RegisterResponse{OK: false, Reason: "request too large"})
		return
	}
	var req RegisterRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeControlReply(conn, RegisterResponse{OK: false, Reason: "invalid JSON request"})
		return
	}
	resp := s.handleRegister(ctx, req)
	writeControlReply(conn, resp)
}

func writeControlReply(conn net.Conn, resp RegisterResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_, _ = conn.Write(append(data, '\n'))
}

func (s *Supervisor) handleRegister(ctx context.Context, req RegisterRequest) RegisterResponse {
	if err := serve.ValidateAgentID(req.AgentID); err != nil {
		return RegisterResponse{OK: false, Reason: err.Error()}
	}
	if conflict, reason := s.pendingReservationConflict(req.AgentID, req.Listen); conflict {
		return RegisterResponse{OK: false, Reason: reason}
	}
	if req.AgentPID <= 0 {
		return RegisterResponse{OK: false, Reason: "agent_pid must be positive"}
	}
	if strings.TrimSpace(req.AgentStart) == "" {
		start, err := adapter.ProcessStartTime(req.AgentPID)
		if err != nil {
			return RegisterResponse{OK: false, Reason: "resolving agent pid start time: " + err.Error()}
		}
		req.AgentStart = start
	}
	obs, observedStart := adapter.CheckProcess(req.AgentPID, req.AgentStart)
	switch obs {
	case endpoint.ProcessObservationAlive:
	case endpoint.ProcessObservationGone:
		// A child that exited just before or during registration is a
		// confirmed early death, not an invalid registration. Still reject a
		// conflicting observed start token so PID reuse cannot be registered.
		if observedStart != "" && observedStart != req.AgentStart {
			return RegisterResponse{OK: false, Reason: "agent process start time does not match"}
		}
	default:
		return RegisterResponse{OK: false, Reason: "agent process is not alive or start time does not match"}
	}
	reg := Registration{
		AgentID:              req.AgentID,
		Harness:              req.Harness,
		Listen:               req.Listen,
		TLSCertFile:          req.TLSCertFile,
		TLSKeyFile:           req.TLSKeyFile,
		AllowedHosts:         append([]string(nil), req.AllowedHosts...),
		AllowedOrigins:       append([]string(nil), req.AllowedOrigins...),
		TokenFile:            req.TokenFile,
		Policy:               req.Policy,
		RosterFile:           req.RosterFile,
		AnchorFile:           req.AnchorFile,
		NodeID:               req.NodeID,
		ScopeTable:           cloneIntMap(req.ScopeTable),
		RoleBaseline:         cloneIntMap(req.RoleBaseline),
		RosterSkew:           req.RosterSkew,
		NonceCapacity:        req.NonceCapacity,
		NoncePerNodeCapacity: req.NoncePerNodeCapacity,
		RequestBodyLimit:     req.RequestBodyLimit,
		SuppressErrorCodes:   req.SuppressErrorCodes,
		Retention:            req.Retention,
		StaleAfter:           req.StaleAfter,
		LostAfter:            req.LostAfter,
		HangAfter:            req.HangAfter,
		ToolHangAfter:        req.ToolHangAfter,
		Subscriptions:        req.Subscriptions,
		AgentPID:             req.AgentPID,
		AgentStart:           req.AgentStart,
		Dynamic:              true,
	}
	if err := s.defaultRegistration(&reg); err != nil {
		return RegisterResponse{OK: false, Reason: err.Error()}
	}
	layout := serve.LayoutFor(s.opts.RuntimeDir, reg.AgentID)
	rosterSelected := reg.resolvedRoster().Selected
	var rosterNodeListen string
	var st *agentState
	if resp, ok := func() (RegisterResponse, bool) {
		// Serialize registration transitions and ownership verification per
		// agent ID so a duplicate or concurrent handler for this agent cannot
		// overwrite or clear the roster history owned by a live endpoint, or
		// race another handler's verification persistence, while unrelated
		// agents register independently. The lock is held through publication.
		releaseRegistration := s.acquireRegistrationLock(reg.AgentID)
		defer releaseRegistration()

		// Reject or replace an existing registration before any
		// history-persisting roster verification. A live endpoint owns its
		// roster history, so duplicate registrations must not verify or persist
		// against it.
		s.mu.Lock()
		existing := s.agents[reg.AgentID]
		var existingStatus string
		var existingDone chan struct{}
		if existing != nil {
			existingStatus = existing.status
			existingDone = existing.done
		}
		s.mu.Unlock()
		if existing != nil {
			if existingStatus != StatusFailed {
				return RegisterResponse{OK: false, Reason: "agent already registered"}, false
			}
			if existingDone != nil {
				select {
				case <-existingDone:
				case <-ctx.Done():
					return RegisterResponse{OK: false, Reason: "supervisor shutting down"}, false
				}
			}
			s.lifecycleMu.Lock()
			s.mu.Lock()
			cur := s.agents[reg.AgentID]
			if cur != nil {
				if cur.status != StatusFailed {
					s.mu.Unlock()
					s.lifecycleMu.Unlock()
					return RegisterResponse{OK: false, Reason: "agent already registered"}, false
				}
				oldLayout := cur.layout
				delete(s.agents, reg.AgentID)
				s.mu.Unlock()
				s.removeAgentDirPreservingRosterHistory(reg.AgentID, oldLayout)
				s.lifecycleMu.Unlock()
			} else {
				s.mu.Unlock()
				s.lifecycleMu.Unlock()
			}
		}

		if rosterSelected {
			if err := os.MkdirAll(layout.AgentDir, 0o700); err != nil {
				s.logger.Warn("preparing roster history directory failed", "agent_id", reg.AgentID, "error", err)
				return RegisterResponse{OK: false, Reason: "roster_unavailable"}, false
			}
			rcfg := rosterConfigForRegistration(reg, layout)
			if err := s.checkRosterOwnership(rcfg); err != nil {
				s.removeAgentDirPreservingRosterHistory(reg.AgentID, layout)
				if errors.Is(err, policy.ErrRosterAgentNotOwned) {
					return RegisterResponse{OK: false, Reason: "roster_agent_not_owned"}, false
				}
				return RegisterResponse{OK: false, Reason: "roster_unavailable"}, false
			}
			if listen, err := policy.RosterNodeListen(rcfg); err == nil {
				rosterNodeListen = listen
			}
		}

		_ = os.Remove(layout.RetentionMarker)
		var err error
		st, err = s.initFreshState(reg, layout)
		if err != nil {
			return RegisterResponse{OK: false, Reason: err.Error()}, false
		}
		s.mu.Lock()
		runCtx := s.ctx
		s.mu.Unlock()
		if runCtx == nil {
			runCtx = context.Background()
		}
		s.launch(runCtx, st)
		return RegisterResponse{}, true
	}(); !ok {
		return resp
	}
	addr := st.reg.Listen
	if rosterSelected && rosterNodeListen != "" && !sameListenAddress(addr, rosterNodeListen) {
		s.logger.Warn("dynamic endpoint listen differs from the owned node roster listen; roster clients dial the roster address unless proxied",
			"agent_id", reg.AgentID, "listen", addr, "roster_node_listen", rosterNodeListen)
	}

	timeout := time.NewTimer(s.opts.ReadyTimeout)
	defer timeout.Stop()
	fail := func(reason string) RegisterResponse {
		s.abortAgent(st)
		return RegisterResponse{OK: false, AgentID: reg.AgentID, Reason: reason}
	}
	success := func() RegisterResponse {
		return RegisterResponse{
			OK:            true,
			AgentID:       reg.AgentID,
			Address:       addr,
			URL:           endpointURL(reg, addr),
			AdapterSocket: layout.AdapterSocket,
		}
	}
	checkReady := func() (RegisterResponse, bool) {
		s.mu.Lock()
		status := st.status
		reason := st.reason
		readyErr := st.readyErr
		s.mu.Unlock()
		if status == StatusRunning && readyErr == nil {
			return success(), true
		}
		if reason == "" && readyErr != nil {
			reason = readyErr.Error()
		}
		if reason == "" {
			reason = "endpoint failed to start"
		}
		return fail(reason), true
	}
	select {
	case <-st.ready:
		resp, _ := checkReady()
		return resp
	case <-timeout.C:
		select {
		case <-st.ready:
			resp, _ := checkReady()
			return resp
		default:
		}
		return fail("endpoint readiness timed out")
	case <-ctx.Done():
		return RegisterResponse{OK: false, Reason: "supervisor shutting down"}
	}
}

func rosterLevelMapInt(in map[string]int) map[string]policy.Level {
	if in == nil {
		return nil
	}
	out := make(map[string]policy.Level, len(in))
	for k, v := range in {
		out[k] = policy.Level(v)
	}
	return out
}

func (s *Supervisor) checkRosterOwnership(cfg policy.RosterConfig) error {
	if s.ownershipCheck != nil {
		return s.ownershipCheck(cfg)
	}
	return policy.CheckRosterAgentOwnership(cfg)
}

func rosterConfigForRegistration(reg Registration, layout serve.Layout) policy.RosterConfig {
	settings := reg.resolvedRoster()
	return policy.RosterConfig{
		Path:                 settings.RosterFile,
		AnchorPath:           settings.AnchorFile,
		NodeID:               settings.NodeID,
		AgentID:              reg.AgentID,
		Skew:                 settings.RosterSkew.Std(),
		ScopeTable:           rosterLevelMapInt(settings.ScopeTable),
		RoleBaseline:         rosterLevelMapInt(settings.RoleBaseline),
		NonceCapacity:        settings.NonceCapacity,
		NoncePerNodeCapacity: settings.NoncePerNodeCapacity,
		BodyLimit:            settings.RequestBodyLimit,
		ForkStateFile:        serve.RosterStateFile(layout.RuntimeDir, reg.AgentID),
		SuppressErrorCodes:   settings.SuppressErrorCodes,
	}
}

func sameListenAddress(a, b string) bool {
	ah, ap, errA := net.SplitHostPort(strings.TrimSpace(a))
	bh, bp, errB := net.SplitHostPort(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	normalizeHost := func(h string) string {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h == "localhost" {
			return "127.0.0.1"
		}
		return h
	}
	return normalizeHost(ah) == normalizeHost(bh) && ap == bp
}

func (s *Supervisor) abortAgent(st *agentState) {
	s.mu.Lock()
	cancel := st.cancel
	pid := st.pid
	start := st.start
	done := st.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}
	if pid > 0 && start != "" && adapter.ProcessAlive(pid, start) {
		s.stopVerifiedEndpoint(pid, start)
	}
	s.lifecycleMu.Lock()
	s.mu.Lock()
	owned := s.agents[st.reg.AgentID] == st
	if owned {
		st.status = StatusFailed
		delete(s.agents, st.reg.AgentID)
		s.writeIndexLocked()
	}
	s.mu.Unlock()
	if owned {
		// Remove the runtime directory only if this abort still owns the
		// same registration generation. A failed registration may already
		// have been replaced by a newer generation at the same agent path.
		s.removeAgentDirPreservingRosterHistory(st.reg.AgentID, st.layout)
	}
	s.lifecycleMu.Unlock()
	s.closeReady(st, errors.New("registration aborted"))
}

func (s *Supervisor) closeReady(st *agentState, err error) {
	st.readyOnce.Do(func() {
		s.mu.Lock()
		st.readyErr = err
		s.mu.Unlock()
		close(st.ready)
	})
}

func (s *Supervisor) setStatus(st *agentState, status, reason string) {
	s.mu.Lock()
	st.status = status
	st.reason = reason
	s.writeIndexLocked()
	s.mu.Unlock()
}

func (s *Supervisor) manage(ctx context.Context, st *agentState) {
	defer close(st.done)
	backoff := s.opts.BackoffBase
	s.mu.Lock()
	adopted := st.adopted
	s.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return
		}
		var waitCh <-chan error
		var cmd *exec.Cmd
		spawnAt := s.now()
		if adopted {
			s.setStatus(st, StatusRunning, "")
			s.closeReady(st, nil)
		} else {
			var err error
			cmd, waitCh, err = s.spawn(st)
			if err != nil {
				failure := fmt.Errorf("spawning endpoint: %w", err)
				failed, count := s.recordFailure(st, failure)
				if failed {
					s.failRegistration(st, failure, count)
					return
				}
				s.closeReady(st, failure)
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff = nextBackoff(backoff, s.opts.BackoffMax)
				continue
			}
			s.mu.Lock()
			st.pid = cmd.Process.Pid
			st.lastSpawn = s.now()
			s.mu.Unlock()
			exited, exitErr, readyErr := s.waitReady(ctx, st, waitCh)
			if ctx.Err() != nil {
				return
			}
			if exited {
				if s.handleChildExit(ctx, st, exitErr, spawnAt, &backoff) {
					adopted = false
					continue
				}
				if ctx.Err() != nil {
					return
				}
				s.mu.Lock()
				done := st.status == StatusRetired || st.status == StatusFailed
				adopted = false
				s.mu.Unlock()
				if done {
					return
				}
				continue
			}
			if readyErr != nil {
				// Readiness timeout is a startup failure. Terminate the
				// unready child and route through failure accounting/backoff.
				s.terminateSpawned(st, cmd, waitCh)
				failure := fmt.Errorf("endpoint readiness: %w", readyErr)
				failed, count := s.recordFailure(st, failure)
				if failed {
					s.failRegistration(st, failure, count)
					return
				}
				s.closeReady(st, failure)
				s.setStatus(st, StatusStarting, "")
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff = nextBackoff(backoff, s.opts.BackoffMax)
				continue
			}
			s.setStatus(st, StatusRunning, "")
			s.closeReady(st, nil)
		}

		var exitErr error
		exited := false
		if adopted {
			for !exited {
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
					s.mu.Lock()
					pid := st.pid
					start := st.start
					s.mu.Unlock()
					if pid > 0 && adapter.ProcessAlive(pid, start) {
						continue
					}
					exited = true
				}
			}
		} else {
			select {
			case <-ctx.Done():
				// Leave the endpoint running when the supervisor stops.
				return
			case exitErr = <-waitCh:
				exited = true
			}
		}
		if !exited {
			return
		}
		if fileExists(st.layout.RetentionMarker) {
			if s.retire(st) {
				backoff = s.opts.BackoffBase
				adopted = false
				continue
			}
			return
		}
		if adopted {
			s.cleanupExitFiles(st)
			failure := errors.New("adopted endpoint exited unexpectedly")
			failed, count := s.recordFailure(st, failure)
			if failed {
				s.failRegistration(st, failure, count)
				return
			}
			s.mu.Lock()
			st.pid = 0
			st.start = ""
			st.adopted = false
			adopted = false
			s.mu.Unlock()
			s.setStatus(st, StatusStarting, "")
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, s.opts.BackoffMax)
			continue
		}
		if s.handleChildExit(ctx, st, exitErr, spawnAt, &backoff) {
			adopted = false
			continue
		}
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		done := st.status == StatusRetired || st.status == StatusFailed
		s.mu.Unlock()
		if done {
			return
		}
	}
}

func (s *Supervisor) terminateSpawned(st *agentState, cmd *exec.Cmd, waitCh <-chan error) {
	if cmd != nil && cmd.Process != nil {
		pid := cmd.Process.Pid
		killProcessGroup(pid)
		_ = cmd.Process.Kill()
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
	}
	s.mu.Lock()
	st.pid = 0
	st.start = ""
	s.mu.Unlock()
	s.cleanupExitFiles(st)
}

func (s *Supervisor) cleanupExitFiles(st *agentState) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	current := s.agents[st.reg.AgentID] == st
	s.mu.Unlock()
	if !current {
		return
	}
	removePIDFiles(st.layout.PidFile, st.layout.PidStartFile)
	_ = os.Remove(st.layout.IdentityFile)
	_ = os.Remove(st.layout.AdapterSocket)
	_ = os.Remove(st.layout.StatusSocket)
	if socketauth.Enabled() {
		if err := socketauth.RemoveTokenFile(st.layout.AdapterSocket); err != nil {
			s.logger.Warn("removing adapter socket credential failed", "agent_id", st.reg.AgentID, "error", err)
		}
		if err := socketauth.RemoveTokenFile(st.layout.StatusSocket); err != nil {
			s.logger.Warn("removing status socket credential failed", "agent_id", st.reg.AgentID, "error", err)
		}
	}
}

func (s *Supervisor) handleChildExit(ctx context.Context, st *agentState, exitErr error, spawnAt time.Time, backoff *time.Duration) bool {
	s.cleanupExitFiles(st)
	if fileExists(st.layout.RetentionMarker) {
		if s.retire(st) {
			*backoff = s.opts.BackoffBase
			return true
		}
		return false
	}
	if s.now().Sub(spawnAt) > s.opts.FailureWindow {
		s.clearFailures(st)
		*backoff = s.opts.BackoffBase
	}
	failure := fmt.Errorf("endpoint exited unexpectedly: %v", exitErr)
	failed, count := s.recordFailure(st, failure)
	if failed {
		s.failRegistration(st, failure, count)
		return false
	}
	s.setStatus(st, StatusStarting, "")
	if sleepContext(ctx, *backoff) {
		*backoff = nextBackoff(*backoff, s.opts.BackoffMax)
	}
	return false
}

func (s *Supervisor) spawn(st *agentState) (*exec.Cmd, <-chan error, error) {
	bin := s.opts.ServeBinary
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, nil, err
		}
		bin = exe
	}
	args := []string{"serve", "--config", st.layout.ConfigFile}
	if len(s.opts.ServeArgs) > 0 {
		args = append(append([]string{}, s.opts.ServeArgs...), "--config", st.layout.ConfigFile)
	}
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = ownProcessGroup()
	logPath := st.layout.EndpointLogFile
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, nil, err
	}
	// Clear stale identity/marker files before launching so readiness can
	// never mistake a previous process record for the new endpoint.
	_ = os.Remove(st.layout.IdentityFile)
	_ = os.Remove(st.layout.RetentionMarker)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		_ = logFile.Close()
		return nil, nil, err
	}
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = devNull.Close()
		_ = logFile.Close()
		return nil, nil, err
	}
	_ = devNull.Close()
	_ = logFile.Close()
	pid := cmd.Process.Pid
	start, _ := adapter.ProcessStartTime(pid)
	s.mu.Lock()
	st.pid = pid
	st.start = start
	st.cmd = cmd
	st.adopted = false
	s.mu.Unlock()
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	return cmd, waitCh, nil
}

var errReadinessTimeout = errors.New("readiness timeout")

func (s *Supervisor) waitReady(ctx context.Context, st *agentState, waitCh <-chan error) (bool, error, error) {
	deadline := time.NewTimer(s.opts.ReadyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.endpointReady(st) {
			return false, nil, nil
		}
		select {
		case <-ctx.Done():
			return false, nil, ctx.Err()
		case err := <-waitCh:
			return true, err, nil
		case <-deadline.C:
			if s.endpointReady(st) {
				return false, nil, nil
			}
			return false, nil, errReadinessTimeout
		case <-ticker.C:
		}
	}
}

func (s *Supervisor) endpointReady(st *agentState) bool {
	s.mu.Lock()
	pid := st.pid
	start := st.start
	agentID := st.reg.AgentID
	listen := st.reg.Listen
	s.mu.Unlock()
	if listen == "" {
		return false
	}
	identity, err := serve.ReadIdentityFile(st.layout)
	if err != nil {
		return false
	}
	if identity.AgentID != agentID || identity.Address != listen || identity.Start == "" || identity.PID <= 0 {
		return false
	}
	if pid > 0 && identity.PID != pid {
		return false
	}
	if !adapter.ProcessAlive(identity.PID, identity.Start) {
		return false
	}
	if start != "" && start != identity.Start {
		return false
	}
	if start == "" {
		s.mu.Lock()
		if s.agents[agentID] == st {
			st.pid = identity.PID
			st.start = identity.Start
		}
		s.mu.Unlock()
	}
	if !fileExists(st.layout.AdapterSocket) || !fileExists(st.layout.StatusSocket) {
		return false
	}
	if ownerPID, ok := socketPeerPID(st.layout.StatusSocket); !ok || ownerPID != identity.PID {
		return false
	}
	conn, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Supervisor) recordFailure(st *agentState, err error) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	cutoff := now.Add(-s.opts.FailureWindow)
	kept := st.failures[:0]
	for _, t := range st.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.failures = append(kept, now)
	count := len(st.failures)
	return count >= s.opts.FailureThreshold, count
}

func (s *Supervisor) clearFailures(st *agentState) {
	s.mu.Lock()
	st.failures = nil
	s.mu.Unlock()
}

func (s *Supervisor) failRegistration(st *agentState, err error, count int) {
	reason := fmt.Sprintf("%d failures within %s: %v", count, s.opts.FailureWindow, err)
	s.mu.Lock()
	st.status = StatusFailed
	st.reason = reason
	st.pid = 0
	s.writeIndexLocked()
	agentID := st.reg.AgentID
	s.mu.Unlock()
	s.logger.Error("registration failed; giving up restarts",
		"agent_id", agentID,
		"failures", count,
		"window", s.opts.FailureWindow.String(),
		"reason", reason)
	s.closeReady(st, errors.New(reason))
}

func (s *Supervisor) retire(st *agentState) bool {
	agentID := st.reg.AgentID
	s.lifecycleMu.Lock()
	s.mu.Lock()
	if cur := s.agents[agentID]; cur != st {
		s.mu.Unlock()
		s.lifecycleMu.Unlock()
		s.closeReady(st, errors.New("endpoint retired"))
		return false
	}
	if !st.reg.Dynamic {
		// A static registration is desired state: stop the retired endpoint,
		// remove its full runtime state and respawn a fresh generation on the
		// same effective listen/index entry.
		pid, start := st.pid, st.start
		st.status = StatusStarting
		st.reason = ""
		st.pid = 0
		st.start = ""
		st.cmd = nil
		st.adopted = false
		st.failures = nil
		st.lastSpawn = time.Time{}
		s.writeIndexLocked()
		s.mu.Unlock()
		if pid > 0 && start != "" {
			s.stopVerifiedEndpoint(pid, start)
		}
		s.removeAgentDirPreservingRosterHistory(agentID, st.layout)
		if err := s.writeAgentFiles(st); err != nil {
			s.logger.Error("preparing fresh static endpoint failed", "agent_id", agentID, "error", err)
		}
		s.lifecycleMu.Unlock()
		s.logger.Info("resetting static endpoint after retention", "agent_id", agentID)
		return true
	}
	st.status = StatusRetired
	delete(s.agents, agentID)
	s.writeIndexLocked()
	s.mu.Unlock()
	removePIDFiles(st.layout.PidFile, st.layout.PidStartFile)
	_ = os.Remove(st.layout.IdentityFile)
	_ = os.Remove(st.layout.AdapterSocket)
	_ = os.Remove(st.layout.StatusSocket)
	if socketauth.Enabled() {
		if err := socketauth.RemoveTokenFile(st.layout.AdapterSocket); err != nil {
			s.logger.Warn("removing adapter socket credential failed", "agent_id", agentID, "error", err)
		}
		if err := socketauth.RemoveTokenFile(st.layout.StatusSocket); err != nil {
			s.logger.Warn("removing status socket credential failed", "agent_id", agentID, "error", err)
		}
	}
	s.removeAgentDirPreservingRosterHistory(agentID, st.layout)
	s.lifecycleMu.Unlock()
	s.logger.Info("retired endpoint after retention", "agent_id", agentID)
	s.closeReady(st, errors.New("endpoint retired"))
	return false
}

func (s *Supervisor) stopVerifiedEndpoint(pid int, start string) {
	proc, ok := openVerifiedProcess(pid, start)
	if !ok {
		return
	}
	defer proc.close()
	proc.terminate()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !proc.alive() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	proc.kill()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !proc.alive() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func nextBackoff(current, max time.Duration) time.Duration {
	if current <= 0 {
		current = time.Second
	}
	if current >= max/2 {
		if max > 0 {
			return max
		}
		return current
	}
	return current * 2
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Client sends a registration request to a supervisor control socket.
func Client(ctx context.Context, controlSocket string, req RegisterRequest) (RegisterResponse, error) {
	var resp RegisterResponse
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "unix", controlSocket)
	if err != nil {
		return resp, err
	}
	defer conn.Close()
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, controlSocket); err != nil {
			return resp, err
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	data, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return resp, err
	}
	limited := io.LimitReader(conn, maxControlLineBytes+1)
	line, err := bufio.NewReaderSize(limited, 4096).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return resp, err
	}
	if len(line) > maxControlLineBytes {
		return resp, errors.New("supervisor reply too large")
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return resp, fmt.Errorf("invalid supervisor reply: %w", err)
	}
	return resp, nil
}
