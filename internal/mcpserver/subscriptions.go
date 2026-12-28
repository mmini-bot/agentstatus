package mcpserver

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mmini-bot/agentstatus/internal/notifier"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

const (
	defaultMinSubscriptionInterval = time.Second
	defaultSubscriptionSweep       = 15 * time.Second
	defaultCloseGrace              = 2 * time.Second
	defaultMaxSubsPerPrincipal     = 4
	defaultMaxSubsPerEndpoint      = 256
	defaultMaxSessions             = 512
	defaultIdleSessionTimeout      = 10 * time.Minute
	defaultMaxSendBlock            = 10 * time.Second
	defaultNotifyWorkers           = 8
)

type subscriptionSettings struct {
	enabled         bool
	minInterval     time.Duration
	sweepInterval   time.Duration
	closeGrace      time.Duration
	maxPerPrincipal int
	maxPerEndpoint  int
	maxSessions     int
	idleTimeout     time.Duration
	maxSendBlock    time.Duration
	workers         int
}

func legacyProtocolVersions() []string {
	var out []string
	for _, v := range mcp.SupportedProtocolVersions() {
		if v < "2026-07-28" {
			out = append(out, v)
		}
	}
	return out
}

func settingsFromConfig(cfg Config) subscriptionSettings {
	s := subscriptionSettings{
		enabled:         !cfg.DisableSubscriptions,
		minInterval:     cfg.SubscriptionMinInterval,
		sweepInterval:   cfg.SubscriptionSweepInterval,
		closeGrace:      cfg.CloseGrace,
		maxPerPrincipal: cfg.MaxSubscriptionsPerPrincipal,
		maxPerEndpoint:  cfg.MaxSubscriptionsPerEndpoint,
		maxSessions:     cfg.MaxSessions,
		idleTimeout:     cfg.IdleSessionTimeout,
		maxSendBlock:    cfg.MaxSendBlock,
		workers:         cfg.NotifyWorkers,
	}
	if s.minInterval <= 0 {
		s.minInterval = defaultMinSubscriptionInterval
	}
	if s.minInterval < time.Second {
		s.minInterval = time.Second
	}
	if s.sweepInterval <= 0 {
		s.sweepInterval = defaultSubscriptionSweep
	}
	if s.closeGrace <= 0 {
		s.closeGrace = defaultCloseGrace
	}
	if s.maxPerPrincipal <= 0 {
		s.maxPerPrincipal = defaultMaxSubsPerPrincipal
	}
	if s.maxPerEndpoint <= 0 {
		s.maxPerEndpoint = defaultMaxSubsPerEndpoint
	}
	if s.maxSessions <= 0 {
		s.maxSessions = defaultMaxSessions
	}
	if s.idleTimeout < 0 {
		s.idleTimeout = 0
	} else if s.idleTimeout == 0 {
		s.idleTimeout = defaultIdleSessionTimeout
	}
	if s.maxSendBlock <= 0 {
		s.maxSendBlock = defaultMaxSendBlock
	}
	if s.workers <= 0 {
		s.workers = defaultNotifyWorkers
	}
	return s
}

type storeChangeSource interface {
	VersionAndKeys() (uint64, [5][32]byte)
	ChangeNotify() <-chan struct{}
}

type notificationTarget struct {
	req      deliveryRequest
	validate bool
	consumed bool
}

type notificationRound struct {
	id      uint64
	targets map[string]*notificationTarget
}

func (s *Service) setKeyCache(keys [5][32]byte) {
	s.keyMu.Lock()
	s.keyCache = keys
	s.keyCacheSet = true
	s.keyMu.Unlock()
}

func (s *Service) currentKeys() [5][32]byte {
	if src, ok := s.cfg.Store.(interface {
		VersionAndKeys() (uint64, [5][32]byte)
	}); ok {
		_, keys := src.VersionAndKeys()
		s.setKeyCache(keys)
		return keys
	}
	if ks, ok := s.cfg.Store.(interface {
		Keys() [5][32]byte
	}); ok {
		keys := ks.Keys()
		s.setKeyCache(keys)
		return keys
	}
	s.keyMu.RLock()
	keys := s.keyCache
	s.keyMu.RUnlock()
	return keys
}

func (s *Service) currentKeyForLevel(level int) [32]byte {
	if level < 0 || level > 4 {
		return [32]byte{}
	}
	s.keyMu.RLock()
	keys := s.keyCache
	set := s.keyCacheSet
	s.keyMu.RUnlock()
	if !set {
		keys = s.currentKeys()
	}
	return keys[level]
}

func (s *Service) startSubscriptionRuntime(ctx context.Context) {
	s.keyMu.Lock()
	s.keyCacheSet = false
	s.keyMu.Unlock()
	s.currentKeys()

	if s.settings.enabled {
		if s.cfg.Policy != nil {
			if _, ok := s.cfg.Policy.(policy.Reauthorizer); !ok {
				s.logger.Warn("subscriptions: policy backend does not implement Reauthorizer; subscribe requests will be refused")
			}
		}
		s.delivery = newDeliveryManager(s, s.settings.workers, s.settings.maxSendBlock, s.settings.minInterval)
		s.delivery.start()
		s.notifier = notifier.New(notifier.Config{
			Clock:                        s.clock,
			MinInterval:                  s.settings.minInterval,
			SweepInterval:                s.settings.sweepInterval,
			CloseGrace:                   s.settings.closeGrace,
			Keys:                         s.currentKeyForLevel,
			Send:                         s.enqueueDelivery,
			Reauthorize:                  s.reauthorizeSubscription,
			OnClosed:                     s.logSubscriptionClosed,
			OnCloseSession:               func(sessionID string) { s.closeSessionFromNotifier(sessionID, "level_zero") },
			BeginBatch:                   s.delivery.beginBatch,
			EndBatch:                     s.delivery.endBatch,
			MaxSubscriptionsPerPrincipal: s.settings.maxPerPrincipal,
			MaxSubscriptionsPerEndpoint:  s.settings.maxPerEndpoint,
		})
	}
	s.startWatchers(ctx)
}

func (s *Service) enqueueDelivery(d notifier.Delivery) {
	if s.delivery == nil {
		return
	}
	meta := map[string]any(nil)
	if d.Closed {
		meta = map[string]any{"agentstatus/subscription": "closed"}
	}
	s.delivery.enqueue(deliveryRequest{
		sessionID:      d.SessionID,
		subscriptionID: d.SubscriptionID,
		binding:        d.Binding,
		closed:         d.Closed,
		meta:           meta,
	})
}

func (s *Service) logSubscriptionClosed(e notifier.ClosedEvent) {
	s.invalidateAdmission(e.SessionID)
	s.logger.Info("subscription closed",
		"subscription_id", e.SubscriptionID,
		"session_id", e.SessionID,
		"principal", e.Binding.Principal,
		"backend", e.Binding.Backend,
		"reason", e.Reason,
	)
}

func (s *Service) startWatchers(ctx context.Context) {
	if s.notifier == nil {
		return
	}
	if src, ok := s.cfg.Store.(storeChangeSource); ok {
		go s.watchStore(ctx, src)
	}
	if pc, ok := s.cfg.Policy.(policy.PolicyChanges); ok {
		go s.watchPolicy(ctx, pc)
	}
}

func (s *Service) watchStore(ctx context.Context, src storeChangeSource) {
	last := ^uint64(0)
	for {
		ch := src.ChangeNotify()
		v, keys := src.VersionAndKeys()
		if v != last {
			s.setKeyCache(keys)
			last = v
			if err := s.notifier.SnapshotChanged(ctx); err != nil {
				return
			}
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Service) watchPolicy(ctx context.Context, pc policy.PolicyChanges) {
	gen, wait := pc.Changes()
	for {
		if wait == nil {
			return
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return
		}
		newGen, newWait := pc.Changes()
		if newGen != gen {
			gen = newGen
			if err := s.notifier.PolicyChanged(ctx); err != nil {
				return
			}
		}
		wait = newWait
		if wait == nil {
			return
		}
	}
}

func (s *Service) reauthorizeSubscription(b notifier.Binding, wall time.Time) notifier.AuthDecision {
	ctx := context.Background()
	// Policies use their own configured clock when the explicit time is zero;
	// in production that is the same wall clock the notifier uses, and tests
	// with an injected policy clock keep their validity window consistent.
	_ = wall
	policyNow := time.Time{}
	var p policy.Principal
	var d policy.Decision
	var err error
	switch b.Backend {
	case "local":
		s.localMu.Lock()
		l := s.localReauth
		s.localMu.Unlock()
		if l == nil {
			return notifier.AuthDecision{Level: 0, Reason: "local authorization unavailable", Err: errors.New("local authorization unavailable")}
		}
		p, d, err = l.Reauthorize(ctx, policy.Binding{Backend: b.Backend, Principal: b.Principal}, s.cfg.AgentID, policyNow)
	default:
		r, ok := s.cfg.Policy.(policy.Reauthorizer)
		if !ok || r == nil {
			return notifier.AuthDecision{Level: 0, Reason: "policy backend does not implement Reauthorizer", Err: errors.New("policy backend does not implement Reauthorizer")}
		}
		pb := policy.Binding{
			Backend:   b.Backend,
			Principal: b.Principal,
			Cred:      b.Cred,
			Key:       b.Key,
			TokenHash: b.TokenHash,
		}
		p, d, err = r.Reauthorize(ctx, pb, s.cfg.AgentID, policyNow)
	}
	_ = p
	if err != nil {
		level := int(d.Level)
		if level > int(s.maxLevel) {
			level = int(s.maxLevel)
		}
		return notifier.AuthDecision{Level: 0, Deadline: d.Until, Reason: d.Reason, Err: err}
	}
	if d.Level > s.maxLevel {
		d.Level = s.maxLevel
	}
	return notifier.AuthDecision{Level: int(d.Level), Deadline: d.Until, Reason: d.Reason}
}

func (s *Service) bindingFor(p policy.Principal) (policy.Binding, bool) {
	if bp, ok := s.cfg.Policy.(policy.BindingProvider); ok {
		if b, ok2 := bp.BindingFor(p); ok2 {
			return b, true
		}
	}
	if s.cfg.Policy == nil && p.ID == stdioSessionKey {
		s.localMu.Lock()
		l := s.localReauth
		s.localMu.Unlock()
		if l != nil {
			return l.BindingFor(p)
		}
	}
	if s.cfg.Policy != nil {
		b := policy.Binding{Principal: p.ID}
		if policyCapabilities(s.cfg.Policy).Roster {
			b.Backend = "roster"
		} else {
			b.Backend = "static"
		}
		return b, true
	}
	return policy.Binding{}, false
}

func (s *Service) hasReauthorizer(backend string) bool {
	if backend == "local" {
		s.localMu.Lock()
		l := s.localReauth
		s.localMu.Unlock()
		return l != nil
	}
	r, ok := s.cfg.Policy.(policy.Reauthorizer)
	return ok && r != nil
}

func (s *Service) setLocalAuth(principal policy.Principal, decision policy.Decision) *policy.LocalReauthorizer {
	l := policy.NewLocalReauthorizer(principal, decision)
	s.localMu.Lock()
	s.localReauth = l
	s.localMu.Unlock()
	return l
}

func (s *Service) clearLocalAuth() {
	s.localMu.Lock()
	s.localReauth = nil
	s.localMu.Unlock()
}

func sessionKeyFor(sess *mcp.ServerSession) string {
	if sess == nil {
		return stdioSessionKey
	}
	if id := sess.ID(); id != "" {
		return id
	}
	return stdioSessionKey
}

func (s *Service) handleSubscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	// The level-0 refusal must match resources/read, and only status://self
	// exists as a subscribable resource.
	info, err := requireStatusAccess(ctx)
	if err != nil {
		return err
	}
	if req == nil || req.Params == nil || req.Params.URI != StatusURI {
		uri := ""
		if req != nil && req.Params != nil {
			uri = req.Params.URI
		}
		return mcp.ResourceNotFoundError(uri)
	}
	key := sessionKeyFor(req.Session)
	b := info.binding
	ok := b.Backend != ""
	if !ok {
		b, ok = s.bindingFor(info.principal)
	}
	if !ok {
		return &jsonrpc.Error{Code: -32000, Message: "subscriptions are not available for this policy backend"}
	}
	if b.Backend == "" {
		if policyCapabilities(s.cfg.Policy).Roster {
			b.Backend = "roster"
		} else if s.cfg.Policy != nil {
			b.Backend = "static"
		}
	}
	if b.Backend != "local" && !s.hasReauthorizer(b.Backend) {
		s.logger.Warn("subscribe refused: policy backend does not implement Reauthorizer",
			"principal", info.principal.ID)
		return &jsonrpc.Error{Code: -32000, Message: "subscriptions are not available for this policy backend"}
	}
	// Refresh the key cache so the baseline key is the current snapshot key.
	s.currentKeys()
	nb := notifier.Binding{
		Backend:   b.Backend,
		Principal: b.Principal,
		Cred:      b.Cred,
		Key:       b.Key,
		TokenHash: b.TokenHash,
	}
	if nb.Principal == "" {
		nb.Principal = info.principal.ID
	}
	gen, live := s.sessions.generation(key)
	if !live {
		return &jsonrpc.Error{Code: -32000, Message: "session is closing"}
	}
	_, err = s.notifier.SubscribeIfLive(ctx, key, nb, int(info.level), info.until, func() bool {
		return s.sessions.liveGeneration(key, gen)
	})
	if err != nil {
		if errors.Is(err, notifier.ErrSubscriptionLimit) {
			s.logger.Warn("subscription limit reached",
				"principal", info.principal.ID, "session_id", key)
			return &jsonrpc.Error{Code: -32000, Message: "subscription limit reached"}
		}
		if errors.Is(err, notifier.ErrInvalidLevel) {
			return errLevelZero
		}
		if errors.Is(err, notifier.ErrSessionClosing) {
			return &jsonrpc.Error{Code: -32000, Message: "session is closing"}
		}
		return &jsonrpc.Error{Code: -32000, Message: "subscription refused"}
	}
	return nil
}

func (s *Service) handleUnsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	info, err := requireStatusAccess(ctx)
	if err != nil {
		return err
	}
	if req == nil || req.Params == nil || req.Params.URI != StatusURI {
		uri := ""
		if req != nil && req.Params != nil {
			uri = req.Params.URI
		}
		return mcp.ResourceNotFoundError(uri)
	}
	key := sessionKeyFor(req.Session)
	if err := s.notifier.Unsubscribe(ctx, key); err != nil {
		return err
	}
	s.invalidateAdmission(key)
	if s.delivery != nil {
		s.delivery.cancel(key)
	}
	_ = info
	return nil
}

func (s *Service) receivingMiddleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			info := authInfoFromContext(ctx)
			if extra := req.GetExtra(); extra != nil && extra.Header != nil {
				if v := extra.Header.Get(internalAuthHeader); v != "" {
					if dec, ok := decodeAuthInfo(v); ok {
						info = dec
					}
				}
			}
			ctx = withAuthInfo(ctx, info)
			if method == "initialize" {
				if ss, ok := req.GetSession().(*mcp.ServerSession); ok && ss != nil {
					var res *sessionReservation
					if v := ctx.Value(reservationKey{}); v != nil {
						res, _ = v.(*sessionReservation)
					}
					s.sessions.register(ss, info, res)
				}
			}
			return next(ctx, method, req)
		}
	}
}

func (s *Service) wallNow() time.Time {
	if s.clock != nil {
		return s.clock.Wall()
	}
	return time.Now()
}

func authDecisionValid(d notifier.AuthDecision, now time.Time) bool {
	if d.Err != nil || d.Level < 1 {
		return false
	}
	if !d.Deadline.IsZero() && !d.Deadline.After(now) {
		return false
	}
	return true
}

func (s *Service) sendingMiddleware() mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "notifications/resources/updated" {
				return next(ctx, method, req)
			}
			s.middlewareCalls.Add(1)
			ss, ok := req.GetSession().(*mcp.ServerSession)
			if !ok {
				return next(ctx, method, req)
			}
			params, _ := req.GetParams().(*mcp.ResourceUpdatedNotificationParams)
			if params == nil || params.URI != StatusURI {
				return next(ctx, method, req)
			}
			closed := false
			if params.Meta != nil {
				if v, ok := params.Meta["agentstatus/subscription"].(string); ok && v == "closed" {
					closed = true
				}
			}
			key := sessionKeyFor(ss)
			target := s.claimNotification(key, closed)
			if target == nil {
				return nil, nil
			}
			return s.sendNotification(ctx, method, key, req, target, next)
		}
	}
}

func (s *Service) sendNotification(ctx context.Context, method, key string, mreq mcp.Request, target *notificationTarget, next mcp.MethodHandler) (mcp.Result, error) {
	req := target.req
	var decision notifier.AuthDecision
	if target.validate {
		// Fast pre-check before synchronous reauthorization.
		if !s.deliveryEligible(req) {
			return nil, nil
		}
		if !req.closed {
			decision = s.reauthorizeSubscription(req.binding, s.wallNow())
			if !authDecisionValid(decision, s.wallNow()) {
				return nil, nil
			}
		}
		entry, epoch := s.admissionSnapshot(key)
		// Revalidate subscription identity, session eligibility and the
		// authorization deadline after reauthorization returns.
		if !s.deliveryEligible(req) {
			return nil, nil
		}
		if !req.closed && !authDecisionValid(decision, s.wallNow()) {
			return nil, nil
		}
		return s.sendAdmitted(ctx, method, key, req, mreq, entry, epoch, decision, next)
	}
	return s.sendAdmitted(ctx, method, key, req, mreq, nil, 0, decision, next)
}

func (s *Service) sendAdmitted(ctx context.Context, method, key string, req deliveryRequest, mreq mcp.Request, entry *sessionAdmission, epoch uint64, decision notifier.AuthDecision, next mcp.MethodHandler) (mcp.Result, error) {
	var (
		res       mcp.Result
		err       error
		finished  atomic.Bool
		timer     *time.Timer
		startedAt time.Time
	)
	if entry != nil {
		entry.mu.RLock()
	}
	if entry != nil && entry.epoch.Load() != epoch {
		entry.mu.RUnlock()
		return nil, nil
	}
	if entry != nil && !s.deliverySessionEligible(req) {
		entry.mu.RUnlock()
		return nil, nil
	}
	if entry != nil && !req.closed && !authDecisionValid(decision, s.wallNow()) {
		entry.mu.RUnlock()
		return nil, nil
	}
	if !req.closed && s.delivery != nil {
		// Spacing is measured from the actual start of this send, not from
		// queue insertion.
		s.delivery.markSendStart(key, req.subscriptionID)
	}
	if s.settings.maxSendBlock > 0 {
		startedAt = time.Now()
		timer = time.AfterFunc(s.settings.maxSendBlock, func() {
			if finished.CompareAndSwap(false, true) {
				s.logger.Warn("subscription send blocked; closing slow consumer",
					"session_id", key, "max_send_block", s.settings.maxSendBlock)
				s.closeSession(key, "slow_consumer")
			}
		})
	}
	res, err = next(ctx, method, mreq)
	if entry != nil {
		entry.mu.RUnlock()
	}
	if s.settings.maxSendBlock > 0 {
		if finished.CompareAndSwap(false, true) {
			timer.Stop()
			if !startedAt.IsZero() && time.Since(startedAt) >= s.settings.maxSendBlock {
				s.logger.Warn("subscription send blocked; closing slow consumer",
					"session_id", key, "max_send_block", s.settings.maxSendBlock)
				s.closeSession(key, "slow_consumer")
			}
		}
	}
	return res, err
}

func (s *Service) deliverySessionEligible(req deliveryRequest) bool {
	exists, closed, stdio, streamOpen := s.sessions.sessionDeliveryInfo(req.sessionID)
	if !exists || closed {
		return false
	}
	if !stdio && streamOpen == 0 {
		return false
	}
	return s.sessions.matchesDeliveryBinding(req.sessionID, req.binding.Principal, req.binding.Backend)
}

func (s *Service) deliveryEligible(req deliveryRequest) bool {
	if !s.deliverySessionEligible(req) {
		return false
	}
	if s.notifier == nil {
		return false
	}
	return s.notifier.CheckDelivery(context.Background(), notifier.Delivery{
		SessionID:      req.sessionID,
		SubscriptionID: req.subscriptionID,
		Closed:         req.closed,
		Binding:        req.binding,
	})
}

func (s *Service) claimNotification(key string, closed bool) *notificationTarget {
	s.roundMu.Lock()
	defer s.roundMu.Unlock()
	round := s.activeRound
	if round == nil {
		return nil
	}
	target := round.targets[key]
	if target == nil || target.consumed || target.req.closed != closed {
		return nil
	}
	target.consumed = true
	delete(round.targets, key)
	return target
}

func (s *Service) runDeliveryRound(reqs []deliveryRequest, closed bool) error {
	if len(reqs) == 0 {
		return nil
	}
	var meta map[string]any
	if closed {
		meta = map[string]any{"agentstatus/subscription": "closed"}
	}
	targets := make(map[string]*notificationTarget, len(reqs))
	for i := range reqs {
		req := reqs[i]
		if req.meta == nil && meta != nil {
			req.meta = meta
		}
		targets[req.sessionID] = &notificationTarget{req: req, validate: true}
	}
	return s.runNotificationRound(targets, meta)
}

func (s *Service) runNotificationRound(targets map[string]*notificationTarget, meta map[string]any) error {
	// Broadcast rounds are explicitly serialized so one session can never
	// consume another round's ownership entries.
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	s.roundMu.Lock()
	s.roundSeq++
	round := &notificationRound{id: s.roundSeq, targets: targets}
	s.activeRound = round
	s.roundMu.Unlock()
	s.sdkBroadcasts.Add(1)
	params := &mcp.ResourceUpdatedNotificationParams{URI: StatusURI}
	if meta != nil {
		params.Meta = mcp.Meta(meta)
	}
	err := s.server.ResourceUpdated(context.Background(), params)
	s.roundMu.Lock()
	if s.activeRound == round {
		s.activeRound = nil
	}
	s.roundMu.Unlock()
	return err
}

// NotifyUpdated is the single wrapper around the SDK delivery path. It sends
// notifications/resources/updated for one session; the sending middleware
// lets the notification through only for that session. meta, when non-nil,
// becomes the params _meta object (used for the closure marker).
func (s *Service) NotifyUpdated(sessionKey string, meta map[string]any) error {
	closed := false
	if meta != nil {
		if v, ok := meta["agentstatus/subscription"].(string); ok && v == "closed" {
			closed = true
		}
	}
	targets := map[string]*notificationTarget{
		sessionKey: {req: deliveryRequest{sessionID: sessionKey, closed: closed, meta: meta}},
	}
	return s.runNotificationRound(targets, meta)
}

func (s *Service) Close() {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.delivery != nil {
			// Stop accepting and drop undelivered work before closing sessions
			// and interrupting their blocked transport writes.
			s.delivery.beginShutdown()
		}
		if s.sessions != nil {
			s.sessions.closeAll("shutdown")
		}
		if s.notifier != nil {
			s.notifier.Close()
		}
		if s.delivery != nil {
			s.delivery.wait()
		}
		if s.sessions != nil {
			s.sessions.waitBackground()
		}
	})
}
