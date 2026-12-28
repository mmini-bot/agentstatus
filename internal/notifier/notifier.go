// Package notifier implements the per-endpoint subscription coalescing loop.
// It has no MCP or policy dependency: keys, re-authorization decisions and
// delivery are supplied as callbacks so the loop can be tested with a fake
// clock and a fake sender.
package notifier

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"time"
)

// Defaults from the M5 design.
const (
	DefaultMinInterval   = time.Second
	DefaultSweepInterval = 15 * time.Second
	DefaultCloseGrace    = 2 * time.Second
)

// Errors returned to subscription callers.
var (
	ErrClosed            = errors.New("notifier closed")
	ErrSubscriptionLimit = errors.New("subscription limit reached")
	ErrInvalidLevel      = errors.New("invalid subscription level")
	ErrSessionClosing    = errors.New("session is closing")
)

// Binding is the non-secret authentication fact captured when the
// subscribing request was authenticated.
type Binding struct {
	Backend   string
	Principal string
	Cred      string
	Key       string
	TokenHash [32]byte
}

// AuthDecision is the result of one re-authorization evaluation.
type AuthDecision struct {
	Level    int
	Deadline time.Time // wall-clock deadline; zero means no deadline
	Reason   string
	Err      error
}

// ReauthorizeFunc evaluates authorization for a binding at a wall-clock time.
type ReauthorizeFunc func(b Binding, wallNow time.Time) AuthDecision

// Delivery is handed to the sender when a notification should be sent. Closed
// is true for the best-effort closing notification with the _meta marker.
type Delivery struct {
	SessionID      string
	SubscriptionID uint64
	Closed         bool
	Reason         string
	Binding        Binding
}

// ClosedEvent is reported immediately when a subscription closes so the
// caller can log the reason with the principal and subscription id.
type ClosedEvent struct {
	SessionID      string
	SubscriptionID uint64
	Binding        Binding
	Reason         string
}

// Config configures a Notifier. Zero durations and limits select defaults.
type Config struct {
	MinInterval   time.Duration
	SweepInterval time.Duration
	CloseGrace    time.Duration
	Clock         Clock

	// Keys returns the current change key for a level (1..4). A nil Keys
	// function makes every level have the zero key.
	Keys func(level int) [32]byte
	// Send is called in the notifier loop with a delivery to hand off. It must
	// not block; the endpoint installs a single-slot sender behind it.
	Send func(Delivery)
	// Reauthorize is called on every send, on auth deadlines, on policy
	// changes and on the periodic sweep. Nil keeps the subscription level and
	// leaves the deadline unchanged.
	Reauthorize ReauthorizeFunc
	// OnClosed is called immediately when a subscription is removed because of
	// level 0 or an error. The reason must only be logged, never sent.
	OnClosed func(ClosedEvent)
	// OnCloseSession is called after CloseGrace when a subscription closes due
	// to level 0 or an error.
	OnCloseSession func(sessionID string)
	// BeginBatch and EndBatch bracket one notifier change or due-timer round.
	// Sends between them belong to the same delivery batch.
	BeginBatch func()
	EndBatch   func()

	MaxSubscriptionsPerPrincipal int // 0 means unlimited
	MaxSubscriptionsPerEndpoint  int // 0 means unlimited
}

// Notifier owns all subscription state in one event loop.
type Notifier struct {
	cfg Config

	events chan event
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once

	// State owned only by the run goroutine after New starts it.
	subsBySession  map[string]*subscription
	subsByID       map[uint64]*subscription
	principalCount map[string]int
	closing        map[string]*closingSession
	nextID         uint64
	timers         timerHeap
	nextTimerSeq   uint64

	alarmSeq      uint64
	alarmDeadline time.Time
	alarm         Timer
	alarmActive   bool

	sweepToken uint64
}

type subscription struct {
	id         uint64
	sessionID  string
	binding    Binding
	level      int
	lastKey    [32]byte
	lastSentAt time.Time // monotonic time; zero means never
	pending    bool
	trailingAt time.Time // monotonic time when pending trailing is due

	authDeadline time.Time // wall-clock
	authTimerAt  time.Time // monotonic time of scheduled auth timer; zero none
}

type closingSession struct {
	token   uint64
	subID   uint64
	binding Binding
}

type timerKind int

const (
	timerTrailing timerKind = iota
	timerAuth
	timerSweep
	timerCloseSession
)

type timerEntry struct {
	kind     timerKind
	deadline time.Time // monotonic
	seq      uint64
	subID    uint64
	session  string
	token    uint64
	index    int
}

type timerHeap []timerEntry

func (h timerHeap) Len() int { return len(h) }
func (h timerHeap) Less(i, j int) bool {
	if h[i].deadline.Equal(h[j].deadline) {
		return h[i].seq < h[j].seq
	}
	return h[i].deadline.Before(h[j].deadline)
}
func (h timerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *timerHeap) Push(x any) {
	entry := x.(timerEntry)
	entry.index = len(*h)
	*h = append(*h, entry)
}
func (h *timerHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	item.index = -1
	*h = old[:n-1]
	return item
}

type event interface{}

type evSubscribe struct {
	sessionID string
	binding   Binding
	level     int
	deadline  time.Time
	live      func() bool
	reply     chan subscribeReply
}
type subscribeReply struct {
	id  uint64
	err error
}
type evUnsubscribe struct {
	sessionID string
	reply     chan struct{}
}
type evSessionClosed struct {
	sessionID string
	reply     chan struct{}
}
type evSnapshot struct {
	reply chan struct{}
}
type evPolicy struct {
	reply chan struct{}
}
type evTimer struct {
	seq uint64
}
type evSync struct {
	reply chan struct{}
}
type evCheckDelivery struct {
	delivery Delivery
	reply    chan bool
}

// New creates a notifier and starts its event loop.
func New(cfg Config) *Notifier {
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = DefaultMinInterval
	}
	if cfg.MinInterval < time.Second {
		cfg.MinInterval = time.Second
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = DefaultSweepInterval
	}
	if cfg.CloseGrace <= 0 {
		cfg.CloseGrace = DefaultCloseGrace
	}
	if cfg.Clock == nil {
		cfg.Clock = SystemClock
	}
	if cfg.Keys == nil {
		cfg.Keys = func(int) [32]byte { return [32]byte{} }
	}
	if cfg.Send == nil {
		cfg.Send = func(Delivery) {}
	}
	n := &Notifier{
		cfg:            cfg,
		events:         make(chan event),
		stop:           make(chan struct{}),
		done:           make(chan struct{}),
		subsBySession:  make(map[string]*subscription),
		subsByID:       make(map[uint64]*subscription),
		principalCount: make(map[string]int),
		closing:        make(map[string]*closingSession),
	}
	go n.run()
	return n
}

// Close stops the event loop and waits for it to finish. It is idempotent.
func (n *Notifier) Close() {
	if n == nil {
		return
	}
	n.once.Do(func() {
		close(n.stop)
	})
	<-n.done
}

func (n *Notifier) sendEvent(ctx context.Context, ev event) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case n.events <- ev:
		return true
	case <-n.stop:
		return false
	case <-ctx.Done():
		return false
	}
}

// Subscribe creates or keeps the session's subscription. A second subscribe
// for the same session is idempotent and does not reset coalescing state.
func (n *Notifier) Subscribe(ctx context.Context, sessionID string, binding Binding, level int, deadline time.Time) (uint64, error) {
	return n.subscribe(ctx, sessionID, binding, level, deadline, nil)
}

// SubscribeIfLive registers only while the live callback reports that the
// exact session generation still exists. It closes the grace-expiry race where
// registration is delayed until after the session record is gone.
func (n *Notifier) SubscribeIfLive(ctx context.Context, sessionID string, binding Binding, level int, deadline time.Time, live func() bool) (uint64, error) {
	return n.subscribe(ctx, sessionID, binding, level, deadline, live)
}

func (n *Notifier) subscribe(ctx context.Context, sessionID string, binding Binding, level int, deadline time.Time, live func() bool) (uint64, error) {
	reply := make(chan subscribeReply, 1)
	if !n.sendEvent(ctx, evSubscribe{sessionID: sessionID, binding: binding, level: level, deadline: deadline, live: live, reply: reply}) {
		return 0, ErrClosed
	}
	select {
	case r := <-reply:
		return r.id, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-n.stop:
		return 0, ErrClosed
	}
}

// Unsubscribe removes the session's subscription. Unsubscribing a session
// with no subscription succeeds.
func (n *Notifier) Unsubscribe(ctx context.Context, sessionID string) error {
	reply := make(chan struct{}, 1)
	if !n.sendEvent(ctx, evUnsubscribe{sessionID: sessionID, reply: reply}) {
		return ErrClosed
	}
	select {
	case <-reply:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stop:
		return ErrClosed
	}
}

// SessionClosed drops the session's subscription without sending a closing
// notification. It is called when the underlying session ends or disconnects.
func (n *Notifier) SessionClosed(ctx context.Context, sessionID string) error {
	reply := make(chan struct{}, 1)
	if !n.sendEvent(ctx, evSessionClosed{sessionID: sessionID, reply: reply}) {
		return ErrClosed
	}
	select {
	case <-reply:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stop:
		return ErrClosed
	}
}

// CheckDelivery reports whether a delivery still refers to the current
// subscription (or the active closing grace period) for its session and
// binding. It is called by the delivery path immediately before sending.
func (n *Notifier) CheckDelivery(ctx context.Context, d Delivery) bool {
	reply := make(chan bool, 1)
	if !n.sendEvent(ctx, evCheckDelivery{delivery: d, reply: reply}) {
		return false
	}
	select {
	case ok := <-reply:
		return ok
	case <-ctx.Done():
		return false
	case <-n.stop:
		return false
	}
}

// SnapshotChanged wakes the loop to compare every subscription key against
// its last-notified key.
func (n *Notifier) SnapshotChanged(ctx context.Context) error {
	reply := make(chan struct{}, 1)
	if !n.sendEvent(ctx, evSnapshot{reply: reply}) {
		return ErrClosed
	}
	select {
	case <-reply:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stop:
		return ErrClosed
	}
}

// PolicyChanged re-evaluates every subscription in one pass of the loop.
func (n *Notifier) PolicyChanged(ctx context.Context) error {
	reply := make(chan struct{}, 1)
	if !n.sendEvent(ctx, evPolicy{reply: reply}) {
		return ErrClosed
	}
	select {
	case <-reply:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stop:
		return ErrClosed
	}
}

// Sync waits until all events accepted before it have been processed. It is
// useful after advancing a fake clock so timer events have been applied.
func (n *Notifier) Sync(ctx context.Context) error {
	reply := make(chan struct{}, 1)
	if !n.sendEvent(ctx, evSync{reply: reply}) {
		return ErrClosed
	}
	select {
	case <-reply:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stop:
		return ErrClosed
	}
}

func (n *Notifier) run() {
	defer close(n.done)
	n.scheduleSweep()
	for {
		n.withBatch(n.processDue)
		n.arm()
		select {
		case <-n.stop:
			n.disarm()
			return
		case ev := <-n.events:
			n.handleEvent(ev)
		}
	}
}

func (n *Notifier) withBatch(fn func()) {
	if n.cfg.BeginBatch != nil {
		n.cfg.BeginBatch()
	}
	defer func() {
		if n.cfg.EndBatch != nil {
			n.cfg.EndBatch()
		}
	}()
	fn()
}

func (n *Notifier) handleEvent(ev event) {
	switch e := ev.(type) {
	case evSubscribe:
		id, err := n.handleSubscribe(e)
		e.reply <- subscribeReply{id: id, err: err}
	case evUnsubscribe:
		n.removeSub(e.sessionID)
		e.reply <- struct{}{}
	case evSessionClosed:
		n.removeSub(e.sessionID)
		delete(n.closing, e.sessionID)
		n.removeTimersWhere(func(entry timerEntry) bool {
			return entry.kind == timerCloseSession && entry.session == e.sessionID
		})
		e.reply <- struct{}{}
	case evSnapshot:
		n.withBatch(n.handleSnapshotChanged)
		e.reply <- struct{}{}
	case evPolicy:
		n.withBatch(n.handlePolicyChanged)
		e.reply <- struct{}{}
	case evTimer:
		if e.seq == n.alarmSeq {
			n.alarmActive = false
		}
		// processDue runs at the top of the loop after this event returns.
	case evCheckDelivery:
		e.reply <- n.checkDelivery(e.delivery)
	case evSync:
		e.reply <- struct{}{}
	}
}

func (n *Notifier) handleSubscribe(e evSubscribe) (uint64, error) {
	if n.closing[e.sessionID] != nil {
		return 0, ErrSessionClosing
	}
	if e.live != nil && !e.live() {
		return 0, ErrSessionClosing
	}
	if existing := n.subsBySession[e.sessionID]; existing != nil {
		return existing.id, nil
	}
	if e.level < 1 || e.level > 4 {
		return 0, ErrInvalidLevel
	}
	if n.cfg.MaxSubscriptionsPerEndpoint > 0 && len(n.subsByID) >= n.cfg.MaxSubscriptionsPerEndpoint {
		return 0, ErrSubscriptionLimit
	}
	principal := e.binding.Principal
	if n.cfg.MaxSubscriptionsPerPrincipal > 0 && n.principalCount[principal] >= n.cfg.MaxSubscriptionsPerPrincipal {
		return 0, ErrSubscriptionLimit
	}
	n.nextID++
	sub := &subscription{
		id:           n.nextID,
		sessionID:    e.sessionID,
		binding:      e.binding,
		level:        e.level,
		lastKey:      n.cfg.Keys(e.level),
		authDeadline: e.deadline,
	}
	n.subsBySession[e.sessionID] = sub
	n.subsByID[sub.id] = sub
	n.principalCount[principal]++
	n.scheduleAuth(sub)
	return sub.id, nil
}

func (n *Notifier) removeSub(sessionID string) {
	sub := n.subsBySession[sessionID]
	if sub == nil {
		return
	}
	delete(n.subsBySession, sessionID)
	delete(n.subsByID, sub.id)
	if n.principalCount[sub.binding.Principal] <= 1 {
		delete(n.principalCount, sub.binding.Principal)
	} else {
		n.principalCount[sub.binding.Principal]--
	}
	sub.pending = false
	sub.authTimerAt = time.Time{}
	n.removeTimersForSub(sub.id)
}

func (n *Notifier) handleSnapshotChanged() {
	now := n.cfg.Clock.Now()
	// Snapshot map iteration order does not matter: state updates are
	// independent per subscription.
	for _, sub := range n.subsByID {
		current := n.cfg.Keys(sub.level)
		if current == sub.lastKey {
			continue
		}
		n.wake(sub, current, now)
	}
}

func (n *Notifier) handlePolicyChanged() {
	now := n.cfg.Clock.Now()
	wall := n.cfg.Clock.Wall()
	for _, sub := range n.subsByID {
		if n.subsByID[sub.id] != sub {
			continue
		}
		oldLevel := sub.level
		closed := n.reauthorize(sub, wall)
		if closed {
			continue
		}
		if sub.level != oldLevel {
			current := n.cfg.Keys(sub.level)
			if current != sub.lastKey {
				n.wake(sub, current, now)
			}
		}
	}
}

func (n *Notifier) wake(sub *subscription, current [32]byte, now time.Time) {
	if sub.lastSentAt.IsZero() || now.Sub(sub.lastSentAt) >= n.cfg.MinInterval {
		n.completeSend(sub, now, n.cfg.Clock.Wall())
		return
	}
	trailing := sub.lastSentAt.Add(n.cfg.MinInterval)
	if sub.pending && sub.trailingAt.Equal(trailing) {
		return
	}
	n.setTrailing(sub, trailing)
}

func (n *Notifier) completeSend(sub *subscription, now time.Time, wall time.Time) {
	if n.subsByID[sub.id] != sub {
		return
	}
	if n.reauthorize(sub, wall) {
		return
	}
	current := n.cfg.Keys(sub.level)
	if current == sub.lastKey {
		// The visible state returned to the last-notified state, or a
		// re-authorization left no visible difference.
		sub.pending = false
		n.removeTimerKind(sub.id, timerTrailing)
		return
	}
	sendAt := n.cfg.Clock.Now()
	if !sub.lastSentAt.IsZero() && sendAt.Sub(sub.lastSentAt) < n.cfg.MinInterval {
		// The clock moved only forward, so this is defensively re-armed
		// rather than sending inside the spacing window.
		trailing := sub.lastSentAt.Add(n.cfg.MinInterval)
		n.setTrailing(sub, trailing)
		return
	}
	sub.pending = false
	n.removeTimerKind(sub.id, timerTrailing)
	sub.lastKey = current
	n.cfg.Send(Delivery{
		SessionID:      sub.sessionID,
		SubscriptionID: sub.id,
		Binding:        sub.binding,
	})
	if after := n.cfg.Clock.Now(); after.After(sendAt) {
		sendAt = after
	}
	sub.lastSentAt = sendAt
}

func (n *Notifier) handleTrailing(entry timerEntry) {
	sub := n.subsByID[entry.subID]
	if sub == nil || !sub.pending || !sub.trailingAt.Equal(entry.deadline) {
		return
	}
	wall := n.cfg.Clock.Wall()
	if n.reauthorize(sub, wall) {
		return
	}
	current := n.cfg.Keys(sub.level)
	if current != sub.lastKey {
		// The interval has elapsed at the trailing deadline. Measure from the
		// actual start of the send.
		sendAt := n.cfg.Clock.Now()
		if sendAt.Sub(sub.lastSentAt) < n.cfg.MinInterval {
			// Defensive: re-arm for the remaining interval.
			n.setTrailing(sub, sub.lastSentAt.Add(n.cfg.MinInterval))
			return
		}
		sub.pending = false
		n.removeTimerKind(sub.id, timerTrailing)
		sub.lastKey = current
		n.cfg.Send(Delivery{
			SessionID:      sub.sessionID,
			SubscriptionID: sub.id,
			Binding:        sub.binding,
		})
		if after := n.cfg.Clock.Now(); after.After(sendAt) {
			sendAt = after
		}
		sub.lastSentAt = sendAt
		return
	}
	sub.pending = false
	n.removeTimerKind(sub.id, timerTrailing)
}

func (n *Notifier) reauthorize(sub *subscription, wall time.Time) (closed bool) {
	if n.cfg.Reauthorize == nil {
		if !sub.authDeadline.IsZero() && !wall.Before(sub.authDeadline) {
			// No re-authorizer configured: fail closed when the recorded
			// deadline is reached rather than silently extending it.
			n.closeSubscription(sub, wall, "subscription deadline reached")
			return true
		}
		n.scheduleAuth(sub)
		return false
	}
	d := n.cfg.Reauthorize(sub.binding, wall)
	if d.Err != nil || d.Level < 1 || d.Level > 4 {
		reason := d.Reason
		if reason == "" && d.Err != nil {
			reason = d.Err.Error()
		}
		if reason == "" {
			reason = "authorization failed"
		}
		n.closeSubscription(sub, wall, reason)
		return true
	}
	if !d.Deadline.IsZero() && !d.Deadline.After(wall) {
		n.closeSubscription(sub, wall, "authorization deadline reached")
		return true
	}
	oldDeadline := sub.authDeadline
	sub.level = d.Level
	sub.authDeadline = d.Deadline
	if d.Deadline.Equal(oldDeadline) && (d.Deadline.IsZero() || !sub.authTimerAt.IsZero()) {
		// Keep the single existing heap entry; re-scheduling the same
		// absolute deadline on every send would grow the heap unboundedly.
		return false
	}
	n.scheduleAuth(sub)
	return false
}

func (n *Notifier) closeSubscription(sub *subscription, wall time.Time, reason string) {
	if n.subsByID[sub.id] != sub {
		return
	}
	sessionID := sub.sessionID
	n.removeSub(sessionID)
	event := ClosedEvent{
		SessionID:      sessionID,
		SubscriptionID: sub.id,
		Binding:        sub.binding,
		Reason:         reason,
	}
	if n.cfg.OnClosed != nil {
		n.cfg.OnClosed(event)
	}
	n.nextTimerSeq++
	token := n.nextTimerSeq
	if n.closing == nil {
		n.closing = make(map[string]*closingSession)
	}
	n.closing[sessionID] = &closingSession{token: token, subID: sub.id, binding: sub.binding}
	n.pushTimer(timerEntry{
		kind:     timerCloseSession,
		deadline: n.cfg.Clock.Now().Add(n.cfg.CloseGrace),
		session:  sessionID,
		token:    token,
	})
	// Best-effort closing notification is sent at once, outside the spacing
	// window; the session gets a 2 s grace period to flush it.
	n.cfg.Send(Delivery{
		SessionID:      sessionID,
		SubscriptionID: sub.id,
		Closed:         true,
		Reason:         reason,
		Binding:        sub.binding,
	})
}

func (n *Notifier) handleCloseSession(entry timerEntry) {
	info := n.closing[entry.session]
	if info == nil || info.token != entry.token {
		return
	}
	delete(n.closing, entry.session)
	if n.cfg.OnCloseSession != nil {
		n.cfg.OnCloseSession(entry.session)
	}
}

func (n *Notifier) scheduleAuth(sub *subscription) {
	n.removeTimerKind(sub.id, timerAuth)
	sub.authTimerAt = time.Time{}
	if sub.authDeadline.IsZero() {
		return
	}
	wall := n.cfg.Clock.Wall()
	now := n.cfg.Clock.Now()
	d := sub.authDeadline.Sub(wall)
	if d <= 0 {
		d = 0
	}
	at := now.Add(d)
	sub.authTimerAt = at
	n.pushTimer(timerEntry{kind: timerAuth, deadline: at, subID: sub.id})
}

func (n *Notifier) scheduleSweep() {
	now := n.cfg.Clock.Now()
	n.sweepToken++
	n.pushTimer(timerEntry{
		kind:     timerSweep,
		deadline: now.Add(n.cfg.SweepInterval),
		token:    n.sweepToken,
	})
}

func (n *Notifier) sweep() {
	wall := n.cfg.Clock.Wall()
	now := n.cfg.Clock.Now()
	for _, sub := range n.subsByID {
		if n.subsByID[sub.id] != sub {
			continue
		}
		oldLevel := sub.level
		if sub.authDeadline.IsZero() && n.cfg.Reauthorize == nil {
			continue
		}
		closed := n.reauthorize(sub, wall)
		if closed {
			continue
		}
		if sub.level != oldLevel {
			current := n.cfg.Keys(sub.level)
			if current != sub.lastKey {
				n.wake(sub, current, now)
			}
		}
	}
	n.scheduleSweep()
}

func (n *Notifier) setTrailing(sub *subscription, deadline time.Time) {
	n.removeTimerKind(sub.id, timerTrailing)
	sub.pending = true
	sub.trailingAt = deadline
	n.pushTimer(timerEntry{kind: timerTrailing, deadline: deadline, subID: sub.id})
}

func (n *Notifier) removeTimerKind(subID uint64, kind timerKind) {
	n.removeTimersWhere(func(entry timerEntry) bool {
		return entry.subID == subID && entry.kind == kind
	})
}

func (n *Notifier) removeTimersForSub(subID uint64) {
	n.removeTimersWhere(func(entry timerEntry) bool {
		return entry.subID == subID && (entry.kind == timerTrailing || entry.kind == timerAuth)
	})
}

func (n *Notifier) removeTimersWhere(match func(timerEntry) bool) {
	for i := 0; i < n.timers.Len(); {
		if match(n.timers[i]) {
			heap.Remove(&n.timers, i)
			continue
		}
		i++
	}
}

func (n *Notifier) checkDelivery(d Delivery) bool {
	if d.Closed {
		info := n.closing[d.SessionID]
		return info != nil && info.subID == d.SubscriptionID && info.binding == d.Binding
	}
	sub := n.subsByID[d.SubscriptionID]
	if sub == nil || sub.sessionID != d.SessionID || sub.binding != d.Binding {
		return false
	}
	if !sub.authDeadline.IsZero() && !n.cfg.Clock.Wall().Before(sub.authDeadline) {
		return false
	}
	return true
}

func (n *Notifier) pushTimer(entry timerEntry) {
	n.nextTimerSeq++
	entry.seq = n.nextTimerSeq
	heap.Push(&n.timers, entry)
}

func (n *Notifier) processDue() {
	for n.timers.Len() > 0 {
		now := n.cfg.Clock.Now()
		if n.timers[0].deadline.After(now) {
			return
		}
		entry := heap.Pop(&n.timers).(timerEntry)
		switch entry.kind {
		case timerTrailing:
			n.handleTrailing(entry)
		case timerAuth:
			sub := n.subsByID[entry.subID]
			if sub == nil || sub.authTimerAt.IsZero() || !sub.authTimerAt.Equal(entry.deadline) {
				continue
			}
			// The timer entry has already been popped. Clear the scheduled
			// marker so reauthorize re-arms the same deadline if it remains
			// valid.
			sub.authTimerAt = time.Time{}
			nowMono := n.cfg.Clock.Now()
			wall := n.cfg.Clock.Wall()
			oldLevel := sub.level
			if n.reauthorize(sub, wall) {
				continue
			}
			if sub.level != oldLevel {
				current := n.cfg.Keys(sub.level)
				if current != sub.lastKey {
					n.wake(sub, current, nowMono)
				}
			}
		case timerSweep:
			if entry.token != n.sweepToken {
				continue
			}
			n.sweep()
		case timerCloseSession:
			n.handleCloseSession(entry)
		}
	}
}

func (n *Notifier) arm() {
	if n.timers.Len() == 0 {
		n.disarm()
		return
	}
	next := n.timers[0].deadline
	if n.alarmActive && n.alarmDeadline.Equal(next) {
		return
	}
	n.disarm()
	delay := next.Sub(n.cfg.Clock.Now())
	if delay < 0 {
		delay = 0
	}
	n.alarmSeq++
	seq := n.alarmSeq
	n.alarmDeadline = next
	n.alarmActive = true
	n.alarm = n.cfg.Clock.AfterFunc(delay, func() {
		select {
		case n.events <- evTimer{seq: seq}:
		case <-n.stop:
		}
	})
}

func (n *Notifier) disarm() {
	if n.alarm != nil {
		n.alarm.Stop()
	}
	n.alarm = nil
	n.alarmActive = false
}
