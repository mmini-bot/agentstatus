package mcpserver

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/agentstatus/internal/notifier"
)

type deliveryRequest struct {
	sessionID      string
	subscriptionID uint64
	binding        notifier.Binding
	closed         bool
	meta           map[string]any
}

type deliverySlot struct {
	pending  *deliveryRequest
	inFlight bool
}

type sendRecord struct {
	subscriptionID uint64
	at             time.Time
}

// deliveryManager owns the per-session single slot, the serialized broadcast
// rounds and the bounded worker pool that executes them.
type deliveryManager struct {
	svc         *Service
	minInterval time.Duration
	maxBlock    time.Duration
	workers     int
	mu          sync.Mutex
	cond        *sync.Cond
	batchDepth  int
	slots       map[string]*deliverySlot
	lastSend    map[string]sendRecord
	closed      bool
	roundActive bool
	wakeTimer   *time.Timer
	wakeAt      time.Time
	wakeSeq     uint64
	wg          sync.WaitGroup
	enqueued    atomic.Uint64
	skipped     atomic.Uint64
}

func newDeliveryManager(svc *Service, workers int, maxBlock, minInterval time.Duration) *deliveryManager {
	d := &deliveryManager{
		svc:         svc,
		minInterval: minInterval,
		maxBlock:    maxBlock,
		workers:     workers,
		slots:       make(map[string]*deliverySlot),
		lastSend:    make(map[string]sendRecord),
	}
	d.cond = sync.NewCond(&d.mu)
	return d
}

func (d *deliveryManager) start() {
	if d.workers <= 0 {
		d.workers = 1
	}
	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
}

func (d *deliveryManager) beginShutdown() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		for _, slot := range d.slots {
			slot.pending = nil
		}
		if d.wakeTimer != nil {
			d.wakeTimer.Stop()
			d.wakeTimer = nil
		}
		d.wakeAt = time.Time{}
		d.wakeSeq++
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *deliveryManager) wait() {
	// Active transport writes have been interrupted by aborting stream
	// writers during session shutdown, so every worker can now be reclaimed.
	d.wg.Wait()
}

func (d *deliveryManager) shutdown() {
	d.beginShutdown()
	d.wait()
}

func (d *deliveryManager) beginBatch() {
	d.mu.Lock()
	d.batchDepth++
	d.mu.Unlock()
}

func (d *deliveryManager) endBatch() {
	d.mu.Lock()
	if d.batchDepth > 0 {
		d.batchDepth--
	}
	if d.batchDepth == 0 && !d.closed {
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *deliveryManager) enqueue(req deliveryRequest) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	slot := d.slots[req.sessionID]
	if slot == nil {
		slot = &deliverySlot{}
		d.slots[req.sessionID] = slot
	}
	// Single slot: a newer delivery replaces an older undelivered one.
	copyReq := req
	if req.meta != nil {
		copyReq.meta = make(map[string]any, len(req.meta))
		for k, v := range req.meta {
			copyReq.meta[k] = v
		}
	}
	slot.pending = &copyReq
	d.enqueued.Add(1)
	if d.batchDepth == 0 {
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *deliveryManager) cancel(sessionID string) {
	d.mu.Lock()
	slot := d.slots[sessionID]
	if slot != nil {
		slot.pending = nil
		if !slot.inFlight {
			delete(d.slots, sessionID)
		}
	}
	delete(d.lastSend, sessionID)
	d.cond.Broadcast()
	d.mu.Unlock()
}

func (d *deliveryManager) spacingReadyLocked(sessionID string, subscriptionID uint64, now time.Time) bool {
	if d.minInterval <= 0 {
		return true
	}
	rec, ok := d.lastSend[sessionID]
	if !ok || rec.subscriptionID != subscriptionID {
		return true
	}
	return now.Sub(rec.at) >= d.minInterval
}

func (d *deliveryManager) markSendStart(sessionID string, subscriptionID uint64) {
	d.mu.Lock()
	d.lastSend[sessionID] = sendRecord{subscriptionID: subscriptionID, at: time.Now()}
	d.mu.Unlock()
}

func (d *deliveryManager) armWakeLocked(deadline time.Time) {
	if d.closed {
		return
	}
	if d.wakeTimer != nil && !d.wakeAt.IsZero() && !deadline.Before(d.wakeAt) {
		return
	}
	if d.wakeTimer != nil {
		d.wakeTimer.Stop()
	}
	delay := time.Until(deadline)
	if delay < 0 {
		delay = 0
	}
	d.wakeSeq++
	seq := d.wakeSeq
	d.wakeAt = deadline
	d.wakeTimer = time.AfterFunc(delay, func() {
		d.mu.Lock()
		if d.wakeSeq == seq {
			d.wakeAt = time.Time{}
			d.wakeTimer = nil
			d.cond.Broadcast()
		}
		d.mu.Unlock()
	})
}

func (d *deliveryManager) worker() {
	defer d.wg.Done()
	for {
		d.mu.Lock()
		var batch []deliveryRequest
		for {
			if d.closed {
				d.mu.Unlock()
				return
			}
			if d.roundActive || d.batchDepth > 0 {
				d.cond.Wait()
				continue
			}
			now := time.Now()
			var earliest time.Time
			for sid, slot := range d.slots {
				if slot.inFlight || slot.pending == nil {
					continue
				}
				req := *slot.pending
				if !req.closed && !d.spacingReadyLocked(sid, req.subscriptionID, now) {
					due := d.lastSend[sid].at.Add(d.minInterval)
					if earliest.IsZero() || due.Before(earliest) {
						earliest = due
					}
					continue
				}
				slot.pending = nil
				slot.inFlight = true
				batch = append(batch, req)
			}
			if len(batch) > 0 {
				d.roundActive = true
				break
			}
			if !earliest.IsZero() {
				d.armWakeLocked(earliest)
			}
			d.cond.Wait()
		}
		d.mu.Unlock()

		d.deliverBatch(batch)

		d.mu.Lock()
		for _, req := range batch {
			slot := d.slots[req.sessionID]
			if slot == nil {
				continue
			}
			slot.inFlight = false
			if slot.pending == nil {
				delete(d.slots, req.sessionID)
			}
		}
		d.roundActive = false
		d.cond.Broadcast()
		d.mu.Unlock()
	}
}

func (d *deliveryManager) deliverBatch(batch []deliveryRequest) {
	var normal, closing []deliveryRequest
	for _, req := range batch {
		exists, closed, stdio, streamOpen := d.svc.sessions.sessionDeliveryInfo(req.sessionID)
		if !exists || closed {
			d.skipped.Add(1)
			continue
		}
		// Skip notifications while no standalone SSE stream is open for an
		// HTTP session: the SDK transport has nowhere to buffer them and the
		// client re-reads on reconnect.
		if !stdio && streamOpen == 0 {
			d.skipped.Add(1)
			continue
		}
		if req.closed {
			closing = append(closing, req)
		} else {
			normal = append(normal, req)
		}
	}
	if len(normal) > 0 {
		d.svc.runDeliveryRound(normal, false)
	}
	if len(closing) > 0 {
		d.svc.runDeliveryRound(closing, true)
	}
}

// deadlineWriter bounds each SSE write with a deadline so a stalled client
// cannot block the transport forever. The sender also enforces max_send_block.
type deadlineWriter struct {
	http.ResponseWriter
	timeout   time.Duration
	mu        sync.Mutex
	aborted   bool
	abortCh   chan struct{}
	abortOnce sync.Once
}

func newDeadlineWriter(w http.ResponseWriter, timeout time.Duration) *deadlineWriter {
	return &deadlineWriter{ResponseWriter: w, timeout: timeout, abortCh: make(chan struct{})}
}

func (w *deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *deadlineWriter) WriteHeader(code int) { w.ResponseWriter.WriteHeader(code) }

func (w *deadlineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	aborted := w.aborted
	timeout := w.timeout
	w.mu.Unlock()
	rc := http.NewResponseController(w.ResponseWriter)
	if aborted {
		_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
		return 0, errors.New("stream write aborted")
	}
	if timeout > 0 {
		if err := rc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			// Without write deadlines the underlying write cannot be
			// interrupted safely, so fail closed instead of leaking a
			// blocked writer goroutine.
			return 0, errors.New("stream writer does not support write deadlines")
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w *deadlineWriter) Flush() {
	w.mu.Lock()
	aborted := w.aborted
	timeout := w.timeout
	w.mu.Unlock()
	rc := http.NewResponseController(w.ResponseWriter)
	if aborted {
		_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
		return
	}
	if timeout > 0 {
		if err := rc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return
		}
	}
	_ = rc.Flush()
}

// supportsWriteDeadline reports whether writes to w can be interrupted by an
// HTTP write deadline. GET streams are rejected when they cannot be.
func supportsWriteDeadline(w http.ResponseWriter) bool {
	return http.NewResponseController(w).SetWriteDeadline(time.Time{}) == nil
}

func (w *deadlineWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *deadlineWriter) Abort() {
	w.mu.Lock()
	w.aborted = true
	w.mu.Unlock()
	w.abortOnce.Do(func() { close(w.abortCh) })
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(-time.Second))
}
