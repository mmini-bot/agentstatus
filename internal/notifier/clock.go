package notifier

import (
	"sort"
	"sync"
	"time"
)

// Clock supplies monotonic time for coalescing intervals, wall-clock time for
// authorization deadlines and timers that fire on the monotonic timeline.
type Clock interface {
	Now() time.Time
	Wall() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is the subset of *time.Timer used by the notifier.
type Timer interface {
	Stop() bool
}

type realClock struct{}

func (realClock) Now() time.Time  { return time.Now() }
func (realClock) Wall() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) Timer {
	return time.AfterFunc(d, f)
}

// SystemClock is the real wall/monotonic clock.
var SystemClock Clock = realClock{}

type fakeTimer struct {
	deadline time.Time
	seq      uint64
	fn       func()
	stopped  bool
	fired    bool
}

// FakeClock is a deterministic test clock. Advance moves both the monotonic
// timeline and the wall clock and fires due timers in deadline order. JumpWall
// moves only the wall clock, which is used to test clock jumps, and SetNow /
// FireDue allow explicit event-ordering tests.
type FakeClock struct {
	mu     sync.Mutex
	now    time.Time
	wall   time.Time
	seq    uint64
	timers []*fakeTimer
}

// NewFakeClock returns a fake clock set to start.
func NewFakeClock(start time.Time) *FakeClock {
	return &FakeClock{now: start, wall: start}
}

// Now returns the current monotonic time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Wall returns the current wall-clock time.
func (c *FakeClock) Wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

// AfterFunc registers a callback on the fake monotonic timeline.
func (c *FakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d < 0 {
		d = 0
	}
	c.seq++
	t := &fakeTimer{deadline: c.now.Add(d), seq: c.seq, fn: f}
	c.timers = append(c.timers, t)
	return fakeTimerHandle{clock: c, timer: t}
}

type fakeTimerHandle struct {
	clock *FakeClock
	timer *fakeTimer
}

func (h fakeTimerHandle) Stop() bool {
	h.clock.mu.Lock()
	defer h.clock.mu.Unlock()
	if h.timer.stopped || h.timer.fired {
		return false
	}
	h.timer.stopped = true
	return true
}

// Advance moves monotonic and wall time forward by d and fires all timers due
// at the new time in deadline and registration order.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.wall = c.wall.Add(d)
	c.mu.Unlock()
	c.FireDue()
}

// JumpWall moves only the wall clock by d.
func (c *FakeClock) JumpWall(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
}

// SetWall sets the wall clock without touching monotonic time.
func (c *FakeClock) SetWall(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = t
}

// SetNow sets the monotonic timeline without firing timers. It is intended
// for tests that need to deliver an event before a timer that is already due.
func (c *FakeClock) SetNow(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// FireDue runs timers whose deadline is not after the current monotonic time.
func (c *FakeClock) FireDue() {
	for {
		c.mu.Lock()
		var due []*fakeTimer
		remaining := c.timers[:0]
		for _, t := range c.timers {
			if t.stopped {
				continue
			}
			if !t.deadline.After(c.now) {
				t.fired = true
				due = append(due, t)
			} else {
				remaining = append(remaining, t)
			}
		}
		c.timers = remaining
		c.mu.Unlock()
		if len(due) == 0 {
			return
		}
		sort.SliceStable(due, func(i, j int) bool {
			if due[i].deadline.Equal(due[j].deadline) {
				return due[i].seq < due[j].seq
			}
			return due[i].deadline.Before(due[j].deadline)
		})
		for _, t := range due {
			t.fn()
		}
	}
}
