package clashapi

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/log"
)

const defaultLogRingCapacity = 500

type RingLogEntry struct {
	Seq     uint64    `json:"seq"`
	Type    string    `json:"type"`
	Time    time.Time `json:"time"`
	Payload string    `json:"payload"`
	level   log.Level
}

type logRing struct {
	mu      sync.Mutex
	cap     int
	nextSeq uint64
	entries []RingLogEntry
}

func newLogRing(capacity int) *logRing {
	if capacity <= 0 {
		capacity = defaultLogRingCapacity
	}
	return &logRing{
		cap:     capacity,
		entries: make([]RingLogEntry, 0, min(capacity, 64)),
	}
}

func (r *logRing) Push(entry log.Entry) {
	r.mu.Lock()
	r.nextSeq++
	item := RingLogEntry{
		Seq:     r.nextSeq,
		Type:    log.FormatLevel(entry.Level),
		Time:    time.Now(),
		Payload: entry.Message,
		level:   entry.Level,
	}
	r.entries = append(r.entries, item)
	if len(r.entries) > r.cap {
		drop := len(r.entries) - r.cap
		copy(r.entries, r.entries[drop:])
		r.entries = r.entries[:r.cap]
	}
	r.mu.Unlock()
}

func (r *logRing) After(after uint64, maxLevel log.Level, limit int) (entries []RingLogEntry, next uint64, truncated bool) {
	if limit <= 0 {
		limit = 200
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	next = r.nextSeq
	if len(r.entries) == 0 {
		if after > 0 && after < r.nextSeq {
			truncated = true
		}
		return []RingLogEntry{}, next, truncated
	}
	oldestSeq := r.entries[0].Seq
	if after > 0 && after+1 < oldestSeq {
		truncated = true
	}
	out := make([]RingLogEntry, 0, min(len(r.entries), limit))
	for _, e := range r.entries {
		if e.Seq <= after {
			continue
		}
		if e.level > maxLevel {
			continue
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out, next, truncated
}

func (r *logRing) Tail(limit int, maxLevel log.Level) []RingLogEntry {
	if limit <= 0 {
		limit = 100
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.entries) == 0 {
		return []RingLogEntry{}
	}
	out := make([]RingLogEntry, 0, min(len(r.entries), limit))
	for i := len(r.entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := r.entries[i]
		if e.level > maxLevel {
			continue
		}
		out = append(out, e)
	}
	// Restore chronological order.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (r *logRing) Attach(ctx context.Context, logFactory log.ObservableFactory) func() {
	if logFactory == nil {
		return func() {}
	}
	subscription, done, err := logFactory.Subscribe()
	if err != nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	stopCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopCtx.Done():
				return
			case <-done:
				return
			case entry, ok := <-subscription:
				if !ok {
					return
				}
				r.Push(entry)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			logFactory.UnSubscribe(subscription)
			wg.Wait()
		})
	}
}
