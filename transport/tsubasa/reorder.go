package tsubasa

import "time"

func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

type pendingReorder struct {
	payload []byte
	at      time.Time
}

type ReorderBuffer struct {
	start    uint32
	next     uint32
	maxDepth int
	hold     time.Duration
	buf      map[uint32]pendingReorder
	oldest   time.Time

	late      time.Duration
	skipped   map[uint32]time.Time
	skipOrder []uint32
}

func NewReorderBuffer(start uint32, maxDepth int, hold time.Duration) *ReorderBuffer {
	if maxDepth < 8 {
		maxDepth = 8
	}
	if hold < time.Millisecond {
		hold = time.Millisecond
	}
	return &ReorderBuffer{
		start:    start,
		next:     start,
		maxDepth: maxDepth,
		hold:     hold,
		buf:      make(map[uint32]pendingReorder),
	}
}

func (b *ReorderBuffer) Push(seq uint32, payload []byte, now time.Time) [][]byte {
	switch {
	case seq == b.next:
		out := [][]byte{payload}
		b.next++
		return append(out, b.drain()...)
	case seqLess(seq, b.next):
		if at, ok := b.skipped[seq]; ok {
			delete(b.skipped, seq)
			if now.Sub(at) <= b.late {
				return [][]byte{payload}
			}
		}
		return nil
	default:
		if _, ok := b.buf[seq]; !ok {
			if len(b.buf) == 0 || b.oldest.IsZero() {
				b.oldest = now
			}
			b.buf[seq] = pendingReorder{payload, now}
		}
		if len(b.buf) >= b.maxDepth {
			return b.skipToFirst(now)
		}
		return nil
	}
}

func (b *ReorderBuffer) Flush(now time.Time) [][]byte {
	if len(b.buf) == 0 {
		return nil
	}
	if now.Sub(b.oldest) < b.hold {
		return nil
	}
	return b.skipToFirst(now)
}

func (b *ReorderBuffer) Pending() int { return len(b.buf) }

func (b *ReorderBuffer) AcceptLate(window time.Duration) {
	b.late = window
	if window <= 0 {
		b.skipped, b.skipOrder = nil, nil
	} else if b.skipped == nil {
		b.skipped = make(map[uint32]time.Time)
	}
}

func (b *ReorderBuffer) Reset() {
	b.next = b.start
	b.oldest = time.Time{}
	clear(b.buf)
	clear(b.skipped)
	b.skipOrder = b.skipOrder[:0]
}

func (b *ReorderBuffer) skipToFirst(now time.Time) [][]byte {
	if len(b.buf) == 0 {
		return nil
	}
	first := b.minSeq()
	b.noteSkipped(b.next, first, now)
	b.next = first
	return b.drain()
}

func (b *ReorderBuffer) noteSkipped(from, to uint32, now time.Time) {
	if b.late <= 0 {
		return
	}
	limit := 4 * b.maxDepth
	if to-from > uint32(limit) {
		from = to - uint32(limit)
	}
	for s := from; s != to; s++ {
		b.skipped[s] = now
		b.skipOrder = append(b.skipOrder, s)
	}
	drop := 0
	for drop < len(b.skipOrder) {
		at, ok := b.skipped[b.skipOrder[drop]]
		if ok && len(b.skipOrder)-drop <= limit && now.Sub(at) <= b.late {
			break
		}
		delete(b.skipped, b.skipOrder[drop])
		drop++
	}
	if drop > 0 {
		b.skipOrder = append(b.skipOrder[:0], b.skipOrder[drop:]...)
	}
}

func (b *ReorderBuffer) drain() [][]byte {
	var out [][]byte
	for {
		p, ok := b.buf[b.next]
		if !ok {
			break
		}
		out = append(out, p.payload)
		delete(b.buf, b.next)
		b.next++
	}
	b.refreshOldest()
	return out
}

func (b *ReorderBuffer) minSeq() uint32 {
	first := true
	var min uint32
	for s := range b.buf {
		if first || seqLess(s, min) {
			min, first = s, false
		}
	}
	return min
}

func (b *ReorderBuffer) refreshOldest() {
	if len(b.buf) == 0 {
		b.oldest = time.Time{}
		return
	}
	first := true
	var oldest time.Time
	for _, p := range b.buf {
		if first || p.at.Before(oldest) {
			oldest, first = p.at, false
		}
	}
	b.oldest = oldest
}
