package rstream

import "sync"

type byteQueue struct {
	chunks [][]byte
	head   int
	n      int
}

const queueChunk = 32 << 10

var chunkPool = sync.Pool{New: func() any { b := make([]byte, 0, queueChunk); return &b }}

func (q *byteQueue) len() int { return q.n }

func (q *byteQueue) push(p []byte) {
	q.n += len(p)
	for len(p) > 0 {
		if k := len(q.chunks); k > 0 {
			last := q.chunks[k-1]
			if room := cap(last) - len(last); room > 0 {
				m := min(room, len(p))
				q.chunks[k-1] = append(last, p[:m]...)
				p = p[m:]
				continue
			}
		}
		c := chunkPool.Get().(*[]byte)
		q.chunks = append(q.chunks, (*c)[:0])
	}
}

func (q *byteQueue) appendAt(dst []byte, off, n int) []byte {
	off += q.head
	for _, c := range q.chunks {
		if n == 0 {
			break
		}
		if off >= len(c) {
			off -= len(c)
			continue
		}
		m := min(len(c)-off, n)
		dst = append(dst, c[off:off+m]...)
		n -= m
		off = 0
	}
	return dst
}

func (q *byteQueue) discard(n int) {
	if n > q.n {
		n = q.n
	}
	q.n -= n
	for n > 0 {
		c := q.chunks[0]
		left := len(c) - q.head
		if n < left {
			q.head += n
			return
		}
		n -= left
		q.head = 0
		c = c[:0]
		chunkPool.Put(&c)
		q.chunks[0] = nil
		q.chunks = q.chunks[1:]
	}
	if q.n == 0 && len(q.chunks) > 0 && q.head == len(q.chunks[0]) {
		q.reset()
	}
}

func (q *byteQueue) read(p []byte) int {
	m := min(len(p), q.n)
	q.appendAt(p[:0], 0, m)
	q.discard(m)
	return m
}

func (q *byteQueue) reset() {
	for _, c := range q.chunks {
		c = c[:0]
		chunkPool.Put(&c)
	}
	q.chunks, q.head, q.n = nil, 0, 0
}
