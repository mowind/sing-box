package tsubasa

import (
	"crypto/mlkem"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
)

const (
	pqFrame    = HSPadTo - Overhead // 100: so that the datagram is a handshake's size
	pqFrameMax = HSMax - Overhead   // 252: the largest a handshake datagram is
	pqSymbol   = pqFrame - KEMHdr - 2

	pqExtra = 8 // repairs past n, the most a decoder takes
)

var (
	ErrNotReady  = errors.New("tsubasa: the post-quantum exchange has not finished")
	ErrFirstKeys = errors.New("tsubasa: frame under the wrong keys for a post-quantum session")
)

type pqSender struct {
	frames [][]byte
	n      int
	next   int
}

func newPQSender(blob []byte, source, repair uint8) *pqSender {
	n := (len(blob) + pqSymbol - 1) / pqSymbol
	padded := make([]byte, n*pqSymbol)
	copy(padded, blob)
	s := &pqSender{n: n}
	enc := fec.NewEncoder()
	for i := 0; i < n; i++ {
		src := padded[i*pqSymbol : (i+1)*pqSymbol]
		enc.AddSource(src)
		f, err := BuildKEMFrame(source, uint8(n), uint8(i), 0, src, pqPad())
		if err != nil {
			panic(err)
		}
		s.frames = append(s.frames, f)
	}
	metas, coded := enc.Seal(n + pqExtra)
	for i, m := range metas {
		f, err := BuildKEMFrame(repair, uint8(n), 0, m.Seed, coded[i], pqPad())
		if err != nil {
			panic(err)
		}
		s.frames = append(s.frames, f)
	}
	return s
}

func (s *pqSender) take(m int) [][]byte {
	out := make([][]byte, 0, m)
	for ; m > 0; m-- {
		out = append(out, s.frames[s.next%len(s.frames)])
		s.next++
	}
	return out
}

type pqReceiver struct {
	n, size        int
	source, repair uint8
	dec            *fec.Decoder
	got            map[int][]byte
	seen           map[uint32]struct{}
}

func newPQReceiver(size int, source, repair uint8) *pqReceiver {
	return &pqReceiver{
		n:      (size + pqSymbol - 1) / pqSymbol,
		size:   size,
		source: source,
		repair: repair,
		dec:    fec.NewDecoder(1),
		got:    make(map[int][]byte),
		seen:   make(map[uint32]struct{}),
	}
}

func (r *pqReceiver) add(f Frame) bool {
	if int(f.KEMN) != r.n || len(r.got) == r.n {
		return len(r.got) == r.n
	}
	var out []fec.Recovered
	switch f.KEMKind {
	case r.source:
		if len(f.Data) != pqSymbol || int(f.KEMIdx) >= r.n {
			return false
		}
		if _, have := r.got[int(f.KEMIdx)]; have {
			return false
		}
		out = r.dec.AddSource(0, int(f.KEMIdx), f.Data)
	case r.repair:
		if len(f.Data) != pqSymbol+2 {
			return false
		}
		r.seen[f.KEMSeed] = struct{}{}
		out = r.dec.AddRepair(fec.RepairMeta{Gen: 0, K: uint16(r.n), E: uint16(len(f.Data)), Seed: f.KEMSeed}, f.Data)
	}
	for _, rec := range out {
		if rec.Idx < r.n && len(rec.Payload) == pqSymbol {
			r.got[rec.Idx] = rec.Payload
		}
	}
	return len(r.got) == r.n
}

func (r *pqReceiver) held() int {
	if len(r.got) == r.n {
		return r.n
	}
	return min(len(r.got)+len(r.seen), r.n-1)
}

func (r *pqReceiver) blob() []byte {
	b := make([]byte, 0, r.n*pqSymbol)
	for i := 0; i < r.n; i++ {
		b = append(b, r.got[i]...)
	}
	return b[:r.size]
}

type pqState struct {
	mu sync.Mutex

	initiator bool
	dk        *mlkem.DecapsulationKey768
	key       []byte
	try       uint8

	out *pqSender
	in  *pqReceiver

	done      atomic.Bool
	confirmed atomic.Bool
	answered  map[uint8]bool
	failed    error

	lossless bool
}

// pqPad draws the length one frame of the exchange is padded to. The padding is
// inside the encryption and a receiver ignores it, so this asks nothing of the
// other end.
func pqPad() int { return pqFrame + mrand.IntN(pqFrameMax-pqFrame+1) }

// flight is how many symbols the first sending of a key or a ciphertext is: the
// sources, as many repairs, and up to pqExtra/2 repairs more, drawn, so that the
// flight is not of one length either. Any n symbols rebuild what was cut, so the
// receiver is told nothing about the count.
func (p *pqState) flight() int {
	if p.lossless {
		return p.out.n
	}
	return 2*p.out.n + mrand.IntN(pqExtra/2+1)
}

// SetLossless says that the wire under the link is a stream, which loses
// nothing and waits twice as long each time to send again what it must: a
// question is waited on so too, never longer than most. Call it before the
// link is used.
func (l *Link) SetLossless(most time.Duration) {
	if l.pq != nil {
		l.pq.lossless = true
	}
	l.ps.lossless, l.ps.waitMost = true, most
}

// Lateness is, of a stream's reports whose round trip was sampled, how many
// came later than an answer's time: what the next session over the same way
// starts from (SeedLateness).
func (l *Link) Lateness() (late, answers uint64) {
	l.ps.mu.Lock()
	defer l.ps.mu.Unlock()
	return l.ps.send[0].late, l.ps.send[0].answers
}

// SeedLateness has the link start from what an earlier session over the same
// way counted. Call it before the link is used.
func (l *Link) SeedLateness(late, answers uint64) {
	l.ps.mu.Lock()
	l.ps.send[0].late, l.ps.send[0].answers = late, answers
	l.ps.mu.Unlock()
}

func (l *Link) PQInitiate() ([][]byte, error) {
	if l.pq == nil {
		return nil, nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	if l.pq.initiator {
		return nil, errors.New("tsubasa: the post-quantum exchange was begun already")
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	p := l.pq
	p.initiator, p.dk, p.key = true, dk, dk.EncapsulationKey().Bytes()
	p.out = newPQSender(p.key, KEMKeySource, KEMKeyRepair)
	p.in = newPQReceiver(mlkem.CiphertextSize768, KEMCipherSource, KEMCipherRepair)
	return l.sealInitial(p.out.take(p.flight())), nil
}

func (l *Link) PQPending() bool {
	return l.pq != nil && !l.pq.done.Load()
}

func (l *Link) PQErr() error {
	if l.pq == nil {
		return nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	return l.pq.failed
}

func (l *Link) PQTick() [][]byte {
	if l.pq == nil {
		return nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	p := l.pq
	if !p.initiator || p.done.Load() {
		return nil
	}
	var frames [][]byte
	held := p.in.held()
	if held == 0 {
		frames = p.out.take((p.out.n + 1) / 2)
	}
	p.try++
	have, err := BuildKEMFrame(KEMHave, uint8(held), p.try, 0, nil, pqPad())
	if err != nil {
		panic(err)
	}
	return l.sealInitial(append(frames, have))
}

func (l *Link) sealInitial(frames [][]byte) [][]byte {
	out := make([][]byte, len(frames))
	for i, f := range frames {
		out[i] = l.sess.SealInitial(f)
	}
	return out
}

func (l *Link) pqHandle(f Frame) [][]byte {
	p := l.pq
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed != nil {
		return nil
	}
	switch f.KEMKind {
	case KEMKeySource, KEMKeyRepair:
		if p.initiator || p.done.Load() {
			return nil
		}
		if p.in == nil {
			p.in = newPQReceiver(mlkem.EncapsulationKeySize768, KEMKeySource, KEMKeyRepair)
		}
		if !p.in.add(f) {
			return nil
		}
		key := p.in.blob()
		ek, err := mlkem.NewEncapsulationKey768(key)
		if err != nil {
			p.failed = err
			return nil
		}
		shared, ct := ek.Encapsulate()
		if err := l.sess.Upgrade(shared, append(key, ct...)); err != nil {
			p.failed = err
			return nil
		}
		p.out = newPQSender(ct, KEMCipherSource, KEMCipherRepair)
		p.in, p.answered = nil, make(map[uint8]bool)
		p.done.Store(true)
		return l.sealInitial(p.out.take(p.flight()))

	case KEMHave:
		if p.initiator || !p.done.Load() || p.out == nil || p.answered[f.KEMIdx] {
			return nil
		}
		p.answered[f.KEMIdx] = true
		missing := p.out.n - int(f.KEMN)
		if missing <= 0 {
			return nil
		}
		return l.sealInitial(p.out.take(missing + 2))

	case KEMCipherSource, KEMCipherRepair:
		if !p.initiator || p.done.Load() {
			return nil
		}
		if !p.in.add(f) {
			return nil
		}
		ct := p.in.blob()
		shared, err := p.dk.Decapsulate(ct)
		if err != nil {
			p.failed = err
			return nil
		}
		if err := l.sess.Upgrade(shared, append(append([]byte(nil), p.key...), ct...)); err != nil {
			p.failed = err
			return nil
		}
		p.dk, p.out, p.in = nil, nil, nil
		p.done.Store(true)
		return [][]byte{l.Keepalive()}
	}
	return nil
}

func (p *pqState) confirm() {
	if p.confirmed.Load() {
		return
	}
	p.mu.Lock()
	if p.done.Load() {
		p.out, p.answered = nil, nil
		p.confirmed.Store(true)
	}
	p.mu.Unlock()
}
