package rstream

import (
	"encoding/binary"
	"math"
	"math/bits"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
)

const (
	tailMax      = 64
	tailSpan     = 64
	tailRing     = 128
	recvRing     = 256
	tailMinLoss  = 0.003
	tailFail     = 0.03
	tailBudget   = 0.50
	tailStart    = 16
	tailTauMin   = time.Millisecond
	tailTauStart = 2 * time.Millisecond
	maxTailSets  = 16
	smallPacket  = 512
	smallPerSec  = 50
	repairHeader = 10 + 1 + 10 + 8 + 4 + 3
	lossHint     = 64
	lossSpan     = 512
)

type sentRecord struct {
	pn   uint64
	b    []byte
	sent *sentPacket
}

type tailSender struct {
	ring     [tailRing]sentRecord
	pns      []uint64
	due      time.Time
	tau      time.Duration
	sentAt   time.Time
	budget   float64
	lossEWMA float64
	lossSeen int
	repairs  uint64
	rounds   uint64
	early    uint64
	small    float64
	smallAt  time.Time
}

type tailSet struct {
	first, bitmap uint64
	e             int
	repairs       []tailRepair
}

type tailRepair struct {
	seed  uint32
	coded []byte
}

func (t *tailSender) init(mss int) {
	t.tau = tailTauStart
	t.budget = tailStart * float64(mss)
}

func (c *Conn) tailOnSent(p *sentPacket, b []byte, fresh bool, now time.Time) {
	t, pn := &c.tail, p.pn
	t.ring[pn%tailRing] = sentRecord{pn: pn, b: b, sent: p}
	t.pns = append(t.pns, pn)
	for len(t.pns) > tailMax || pn-t.pns[0] >= tailSpan {
		t.pns = t.pns[1:]
	}
	t.budget = min(t.budget+tailBudget*float64(len(b)), 64*float64(len(b)))
	if !fresh {
		return
	}
	t.due = time.Time{}
	if !t.sentAt.IsZero() {
		quarter := max(c.srtt/4, 2*time.Millisecond)
		if now.Sub(t.sentAt) < quarter {
			t.tau = min(2*t.tau, quarter)
			t.early++
		}
		t.sentAt = time.Time{}
	}
}

func (c *Conn) tailOnFate(lost bool) {
	t := &c.tail
	x := 0.0
	if lost {
		x = 1
	}
	if t.lossSeen < lossSpan {
		t.lossSeen++
	}
	t.lossEWMA += (x - t.lossEWMA) / float64(t.lossSeen)
	c.lossPermille.Store(uint32(t.lossEWMA * 1000))
}

func (c *Conn) tailRemembered(loss float64) {
	if loss > 0 && c.tail.lossSeen == 0 {
		c.tail.lossEWMA, c.tail.lossSeen = min(loss, 1), lossHint
		c.lossPermille.Store(uint32(c.tail.lossEWMA * 1000))
	}
}

func (c *Conn) tailOnIdle(now time.Time) {
	t := &c.tail
	if c.cfg.TailRepair && len(t.pns) > 0 && t.due.IsZero() {
		t.due = now.Add(t.tau)
	}
}

func (c *Conn) tailOnTimer(now time.Time, maxPacket int) {
	t := &c.tail
	if t.due.IsZero() || now.Before(t.due) {
		return
	}
	t.due = time.Time{}
	if !t.sentAt.IsZero() {
		t.tau = max(t.tau/2, tailTauMin)
	}
	pns := t.pns
	t.pns = nil
	if t.lossEWMA < tailMinLoss || len(pns) == 0 {
		return
	}
	p := t.lossEWMA
	for _, pn := range pns {
		if r := t.ring[pn%tailRing]; r.pn != pn || r.b == nil {
			return
		}
	}
	e := 0
	for _, pn := range pns {
		e = max(e, (len(t.ring[pn%tailRing].b)+1)/2+fec.SymOverhead)
	}
	t.small = min(t.small+now.Sub(t.smallAt).Seconds()*smallPerSec, smallPerSec)
	t.smallAt = now
	k := len(pns)
	n := repairsFor(p, k)
	if k == 1 && 2*e <= smallPacket && t.small >= 1 {
		t.small--
	} else {
		afford := int(t.budget / float64(2*(e+repairHeader)))
		if repairsFor(p, k) > afford {
			lo, hi := 0, k-1
			for lo < hi {
				mid := (lo + hi + 1) / 2
				if repairsFor(p, mid) <= afford {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			k = lo
		}
		if k == 0 {
			c.note("tail of %d packets: no budget (%.0f bytes)", len(pns), t.budget)
			return
		}
		pns = pns[len(pns)-k:]
		n = repairsFor(p, k)
	}
	first := pns[0]
	var bitmap uint64
	srcs := make([][]byte, 0, 2*k)
	for _, pn := range pns {
		r := &t.ring[pn%tailRing]
		r.sent.repairedAt = now
		c.reo.covered(pn)
		b := r.b
		bitmap |= 1 << (pn - first)
		h := (len(b) + 1) / 2
		srcs = append(srcs, b[:h], b[h:])
	}
	enc := fec.NewEncoder()
	enc.Mixed = true
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(2 * n)
	for i := range metas {
		c.pn++
		b := binary.AppendUvarint(make([]byte, 0, maxPacket), c.pn)
		b = appendRepair(b, first, bitmap, metas[i].Seed, coded[i])
		if len(b) > maxPacket {
			continue
		}
		t.budget -= float64(len(b))
		t.repairs++
		c.emit(now, c.pn, b)
	}
	t.sentAt = now
	t.rounds++
}

func repairsFor(p float64, k int) int {
	if k <= 1 || p >= 1 {
		return k
	}
	if p <= 0 {
		return 1
	}
	lostOfK := binomRow(k, p)
	lo, hi := 1, k
	for lo < hi {
		r := (lo + hi) / 2
		if roundFailsOf(lostOfK, p, r) <= tailFail {
			hi = r
		} else {
			lo = r + 1
		}
	}
	return lo
}

func roundFailsOf(lostOfK []float64, p float64, r int) float64 {
	row := binomRow(2*r, p)
	more := row
	sum := 0.0
	for m := 2 * r; m >= 0; m-- {
		x := row[m]
		more[m] = sum
		sum += x
	}
	fail := 0.0
	for d := 1; d < len(lostOfK); d++ {
		pd := lostOfK[d]
		if pd < 1e-12 {
			continue
		}
		if m := 2*r - 2*d; m < 0 {
			fail += pd
		} else {
			fail += pd * more[m]
		}
	}
	return fail
}

func binomRow(n int, p float64) []float64 {
	row := make([]float64, n+1)
	step := math.Log(p) - math.Log1p(-p)
	lg := float64(n) * math.Log1p(-p)
	row[0] = math.Exp(lg)
	for i := 0; i < n; i++ {
		lg += math.Log(float64(n-i)/float64(i+1)) + step
		row[i+1] = math.Exp(lg)
	}
	return row
}

func (set *tailSet) covered() []uint64 {
	var pns []uint64
	for i := uint64(0); i < tailSpan; i++ {
		if set.bitmap&(1<<i) != 0 {
			pns = append(pns, set.first+i)
		}
	}
	return pns
}

func (c *Conn) tailOnRepair(f *frame, now time.Time) {
	k := bits.OnesCount64(f.max)
	if k == 0 || k > tailMax || len(f.data) == 0 || f.max&1 == 0 {
		return
	}
	var set *tailSet
	for _, s := range c.tailSets {
		if s.first == f.off && s.bitmap == f.max {
			set = s
		}
	}
	if set == nil {
		if len(c.tailSets) >= maxTailSets {
			c.tailSets = c.tailSets[1:]
		}
		set = &tailSet{first: f.off, bitmap: f.max, e: len(f.data)}
		c.tailSets = append(c.tailSets, set)
	}
	if len(f.data) != set.e || len(set.repairs) >= 2*k {
		return
	}
	set.repairs = append(set.repairs, tailRepair{f.seed, append([]byte(nil), f.data...)})
	c.tailDecode(set, now)
}

func (c *Conn) tailDecode(set *tailSet, now time.Time) {
	pns := set.covered()
	missing := 0
	for _, pn := range pns {
		if !c.recvd.contains(pn) {
			missing++
		} else if r := c.recvRing[pn%recvRing]; r.pn != pn || r.b == nil {
			c.dropTailSet(set)
			return
		}
	}
	if missing == 0 {
		c.dropTailSet(set)
		return
	}
	if len(set.repairs) < 2*missing {
		return
	}
	dec := fec.NewDecoder(1)
	for i, pn := range pns {
		if !c.recvd.contains(pn) {
			continue
		}
		b := c.recvRing[pn%recvRing].b
		h := (len(b) + 1) / 2
		dec.AddSource(0, 2*i, b[:h])
		dec.AddSource(0, 2*i+1, b[h:])
	}
	halves := make(map[int][2][]byte)
	for _, r := range set.repairs {
		for _, got := range dec.AddRepair(fec.RepairMeta{Gen: 0, K: uint16(2 * len(pns)), E: uint16(set.e), Seed: r.seed, Mixed: true}, r.coded) {
			if !got.Reconstructed {
				continue
			}
			h := halves[got.Idx/2]
			h[got.Idx%2] = got.Payload
			halves[got.Idx/2] = h
		}
	}
	rebuilt := 0
	for _, h := range halves {
		if h[0] != nil && h[1] != nil {
			rebuilt++
		}
	}
	if rebuilt == missing {
		c.dropTailSet(set)
	}
	for i, h := range halves {
		if h[0] == nil || h[1] == nil {
			continue
		}
		c.tailRebuilt++
		c.rebuiltReport(pns[i])
		c.onPacket(append(append([]byte(nil), h[0]...), h[1]...), now)
	}
}

type rebuiltReport struct {
	first, bitmap uint64
	left          int
}

const (
	rebuiltRepeat  = 3
	maxRebuiltReps = 8
)

func (c *Conn) rebuiltReport(pn uint64) {
	for i := range c.rebuiltReports {
		r := &c.rebuiltReports[i]
		if pn >= r.first && pn < r.first+64 {
			r.bitmap |= 1 << (pn - r.first)
			r.left = rebuiltRepeat
			return
		}
	}
	if len(c.rebuiltReports) >= maxRebuiltReps {
		c.rebuiltReports = c.rebuiltReports[1:]
	}
	c.rebuiltReports = append(c.rebuiltReports, rebuiltReport{first: pn, bitmap: 1, left: rebuiltRepeat})
}

func (c *Conn) rebuiltSent() {
	keep := c.rebuiltReports[:0]
	for _, r := range c.rebuiltReports {
		if r.left--; r.left > 0 {
			keep = append(keep, r)
		}
	}
	c.rebuiltReports = keep
}

func (c *Conn) onRebuilt(first, bitmap uint64) {
	for _, p := range c.unacked {
		if p == nil || p.pn < first {
			continue
		}
		if p.pn >= first+64 {
			break
		}
		if bitmap&(1<<(p.pn-first)) != 0 {
			p.rebuilt = true
		}
	}
}

func (c *Conn) tailOnData(pn uint64, now time.Time) {
	for _, s := range append([]*tailSet(nil), c.tailSets...) {
		if len(s.repairs) > 0 && pn >= s.first && pn < s.first+tailSpan && s.bitmap&(1<<(pn-s.first)) != 0 {
			c.tailDecode(s, now)
		}
	}
}

func (c *Conn) dropTailSet(set *tailSet) {
	for i, s := range c.tailSets {
		if s == set {
			c.tailSets = append(c.tailSets[:i], c.tailSets[i+1:]...)
			return
		}
	}
}
