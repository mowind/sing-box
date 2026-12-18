package fec

import (
	"encoding/binary"
	"math"
	"sync"
	"time"
)

var (
	gfExp [512]byte
	gfLog [256]byte
	gfMul [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		la := int(gfLog[a])
		for b := 1; b < 256; b++ {
			gfMul[a][b] = gfExp[la+int(gfLog[b])]
		}
	}
}

func ginv(a byte) byte { return gfExp[255-int(gfLog[a])] }

func addMul(dst, src []byte, c byte) {
	if c == 0 || len(dst) == 0 {
		return
	}
	if c == 1 {
		_ = src[len(dst)-1]
		for i := range dst {
			dst[i] ^= src[i]
		}
		return
	}
	row := &gfMul[c]
	_ = src[len(dst)-1]
	for i := range dst {
		dst[i] ^= row[src[i]]
	}
}

func scale(v []byte, c byte) {
	if c == 1 || len(v) == 0 {
		return
	}
	if c == 0 {
		clear(v)
		return
	}
	row := &gfMul[c]
	for i, s := range v {
		v[i] = row[s]
	}
}

func genCoeffs(seed uint32, n int) []byte {
	s := uint64(seed)<<1 | 1
	out := make([]byte, n)
	for i := range out {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		c := byte(s)
		if c == 0 {
			c = 1
		}
		out[i] = c
	}
	return out
}

func genCoeffsMixed(seed uint32, n int) []byte {
	x := uint64(seed) * 0x9e3779b97f4a7c15
	out := make([]byte, n)
	for i := 0; i < n; i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		z ^= z >> 31
		for j := 0; j < 8 && i+j < n; j++ {
			c := byte(z >> (8 * j))
			if c == 0 {
				c = 1
			}
			out[i+j] = c
		}
	}
	return out
}

func coeffsFor(seed uint32, n int, mixed bool) []byte {
	if mixed {
		return genCoeffsMixed(seed, n)
	}
	return genCoeffs(seed, n)
}

func solve(rows, rhs [][]byte, k, e int) [][]byte {
	a := make([][]byte, len(rows))
	b := make([][]byte, len(rows))
	for i := range rows {
		a[i] = append([]byte(nil), rows[i]...)
		b[i] = append([]byte(nil), rhs[i]...)
	}
	pivotRow := make([]int, k)
	for i := range pivotRow {
		pivotRow[i] = -1
	}
	r := 0
	for col := 0; col < k && r < len(a); col++ {
		sel := -1
		for i := r; i < len(a); i++ {
			if a[i][col] != 0 {
				sel = i
				break
			}
		}
		if sel == -1 {
			continue
		}
		a[r], a[sel] = a[sel], a[r]
		b[r], b[sel] = b[sel], b[r]
		inv := ginv(a[r][col])
		scale(a[r], inv)
		scale(b[r], inv)
		for i := 0; i < len(a); i++ {
			if i != r && a[i][col] != 0 {
				f := a[i][col]
				addMul(a[i], a[r], f)
				addMul(b[i], b[r], f)
			}
		}
		pivotRow[col] = r
		r++
	}
	sol := make([][]byte, k)
	for col := 0; col < k; col++ {
		if pivotRow[col] == -1 {
			return nil
		}
		sol[col] = b[pivotRow[col]]
	}
	return sol
}

const (
	symLenHdr   = 2
	SymOverhead = symLenHdr
	MaxGenK     = 1024
	MaxSymE     = 65535
)

type RepairMeta struct {
	Gen   uint32
	K     uint16
	E     uint16
	Seed  uint32
	Mixed bool
}

type Recovered struct {
	Gen           uint32
	Idx           int
	Payload       []byte
	Reconstructed bool
}

type Encoder struct {
	gen uint32
	cur [][]byte

	keepGens, keepBytes int
	keepAge             time.Duration
	kept                []sealedGen
	keptHead, keptBytes int
	now                 func() time.Time
	Mixed               bool
}

type sealedGen struct {
	gen   uint32
	src   [][]byte
	e     int
	nextR int
	bytes int
	at    time.Time
}

func NewEncoder() *Encoder { return &Encoder{now: time.Now} }

func (e *Encoder) SetRetention(gens, maxBytes int, maxAge time.Duration) {
	if gens <= 0 {
		e.keepGens, e.keepBytes, e.keepAge, e.kept, e.keptHead, e.keptBytes = 0, 0, 0, nil, 0, 0
		return
	}
	e.keepGens, e.keepBytes, e.keepAge = gens, maxBytes, maxAge
	e.trimKept()
}

func (e *Encoder) Expire() { e.trimKept() }

func (e *Encoder) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

func (e *Encoder) AddSource(payload []byte) (gen uint32, idx int) {
	gen, idx = e.gen, len(e.cur)
	e.cur = append(e.cur, append([]byte(nil), payload...))
	return gen, idx
}

func (e *Encoder) Pending() int { return len(e.cur) }

func (e *Encoder) Seal(n int) (metas []RepairMeta, coded [][]byte) {
	k := len(e.cur)
	if k == 0 {
		return nil, nil
	}
	if n < 0 {
		n = 0
	}
	E := symbolSize(e.cur)
	if n > 0 {
		tmp := make([]byte, E)
		for r := 0; r < n; r++ {
			m, c := encodeRepair(e.gen, r, e.cur, E, tmp, e.Mixed)
			metas = append(metas, m)
			coded = append(coded, c)
		}
	}
	if e.keepGens > 0 {
		sg := sealedGen{gen: e.gen, src: e.cur, e: E, nextR: n, at: e.clock()}
		for _, s := range e.cur {
			sg.bytes += len(s)
		}
		e.kept = append(e.kept, sg)
		e.keptBytes += sg.bytes
		e.cur = nil
		e.trimKept()
	} else {
		e.cur = e.cur[:0]
	}
	e.gen++
	return metas, coded
}

func (e *Encoder) MoreRepairs(gen uint32, n int) (metas []RepairMeta, coded [][]byte) {
	e.trimKept()
	sg := e.keptGen(gen)
	if sg == nil {
		return nil, nil
	}
	if room := len(sg.src) + 8 - sg.nextR; n > room {
		n = room
	}
	if n <= 0 {
		return nil, nil
	}
	tmp := make([]byte, sg.e)
	for i := 0; i < n; i++ {
		m, c := encodeRepair(sg.gen, sg.nextR, sg.src, sg.e, tmp, e.Mixed)
		sg.nextR++
		metas = append(metas, m)
		coded = append(coded, c)
	}
	return metas, coded
}

func (e *Encoder) Kept(gen uint32) (k int, ok bool) {
	sg := e.keptGen(gen)
	if sg == nil {
		return 0, false
	}
	return len(sg.src), true
}

func (e *Encoder) keptGen(gen uint32) *sealedGen {
	live := len(e.kept) - e.keptHead
	if live <= 0 {
		return nil
	}
	off := gen - e.kept[e.keptHead].gen
	if off >= uint32(live) {
		return nil
	}
	sg := &e.kept[e.keptHead+int(off)]
	if e.keepAge > 0 && e.clock().Sub(sg.at) > e.keepAge {
		return nil
	}
	return sg
}

func (e *Encoder) trimKept() {
	var now time.Time
	if e.keepAge > 0 {
		now = e.clock()
	}
	for live := len(e.kept) - e.keptHead; live > 0 && (live > e.keepGens || (e.keepBytes > 0 && e.keptBytes > e.keepBytes) ||
		(e.keepAge > 0 && now.Sub(e.kept[e.keptHead].at) > e.keepAge)); live-- {
		e.keptBytes -= e.kept[e.keptHead].bytes
		e.kept[e.keptHead] = sealedGen{}
		e.keptHead++
	}
	if e.keptHead > 0 && e.keptHead >= len(e.kept)-e.keptHead {
		e.kept = append(e.kept[:0], e.kept[e.keptHead:]...)
		e.keptHead = 0
	}
}

func symbolSize(src [][]byte) int {
	E := 0
	for _, s := range src {
		if l := len(s) + symLenHdr; l > E {
			E = l
		}
	}
	return E
}

func repairSeed(gen uint32, r int) uint32 {
	z := uint64(gen)<<32 | uint64(uint32(r))
	z = (z ^ z>>33) * 0xff51afd7ed558ccd
	z = (z ^ z>>33) * 0xc4ceb9fe1a85ec53
	z ^= z >> 33
	return uint32(z)
}

func encodeRepair(gen uint32, r int, src [][]byte, E int, tmp []byte, mixed bool) (RepairMeta, []byte) {
	k := len(src)
	seed := repairSeed(gen, r)
	c := make([]byte, E)
	coeffs := coeffsFor(seed, k, mixed)
	tmp = tmp[:E]
	for i, s := range src {
		binary.BigEndian.PutUint16(tmp[0:symLenHdr], uint16(len(s)))
		copy(tmp[symLenHdr:], s)
		clear(tmp[symLenHdr+len(s):])
		addMul(c, tmp, coeffs[i])
	}
	return RepairMeta{Gen: gen, K: uint16(k), E: uint16(E), Seed: seed, Mixed: mixed}, c
}

func ResidualLoss(p float64, k, r int) float64 {
	if k <= 0 || p <= 0 {
		return 0
	}
	if r < 0 {
		r = 0
	}
	if p >= 1 {
		return 1
	}
	n := k + r
	lp, lq := math.Log(p), math.Log1p(-p)
	lgN, _ := math.Lgamma(float64(n + 1))
	s := 0.0
	for j := r + 1; j <= n; j++ {
		lgJ, _ := math.Lgamma(float64(j + 1))
		lgR, _ := math.Lgamma(float64(n - j + 1))
		s += math.Exp(lgN-lgJ-lgR+float64(j)*lp+float64(n-j)*lq) * float64(j)
	}
	return s / float64(n)
}

func RepairsFor(p float64, k int, target float64, minR, maxR int) int {
	if maxR < 0 {
		maxR = 0
	}
	if minR > maxR {
		minR = maxR
	}
	if minR < 0 {
		minR = 0
	}
	lo, hi := minR, maxR
	for lo < hi {
		mid := lo + (hi-lo)/2
		if ResidualLoss(p, k, mid) <= target {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func WilsonUpper(p float64, n int, z float64) float64 {
	if n <= 0 {
		return p
	}
	if p < 0 {
		p = 0
	} else if p > 1 {
		p = 1
	}
	nf, z2 := float64(n), z*z
	centre := p + z2/(2*nf)
	margin := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf))
	u := (centre + margin) / (1 + z2/nf)
	if u > 1 {
		u = 1
	}
	return u
}

type GenOutcome struct {
	K         int
	Sources   int
	Repairs   int
	Solved    bool
	Recovered bool
	Age       time.Duration
}

type Decoder struct {
	gens    map[uint32]*genState
	order   []uint32
	maxGens int
	maxAge  time.Duration
	now     func() time.Time

	retired     map[uint32]*retiredGen
	retiredList []uint32
	newest      uint32
	seen        bool

	lmu              sync.Mutex
	lossExp, lossRcv int
	avgK, avgK2      float64

	rebuilt []*genState
	genHook func(GenOutcome)
}

func (d *Decoder) SetGenHook(fn func(GenOutcome)) {
	d.genHook = fn
}

type genState struct {
	k, e      int
	known     bool
	have      map[int][]byte
	repairs   []repairRow
	repairIDs map[uint32]struct{}
	delivered map[int]bool
	solved    bool
	recovered bool
	counted   bool
	arrived   int
	seen      []uint64
	nRepairs  int
	solvedAt  time.Time
	opened    time.Time
	last      time.Time
}

func (gs *genState) arrive(idx int) {
	w := idx / 64
	for len(gs.seen) <= w {
		gs.seen = append(gs.seen, 0)
	}
	if bit := uint64(1) << (idx % 64); gs.seen[w]&bit == 0 {
		gs.seen[w] |= bit
		gs.arrived++
	}
}

const lateGrace = 200 * time.Millisecond

func (d *Decoder) sweep(now time.Time) {
	for len(d.rebuilt) > 0 && now.Sub(d.rebuilt[0].solvedAt) >= lateGrace {
		d.finalize(d.rebuilt[0])
		d.rebuilt[0] = nil
		d.rebuilt = d.rebuilt[1:]
	}
}

func (d *Decoder) finalize(gs *genState) {
	if gs.counted {
		return
	}
	if !gs.known {
		gs.counted = true
		d.lmu.Lock()
		if k := int(d.avgK + 0.5); k > 0 {
			charge := k
			if gs.arrived > charge {
				charge = gs.arrived
			}
			d.lossExp += charge
			d.lossRcv += gs.arrived
			d.decayLocked()
		}
		d.lmu.Unlock()
		if d.genHook != nil {
			d.genHook(GenOutcome{K: 0, Sources: gs.arrived, Repairs: gs.nRepairs})
		}
		return
	}
	gs.counted = true
	d.lmu.Lock()
	d.lossExp += gs.k
	d.lossRcv += min(gs.arrived, gs.k)
	d.decayLocked()
	d.lmu.Unlock()
	if d.genHook != nil {
		var age time.Duration
		if gs.recovered && !gs.opened.IsZero() && !gs.solvedAt.IsZero() {
			age = gs.solvedAt.Sub(gs.opened)
		}
		d.genHook(GenOutcome{
			K:         gs.k,
			Sources:   gs.arrived,
			Repairs:   gs.nRepairs,
			Solved:    gs.solved,
			Recovered: gs.recovered,
			Age:       age,
		})
	}
}

func (d *Decoder) Loss() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l
}

func (d *Decoder) LossSample() (loss float64, symbols int) {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0, 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l, d.lossExp
}

func (d *Decoder) SourceK() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.avgK == 0 {
		return 0
	}
	return d.avgK2 / d.avgK
}

func (d *Decoder) decayLocked() {
	if d.lossExp > 4096 {
		d.lossExp /= 2
		d.lossRcv /= 2
	}
}

func (d *Decoder) observeK(k int) {
	kf := float64(k)
	d.lmu.Lock()
	if d.avgK == 0 {
		d.avgK, d.avgK2 = kf, kf*kf
	} else {
		d.avgK += (kf - d.avgK) / 64
		d.avgK2 += (kf*kf - d.avgK2) / 64
	}
	d.lmu.Unlock()
}

type repairRow struct {
	seed  uint32
	coded []byte
	mixed bool
}

func NewDecoder(maxGens int) *Decoder {
	if maxGens <= 0 {
		maxGens = 64
	}
	return &Decoder{
		gens:    make(map[uint32]*genState),
		maxGens: maxGens,
		retired: make(map[uint32]*retiredGen),
		now:     time.Now,
	}
}

func (d *Decoder) SetRetention(maxGens int, maxAge time.Duration) {
	if maxGens <= 0 {
		maxGens = 64
	}
	d.maxGens, d.maxAge = maxGens, maxAge
	d.retireOld(d.now())
}

func (d *Decoder) Expire() {
	now := d.now()
	d.sweep(now)
	d.retireOld(now)
}

func (d *Decoder) Newest() (uint32, bool) { return d.newest, d.seen }

func (d *Decoder) gen(g uint32) *genState {
	if gs := d.gens[g]; gs != nil {
		return gs
	}
	if _, gone := d.retired[g]; gone {
		return nil
	}
	now := d.now()
	gs := &genState{
		have:      make(map[int][]byte),
		repairIDs: make(map[uint32]struct{}),
		delivered: make(map[int]bool),
		opened:    now,
		last:      now,
	}
	d.gens[g] = gs
	d.order = append(d.order, g)
	if !d.seen || g > d.newest {
		d.newest, d.seen = g, true
	}
	d.retireOld(now)
	return gs
}

func (d *Decoder) retireOld(now time.Time) {
	for len(d.order) > 0 {
		old := d.order[0]
		gs := d.gens[old]
		stale := d.maxAge > 0 && gs != nil && now.Sub(gs.opened) > d.maxAge
		if len(d.order) <= d.maxGens && !stale {
			return
		}
		d.order = d.order[1:]
		if gs != nil {
			d.finalize(gs)
			delete(d.gens, old)
		}
		d.retired[old] = retire(gs)
		d.retiredList = append(d.retiredList, old)
		if len(d.retiredList) > 4*d.maxGens {
			delete(d.retired, d.retiredList[0])
			d.retiredList = d.retiredList[1:]
		}
	}
}

type Shortfall struct {
	Gen    uint32
	Have   int
	K      int
	Age    time.Duration
	Idle   time.Duration
	Unseen bool
}

func (d *Decoder) Shortfalls(max int) []Shortfall {
	if max <= 0 || len(d.order) == 0 {
		return nil
	}
	now := d.now()
	low := d.newest
	for _, g := range d.order {
		if g < low {
			low = g
		}
	}
	if span := uint32(4 * d.maxGens); d.newest-low > span {
		low = d.newest - span
	}
	var out []Shortfall
	for g := low; len(out) < max; g++ {
		if gs := d.gens[g]; gs != nil {
			if !gs.solved {
				out = append(out, Shortfall{
					Gen:  g,
					Have: len(gs.have) + len(gs.repairs),
					K:    gs.k,
					Age:  now.Sub(gs.opened),
					Idle: now.Sub(gs.last),
				})
			}
		} else if _, gone := d.retired[g]; !gone {
			out = append(out, Shortfall{Gen: g, Unseen: true})
		}
		if g == d.newest {
			break
		}
	}
	return out
}

func (d *Decoder) AddSource(gen uint32, idx int, payload []byte) []Recovered {
	if idx < 0 || idx >= MaxGenK {
		return nil
	}
	d.sweep(d.now())
	gs := d.gen(gen)
	if gs == nil {
		if rg := d.retired[gen]; rg != nil && rg.take(idx) {
			return []Recovered{{Gen: gen, Idx: idx, Payload: append([]byte(nil), payload...)}}
		}
		return nil
	}
	if gs.known && idx >= gs.k {
		return nil
	}
	if gs.solved {
		gs.arrive(idx)
		return nil
	}
	gs.last = d.now()
	var out []Recovered
	if !gs.delivered[idx] {
		gs.arrive(idx)
		gs.have[idx] = append([]byte(nil), payload...)
		gs.delivered[idx] = true
		out = append(out, Recovered{Gen: gen, Idx: idx, Payload: append([]byte(nil), payload...)})
	}
	return append(out, d.trySolve(gen, gs)...)
}

func (d *Decoder) AddRepair(m RepairMeta, coded []byte) []Recovered {
	k, e := int(m.K), int(m.E)
	if k <= 0 || k > MaxGenK || e <= 0 || e > MaxSymE || len(coded) != e {
		return nil
	}
	d.sweep(d.now())
	gs := d.gen(m.Gen)
	if gs == nil || gs.solved {
		return nil
	}
	if gs.known && (k != gs.k || e != gs.e) {
		return nil
	}
	if _, duplicate := gs.repairIDs[m.Seed]; duplicate {
		return nil
	}
	if len(gs.repairs) >= k+8 {
		return nil
	}
	if !gs.known {
		d.observeK(k)
	}
	gs.known, gs.k, gs.e = true, k, e
	for i := range gs.have {
		if i >= gs.k {
			delete(gs.have, i)
		}
	}
	gs.repairIDs[m.Seed] = struct{}{}
	gs.repairs = append(gs.repairs, repairRow{seed: m.Seed, coded: append([]byte(nil), coded...), mixed: m.Mixed})
	gs.last = d.now()
	return d.trySolve(m.Gen, gs)
}

func (d *Decoder) trySolve(gen uint32, gs *genState) []Recovered {
	if !gs.known || gs.solved {
		return nil
	}
	if len(gs.have) >= gs.k {
		gs.solved = true
		d.finalize(gs)
		gs.release()
		return nil
	}
	if len(gs.have)+len(gs.repairs) < gs.k {
		return nil
	}
	missing := make([]int, 0, gs.k-len(gs.have))
	for idx := 0; idx < gs.k; idx++ {
		if _, ok := gs.have[idx]; !ok {
			missing = append(missing, idx)
		}
	}
	m := len(missing)
	if m == 0 {
		gs.solved = true
		d.finalize(gs)
		gs.release()
		return nil
	}
	nRep := len(gs.repairs)
	subRows := make([][]byte, nRep)
	subRHS := make([][]byte, nRep)
	repCoeffs := make([][]byte, nRep)
	for r, rp := range gs.repairs {
		coeffs := coeffsFor(rp.seed, gs.k, rp.mixed)
		repCoeffs[r] = coeffs
		subRHS[r] = append([]byte(nil), rp.coded...)
		row := make([]byte, m)
		for j, missIdx := range missing {
			row[j] = coeffs[missIdx]
		}
		subRows[r] = row
	}
	sym := make([]byte, gs.e)
	for idx, payload := range gs.have {
		if idx >= gs.k || symLenHdr+len(payload) > gs.e {
			continue
		}
		binary.BigEndian.PutUint16(sym[0:symLenHdr], uint16(len(payload)))
		copy(sym[symLenHdr:], payload)
		clear(sym[symLenHdr+len(payload):])
		for r := 0; r < nRep; r++ {
			if c := repCoeffs[r][idx]; c != 0 {
				addMul(subRHS[r], sym, c)
			}
		}
	}

	sol := solve(subRows, subRHS, m, gs.e)
	if sol == nil {
		return nil
	}
	gs.solved, gs.recovered = true, true
	gs.nRepairs, gs.solvedAt = len(gs.repairs), d.now()
	d.rebuilt = append(d.rebuilt, gs)
	var out []Recovered
	for j, idx := range missing {
		if gs.delivered[idx] {
			continue
		}
		n := int(binary.BigEndian.Uint16(sol[j][0:symLenHdr]))
		if symLenHdr+n > len(sol[j]) {
			continue
		}
		gs.delivered[idx] = true
		out = append(out, Recovered{
			Gen:           gen,
			Idx:           idx,
			Reconstructed: true,
			Payload:       append([]byte(nil), sol[j][symLenHdr:symLenHdr+n]...),
		})
	}
	gs.release()
	return out
}

func (gs *genState) release() {
	gs.have, gs.repairs, gs.repairIDs, gs.delivered = nil, nil, nil, nil
}

type retiredGen struct {
	k         int
	all       bool
	delivered []uint64
}

var retiredSolved = &retiredGen{all: true}

func retire(gs *genState) *retiredGen {
	if gs == nil {
		return &retiredGen{}
	}
	if gs.solved {
		return retiredSolved
	}
	rg := &retiredGen{}
	if gs.known {
		rg.k = gs.k
	}
	for idx, done := range gs.delivered {
		if done {
			rg.take(idx)
		}
	}
	return rg
}

func (rg *retiredGen) take(idx int) bool {
	if rg.all || idx < 0 || (rg.k > 0 && idx >= rg.k) {
		return false
	}
	w := idx / 64
	for len(rg.delivered) <= w {
		rg.delivered = append(rg.delivered, 0)
	}
	bit := uint64(1) << (idx % 64)
	if rg.delivered[w]&bit != 0 {
		return false
	}
	rg.delivered[w] |= bit
	return true
}
