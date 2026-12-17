package tsubasa

type Reassembler struct {
	msgs map[uint16]*partialMsg
	cap  int
}

type partialMsg struct {
	seq     uint32
	buf     []byte
	covered []bool
	got     int
}

func NewReassembler(maxInFlight int) *Reassembler {
	if maxInFlight <= 0 {
		maxInFlight = 512
	}
	return &Reassembler{msgs: make(map[uint16]*partialMsg), cap: maxInFlight}
}

func (r *Reassembler) Push(f Frame) ([]byte, bool) {
	if f.Type != TypeFrag {
		return nil, false
	}
	if f.Total == 0 {
		delete(r.msgs, f.MsgID)
		return []byte{}, true
	}
	p := r.msgs[f.MsgID]
	if p == nil || p.seq != f.Seq || len(p.buf) != int(f.Total) {
		p = &partialMsg{
			seq:     f.Seq,
			buf:     make([]byte, f.Total),
			covered: make([]bool, f.Total),
		}
		r.msgs[f.MsgID] = p
		r.evict()
	}
	if int(f.Off)+len(f.Data) > len(p.buf) {
		return nil, false
	}
	start := int(f.Off)
	for i := range f.Data {
		if !p.covered[start+i] {
			p.buf[start+i] = f.Data[i]
			p.covered[start+i] = true
			p.got++
		}
	}
	if p.got >= int(f.Total) {
		delete(r.msgs, f.MsgID)
		return p.buf, true
	}
	return nil, false
}

func (r *Reassembler) evict() {
	for len(r.msgs) > r.cap {
		for id := range r.msgs {
			delete(r.msgs, id)
			break
		}
	}
}
