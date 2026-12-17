package rstream

import (
	"encoding/binary"
	"errors"
)

const (
	fStream   = 0x01
	fAck      = 0x02
	fMaxData  = 0x03
	fReset    = 0x04
	fOpen     = 0x05
	fPing     = 0x06
	fRepair   = 0x07
	fRebuilt  = 0x08
	fAckFreq  = 0x09
	fDatagram = 0x0A

	flagFIN = 0x01
)

var errShort = errors.New("rstream: frame truncated")

func putUv(b []byte, v uint64) []byte { return binary.AppendUvarint(b, v) }

type wireReader struct {
	b   []byte
	err error
}

func (r *wireReader) uv() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errShort
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *wireReader) byte() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errShort
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *wireReader) bytes(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

type ackRange struct{ lo, hi uint64 }

type frame struct {
	typ      byte
	id       uint64
	off      uint64
	fin      bool
	data     []byte
	max      uint64
	code     byte
	addr     string
	ranges   []ackRange
	ackDelay uint64
	seed     uint32
}

const streamFrameOverhead = 1 + 1 + 10 + 10 + 10

func appendStreamHeader(b []byte, id, off, n uint64, fin bool) []byte {
	var flags byte
	if fin {
		flags |= flagFIN
	}
	b = append(b, fStream, flags)
	b = putUv(b, id)
	b = putUv(b, off)
	return putUv(b, n)
}

func appendRepair(b []byte, first, covered uint64, seed uint32, coded []byte) []byte {
	b = append(b, fRepair)
	b = putUv(b, first)
	b = binary.BigEndian.AppendUint64(b, covered)
	b = binary.BigEndian.AppendUint32(b, seed)
	b = putUv(b, uint64(len(coded)))
	return append(b, coded...)
}

func appendRebuilt(b []byte, first, bitmap uint64) []byte {
	return putUv(putUv(append(b, fRebuilt), first), bitmap)
}

func appendDatagram(b []byte, id uint64, p []byte) []byte {
	b = putUv(putUv(append(b, fDatagram), id), uint64(len(p)))
	return append(b, p...)
}

func appendOpen(b []byte, id uint64, addr string) []byte {
	b = append(b, fOpen)
	b = putUv(b, id)
	b = append(b, byte(len(addr)))
	return append(b, addr...)
}

func appendMaxData(b []byte, id, max uint64) []byte {
	b = append(b, fMaxData)
	b = putUv(b, id)
	return putUv(b, max)
}

func appendAckFreq(b []byte, seq, every, delayUs uint64) []byte {
	return putUv(putUv(putUv(append(b, fAckFreq), seq), every), delayUs)
}

func appendReset(b []byte, id uint64, code byte) []byte {
	b = append(b, fReset)
	b = putUv(b, id)
	return append(b, code)
}

func appendAck(b []byte, ranges []ackRange, delayUs uint64) []byte {
	b = append(b, fAck)
	b = putUv(b, ranges[0].hi)
	b = putUv(b, delayUs)
	b = putUv(b, uint64(len(ranges)-1))
	b = putUv(b, ranges[0].hi-ranges[0].lo)
	prevLo := ranges[0].lo
	for _, r := range ranges[1:] {
		b = putUv(b, prevLo-r.hi-2)
		b = putUv(b, r.hi-r.lo)
		prevLo = r.lo
	}
	return b
}

func parsePacket(p []byte) (uint64, []frame, error) {
	return parsePacketInto(p, nil)
}

func parsePacketInto(p []byte, dst []frame) (uint64, []frame, error) {
	r := wireReader{b: p}
	pn := r.uv()
	if r.err != nil {
		return 0, nil, r.err
	}
	out := dst[:0]
	for len(r.b) > 0 && r.err == nil {
		f := frame{typ: r.byte()}
		switch f.typ {
		case fStream:
			flags := r.byte()
			f.fin = flags&flagFIN != 0
			f.id = r.uv()
			f.off = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				return 0, nil, errShort
			}
			f.data = r.bytes(int(n))
		case fAck:
			largest := r.uv()
			f.ackDelay = r.uv()
			n := r.uv()
			first := r.uv()
			if r.err != nil || first > largest || n > 256 {
				return 0, nil, errShort
			}
			lo := largest - first
			f.ranges = append(f.ranges, ackRange{lo, largest})
			for i := uint64(0); i < n; i++ {
				gap, ln := r.uv(), r.uv()
				if r.err != nil || lo < gap+2 || lo-gap-2 < ln {
					return 0, nil, errShort
				}
				hi := lo - gap - 2
				lo = hi - ln
				f.ranges = append(f.ranges, ackRange{lo, hi})
			}
		case fMaxData:
			f.id = r.uv()
			f.max = r.uv()
		case fReset:
			f.id = r.uv()
			f.code = r.byte()
		case fOpen:
			f.id = r.uv()
			n := int(r.byte())
			f.addr = string(r.bytes(n))
		case fPing:
		case fRebuilt:
			f.off = r.uv()
			f.max = r.uv()
		case fAckFreq:
			f.id = r.uv()
			f.max = r.uv()
			f.off = r.uv()
		case fDatagram:
			f.id = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				r.err = errShort
				break
			}
			f.data = r.bytes(int(n))
		case fRepair:
			f.off = r.uv()
			if cb := r.bytes(8); cb != nil {
				f.max = binary.BigEndian.Uint64(cb)
			}
			if sb := r.bytes(4); sb != nil {
				f.seed = binary.BigEndian.Uint32(sb)
			}
			f.data = r.bytes(int(min(r.uv(), 1<<16)))
		default:
			return 0, nil, errors.New("rstream: unknown frame type")
		}
		if r.err != nil {
			return 0, nil, r.err
		}
		out = append(out, f)
	}
	return pn, out, r.err
}
