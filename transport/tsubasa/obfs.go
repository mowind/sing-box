package tsubasa

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/transport/tsubasa/vaes"
)

const (
	obfsPrefixLen = 5
	obfsNonceLen  = 12
	ObfsOverhead  = obfsPrefixLen + obfsNonceLen
)

type ObfsMode int32

const (
	ObfsModePlain ObfsMode = iota
	ObfsModeTLS
	ObfsModeQUIC
	ObfsModeDTLS
)

func ParseObfsMode(prefix string) (ObfsMode, error) {
	switch prefix {
	case "", "none", "plain":
		return ObfsModePlain, nil
	case "tls":
		return ObfsModeTLS, nil
	case "quic":
		return ObfsModeQUIC, nil
	case "dtls":
		return ObfsModeDTLS, nil
	default:
		return ObfsModePlain, errors.New("tsubasa: invalid obfs prefix: " + prefix)
	}
}

func (m ObfsMode) String() string {
	switch m {
	case ObfsModePlain:
		return "none"
	case ObfsModeTLS:
		return "tls"
	case ObfsModeQUIC:
		return "quic"
	case ObfsModeDTLS:
		return "dtls"
	default:
		return "unknown"
	}
}

type Obfuscator struct {
	ctr     *vaes.CTR
	cidMask [4]byte // PSK-derived mask turning session IDs into opaque QUIC DCIDs
	mode    atomic.Int32
}

func NewObfuscator(psk []byte, mode ObfsMode) *Obfuscator {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	cidHash := sha256.Sum256(append([]byte("tsubasa-cid-v1\x00"), psk...))
	o := &Obfuscator{
		ctr: vaes.NewCTR(key[:]),
	}
	copy(o.cidMask[:], cidHash[:4])
	o.mode.Store(int32(mode))
	return o
}

func (o *Obfuscator) Overhead() int      { return ObfsOverhead }
func (o *Obfuscator) Mode() ObfsMode     { return ObfsMode(o.mode.Load()) }
func (o *Obfuscator) SetMode(m ObfsMode) { o.mode.Store(int32(m)) }

func (o *Obfuscator) Wrap(pkt []byte) []byte {
	return o.WrapTo(make([]byte, ObfsOverhead+len(pkt)), pkt)
}

// WrapTo is Wrap into dst, which has the room (or allocates if dst is too short).
func (o *Obfuscator) WrapTo(dst, pkt []byte) []byte {
	total := ObfsOverhead + len(pkt)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	o.wrap(dst, pkt)
	return dst
}

// WrapInto is WrapTo, kept for existing callers.
func (o *Obfuscator) WrapInto(dst, pkt []byte) []byte {
	return o.WrapTo(dst, pkt)
}

// WrapIn is Wrap of the packet that begins Overhead bytes into b, there.
func (o *Obfuscator) WrapIn(b []byte) { o.wrap(b, b[ObfsOverhead:]) }

// WrapInPlace obfuscates buf in place, where buf[:ObfsOverhead] is reserved for
// the obfuscation header and buf[ObfsOverhead:] holds the inner packet bytes.
func (o *Obfuscator) WrapInPlace(buf []byte) []byte {
	if len(buf) < ObfsOverhead {
		return nil
	}
	o.wrap(buf, buf[ObfsOverhead:])
	return buf
}

func (o *Obfuscator) wrap(out, pkt []byte) {
	o.fillHeader(out[:ObfsOverhead], pkt)
	o.xor(out[obfsPrefixLen:ObfsOverhead], out[ObfsOverhead:], pkt)
}

func (o *Obfuscator) fillHeader(hdr, pkt []byte) {
	switch ObfsMode(o.mode.Load()) {
	case ObfsModeTLS:
		rlen := obfsNonceLen + len(pkt)
		hdr[0], hdr[1], hdr[2] = 0x17, 0x03, 0x03
		hdr[3], hdr[4] = byte(rlen>>8), byte(rlen)
		mustRand(hdr[obfsPrefixLen:ObfsOverhead])
	case ObfsModeQUIC:
		// RFC 9000 QUIC 1-RTT Short Header: Header Form=0, Fixed Bit=1,
		// remaining 6 bits protected/random, followed by a 4-byte DCID.
		// Data packets carry a stable per-session opaque DCID (sid ^ cidMask);
		// handshake packets (sid=0) carry a fresh random DCID.
		mustRand(hdr[:ObfsOverhead])
		hdr[0] = 0x40 | (hdr[0] & 0x3F)
		if len(pkt) >= 4 && (pkt[0]|pkt[1]|pkt[2]|pkt[3]) != 0 {
			hdr[1] = pkt[0] ^ o.cidMask[0]
			hdr[2] = pkt[1] ^ o.cidMask[1]
			hdr[3] = pkt[2] ^ o.cidMask[2]
			hdr[4] = pkt[3] ^ o.cidMask[3]
		}
	case ObfsModeDTLS:
		// DTLS 1.2 Application Data magic + version + epoch 1.
		hdr[0], hdr[1], hdr[2], hdr[3], hdr[4] = 0x17, 0xfe, 0xfd, 0x00, 0x01
		mustRand(hdr[obfsPrefixLen:ObfsOverhead])
	default:
		// Random prefix + nonce in one draw: no fixed bytes anywhere.
		mustRand(hdr[:ObfsOverhead])
	}
}

// drawn keeps random bytes for the packets to come, sixty packets' at a time:
// the keystream of a key drawn from the system, which costs less than the
// system's own bytes do and, to who has not the key, is as random as they are.
var drawn = sync.Pool{New: func() any {
	var key [vaes.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("tsubasa: random bytes: " + err.Error())
	}
	return &obfsDraw{from: vaes.NewCTR(key[:])}
}}

type obfsDraw struct {
	from *vaes.CTR
	n    uint64 // draws made: the next one's nonce
	b    [60 * ObfsOverhead]byte
	left int // of b, unused, at its end
}

func mustRand(b []byte) {
	d := drawn.Get().(*obfsDraw)
	defer drawn.Put(d)
	for len(b) > 0 {
		if d.left == 0 {
			var nonce [obfsNonceLen]byte
			binary.LittleEndian.PutUint64(nonce[:], d.n)
			d.n++
			clear(d.b[:])
			d.from.XOR(d.b[:], d.b[:], &nonce)
			d.left = len(d.b)
		}
		n := copy(b, d.b[len(d.b)-d.left:])
		d.left -= n
		b = b[n:]
	}
}

func (o *Obfuscator) Unwrap(pkt []byte) ([]byte, error) {
	return o.UnwrapTo(make([]byte, max(len(pkt)-ObfsOverhead, 0)), pkt)
}

// UnwrapIn is Unwrap where the packet lies: pkt is spent.
func (o *Obfuscator) UnwrapIn(pkt []byte) ([]byte, error) {
	return o.UnwrapTo(pkt[min(ObfsOverhead, len(pkt)):], pkt)
}

// UnwrapInPlace decrypts pkt in place and returns the inner payload subslice.
func (o *Obfuscator) UnwrapInPlace(pkt []byte) ([]byte, error) {
	return o.UnwrapIn(pkt)
}

// UnwrapTo is Unwrap into dst, as much of the packet as it holds.
func (o *Obfuscator) UnwrapTo(dst, pkt []byte) ([]byte, error) {
	if len(pkt) < ObfsOverhead {
		return nil, errors.New("tsubasa: obfuscated datagram shorter than header")
	}
	body := pkt[ObfsOverhead:]
	dst = dst[:min(len(dst), len(body))]
	o.xor(pkt[obfsPrefixLen:ObfsOverhead], dst, body[:len(dst)])
	return dst, nil
}

func (o *Obfuscator) PeekSID(pkt []byte) (sid uint32, ok bool) {
	if len(pkt) < ObfsOverhead+4 {
		return 0, false
	}
	var b [4]byte
	o.xor(pkt[obfsPrefixLen:ObfsOverhead], b[:], pkt[ObfsOverhead:ObfsOverhead+4])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

func (o *Obfuscator) xor(nonce, dst, src []byte) {
	o.ctr.XOR(dst, src, (*[obfsNonceLen]byte)(nonce))
}
