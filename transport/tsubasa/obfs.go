package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	randv2 "math/rand/v2"
	"sync"
	"sync/atomic"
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
	block   cipher.Block
	cidMask [4]byte // PSK-derived mask turning session IDs into opaque QUIC DCIDs
	mode    atomic.Int32
	rngPool sync.Pool
}

func NewObfuscator(psk []byte, mode ObfsMode) *Obfuscator {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("tsubasa: obfs aes key: " + err.Error())
	}
	cidHash := sha256.Sum256(append([]byte("tsubasa-cid-v1\x00"), psk...))
	o := &Obfuscator{
		block: block,
		rngPool: sync.Pool{
			New: func() any {
				var seed [32]byte
				mustRand(seed[:])
				return randv2.NewChaCha8(seed)
			},
		},
	}
	copy(o.cidMask[:], cidHash[:4])
	o.mode.Store(int32(mode))
	return o
}

func (o *Obfuscator) Overhead() int      { return ObfsOverhead }
func (o *Obfuscator) Mode() ObfsMode     { return ObfsMode(o.mode.Load()) }
func (o *Obfuscator) SetMode(m ObfsMode) { o.mode.Store(int32(m)) }

func (o *Obfuscator) Wrap(pkt []byte) []byte {
	return o.WrapInto(nil, pkt)
}

func (o *Obfuscator) WrapInto(dst, pkt []byte) []byte {
	total := ObfsOverhead + len(pkt)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	o.fillHeader(dst[:ObfsOverhead], pkt)
	o.xor(dst[obfsPrefixLen:ObfsOverhead], dst[ObfsOverhead:], pkt)
	return dst
}

// WrapInPlace obfuscates buf in place, where buf[:ObfsOverhead] is reserved for
// the obfuscation header and buf[ObfsOverhead:] holds the inner packet bytes.
func (o *Obfuscator) WrapInPlace(buf []byte) []byte {
	if len(buf) < ObfsOverhead {
		return nil
	}
	body := buf[ObfsOverhead:]
	o.fillHeader(buf[:ObfsOverhead], body)
	o.xor(buf[obfsPrefixLen:ObfsOverhead], body, body)
	return buf
}

func (o *Obfuscator) fillHeader(hdr, pkt []byte) {
	switch ObfsMode(o.mode.Load()) {
	case ObfsModeTLS:
		rlen := obfsNonceLen + len(pkt)
		hdr[0], hdr[1], hdr[2] = 0x17, 0x03, 0x03
		hdr[3], hdr[4] = byte(rlen>>8), byte(rlen)
		o.fillRand(hdr[obfsPrefixLen:ObfsOverhead])
	case ObfsModeQUIC:
		// RFC 9000 QUIC 1-RTT Short Header: Header Form=0, Fixed Bit=1,
		// remaining 6 bits protected/random, followed by a 4-byte DCID.
		// Data packets carry a stable per-session opaque DCID (sid ^ cidMask);
		// handshake packets (sid=0) carry a fresh random DCID.
		o.fillRand(hdr[:ObfsOverhead])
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
		o.fillRand(hdr[obfsPrefixLen:ObfsOverhead])
	default:
		// Random prefix + nonce in one draw: no fixed bytes anywhere.
		o.fillRand(hdr[:ObfsOverhead])
	}
}

func (o *Obfuscator) fillRand(b []byte) {
	rng := o.rngPool.Get().(*randv2.ChaCha8)
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b[:8], rng.Uint64())
		b = b[8:]
	}
	if len(b) > 0 {
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], rng.Uint64())
		copy(b, tail[:len(b)])
	}
	o.rngPool.Put(rng)
}

func (o *Obfuscator) Unwrap(pkt []byte) ([]byte, error) {
	if len(pkt) < ObfsOverhead {
		return nil, errors.New("tsubasa: obfuscated datagram shorter than header")
	}
	nonce := pkt[obfsPrefixLen:ObfsOverhead]
	body := pkt[ObfsOverhead:]
	out := make([]byte, len(body))
	o.xor(nonce, out, body)
	return out, nil
}

// UnwrapInPlace decrypts pkt in place and returns the inner payload subslice.
func (o *Obfuscator) UnwrapInPlace(pkt []byte) ([]byte, error) {
	if len(pkt) < ObfsOverhead {
		return nil, errors.New("tsubasa: obfuscated datagram shorter than header")
	}
	nonce := pkt[obfsPrefixLen:ObfsOverhead]
	body := pkt[ObfsOverhead:]
	o.xor(nonce, body, body)
	return body, nil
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
	var iv [aes.BlockSize]byte
	copy(iv[:], nonce)
	cipher.NewCTR(o.block, iv[:]).XORKeyStream(dst, src)
}

func mustRand(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic("tsubasa: random bytes: " + err.Error())
	}
}
