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
)

func ParseObfsMode(prefix string) (ObfsMode, error) {
	switch prefix {
	case "", "none", "plain":
		return ObfsModePlain, nil
	case "tls":
		return ObfsModeTLS, nil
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
	default:
		return "unknown"
	}
}

type Obfuscator struct {
	block   cipher.Block
	mode    atomic.Int32
	rngPool sync.Pool
}

func NewObfuscator(psk []byte, mode ObfsMode) *Obfuscator {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("tsubasa: obfs aes key: " + err.Error())
	}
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
	o.fillHeader(dst[:ObfsOverhead], len(pkt))
	o.xor(dst[obfsPrefixLen:ObfsOverhead], dst[ObfsOverhead:], pkt)
	return dst
}

// WrapInPlace obfuscates buf in place, where buf[:ObfsOverhead] is reserved for
// the obfuscation header and buf[ObfsOverhead:] holds the inner packet bytes.
func (o *Obfuscator) WrapInPlace(buf []byte) []byte {
	if len(buf) < ObfsOverhead {
		return nil
	}
	o.fillHeader(buf[:ObfsOverhead], len(buf)-ObfsOverhead)
	body := buf[ObfsOverhead:]
	o.xor(buf[obfsPrefixLen:ObfsOverhead], body, body)
	return buf
}

func (o *Obfuscator) fillHeader(hdr []byte, bodyLen int) {
	if ObfsMode(o.mode.Load()) == ObfsModeTLS {
		rlen := obfsNonceLen + bodyLen
		hdr[0], hdr[1], hdr[2] = 0x17, 0x03, 0x03
		hdr[3], hdr[4] = byte(rlen>>8), byte(rlen)
		o.fillRand(hdr[obfsPrefixLen:ObfsOverhead])
	} else {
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
