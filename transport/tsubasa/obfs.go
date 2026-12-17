package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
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
	block cipher.Block
	mode  atomic.Int32
}

func NewObfuscator(psk []byte, mode ObfsMode) *Obfuscator {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("tsubasa: obfs aes key: " + err.Error())
	}
	o := &Obfuscator{block: block}
	o.mode.Store(int32(mode))
	return o
}

func (o *Obfuscator) Overhead() int        { return ObfsOverhead }
func (o *Obfuscator) Mode() ObfsMode       { return ObfsMode(o.mode.Load()) }
func (o *Obfuscator) SetMode(m ObfsMode)   { o.mode.Store(int32(m)) }

func (o *Obfuscator) Wrap(pkt []byte) []byte {
	out := make([]byte, ObfsOverhead+len(pkt))
	nonce := out[obfsPrefixLen : obfsPrefixLen+obfsNonceLen]
	body := out[ObfsOverhead:]
	if ObfsMode(o.mode.Load()) == ObfsModeTLS {
		rlen := obfsNonceLen + len(pkt)
		out[0], out[1], out[2] = 0x17, 0x03, 0x03
		out[3], out[4] = byte(rlen>>8), byte(rlen)
		mustRand(nonce)
	} else {
		mustRand(out[:ObfsOverhead])
	}
	o.xor(nonce, body, pkt)
	return out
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
