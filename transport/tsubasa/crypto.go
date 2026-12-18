package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// Overhead is the wire bytes a data packet adds on top of the inner frame:
	// sid(4) + counter(8) + GCM tag(16).
	Overhead = 4 + 8 + 16
	// HSPadTo is the fixed size of every handshake datagram.
	HSPadTo = 128
	// PSKSize is the exact key size expected by the session layer.
	PSKSize = 32

	keySize   = PSKSize
	pubSize   = 32
	nonceSize = 12
	tagSize   = 16
	maxSkewS  = 120

	hsInitHead = 4 + pubSize + nonceSize
	hsRespHead = pubSize + nonceSize
	hsInitMin  = hsInitHead + 8 + tagSize
	hsRespMin  = hsRespHead + 8 + 4 + tagSize
)

const (
	ProtocolVersion    uint8 = 1
	MinProtocolVersion uint8 = 1
)

// Caps is a set of protocol capabilities negotiated in the handshake.
type Caps uint64

const (
	CapPQ       Caps = 1 << 0
	CapStream   Caps = 1 << 1
	CapDatagram Caps = 1 << 2

	DefaultCapabilities Caps = CapPQ | CapStream | CapDatagram
)

const (
	fieldEnd      = 0
	fieldVersions = 1
	fieldCaps     = 2
)

type VersionError struct {
	PeerMin, PeerMax uint8
	Min, Max         uint8
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("tsubasa: no protocol version in common: the peer speaks %d to %d, this build %d to %d",
		e.PeerMin, e.PeerMax, e.Min, e.Max)
}

func putFields(b []byte, versions []byte, caps Caps) {
	b[0], b[1] = fieldVersions, byte(len(versions))
	n := 2 + copy(b[2:], versions)
	b[n], b[n+1] = fieldCaps, 8
	binary.LittleEndian.PutUint64(b[n+2:], uint64(caps))
}

func parseFields(b []byte) (versions []byte, caps Caps, ok bool) {
	for len(b) >= 2 && b[0] != fieldEnd {
		t, l := b[0], int(b[1])
		if 2+l > len(b) {
			return nil, 0, false
		}
		v := b[2 : 2+l]
		switch t {
		case fieldVersions:
			versions = v
		case fieldCaps:
			var c [8]byte
			copy(c[:], v)
			caps = Caps(binary.LittleEndian.Uint64(c[:]))
		}
		b = b[2+l:]
	}
	return versions, caps, true
}

var (
	ErrShort        = errors.New("tsubasa: short packet")
	ErrNotInit      = errors.New("tsubasa: not a handshake-init")
	ErrAuth         = errors.New("tsubasa: authentication failed")
	ErrStale        = errors.New("tsubasa: stale handshake timestamp")
	ErrReplay       = errors.New("tsubasa: replayed packet")
	ErrWrongSession = errors.New("tsubasa: wrong session id")
	ErrMalformed    = errors.New("tsubasa: malformed handshake")
	ErrNoUpgrade    = errors.New("tsubasa: the session takes no upgrade")
)

const (
	pskTime    = 3
	pskMemory  = 64 << 10 // KiB (64 MiB)
	pskThreads = 4
)

var pskSalt = []byte("tsubasa-psk-v1\x00\x00")

// DerivePSK derives a 32-byte pre-shared key from a password using Argon2id.
func DerivePSK(password string) []byte {
	return argon2.IDKey([]byte(password), pskSalt, pskTime, pskMemory, pskThreads, keySize)
}

var derivedPSKCache = struct {
	sync.Mutex
	keys map[string][]byte
}{keys: make(map[string][]byte)}

// DerivePSKCached returns DerivePSK(password), memoized across calls.
func DerivePSKCached(password string) []byte {
	derivedPSKCache.Lock()
	defer derivedPSKCache.Unlock()
	if k, ok := derivedPSKCache.keys[password]; ok {
		return append([]byte(nil), k...)
	}
	k := DerivePSK(password)
	derivedPSKCache.keys[password] = k
	return append([]byte(nil), k...)
}

// ParsePSK decodes a 32-byte pre-shared key from base64 (std, raw, url, raw-url)
// or 64-character hex.
func ParsePSK(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("tsubasa: empty psk")
	}
	if len(s) == PSKSize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == PSKSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == PSKSize {
			return b, nil
		}
	}
	return nil, fmt.Errorf("tsubasa: psk must be a 32-byte base64 or 64-char hex string")
}

// FormatPSK encodes a 32-byte PSK as standard base64.
func FormatPSK(psk []byte) string {
	return base64.StdEncoding.EncodeToString(psk)
}

// PrimePSK pre-populates the DerivePSKCached cache for password with a
// pre-derived 32-byte key so subsequent derivations avoid Argon2id memory use.
func PrimePSK(password string, psk []byte) error {
	if password == "" {
		return errors.New("tsubasa: password must not be empty")
	}
	if len(psk) != PSKSize {
		return fmt.Errorf("tsubasa: PSK must be %d bytes, got %d", PSKSize, len(psk))
	}
	derivedPSKCache.Lock()
	derivedPSKCache.keys[password] = append([]byte(nil), psk...)
	derivedPSKCache.Unlock()
	return nil
}

// PrimePSKs atomically validates and primes a map of password -> 32-byte PSK.
func PrimePSKs(keys map[string][]byte) error {
	for password, psk := range keys {
		if password == "" {
			return errors.New("tsubasa: password must not be empty")
		}
		if len(psk) != PSKSize {
			return fmt.Errorf("tsubasa: PSK must be %d bytes, got %d", PSKSize, len(psk))
		}
	}
	derivedPSKCache.Lock()
	for password, psk := range keys {
		derivedPSKCache.keys[password] = append([]byte(nil), psk...)
	}
	derivedPSKCache.Unlock()
	return nil
}

func handshakeKey(psk, bind []byte) []byte {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa-handshake-v1|"+string(bind), keySize)
	if err != nil {
		panic(err)
	}
	return k
}

func concatBytes(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonceFor(ctr uint64) []byte {
	var n [nonceSize]byte
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n[:]
}

const (
	phaseBit   = uint64(1) << 63
	pathShift  = 56
	numberMask = uint64(1)<<pathShift - 1

	// MaxPaths is how many paths a session may number.
	MaxPaths = 16
)

type PacketMeta struct {
	Path     uint8
	Upgraded bool
	Number   uint64
}

func ParseCounter(ctr uint64) PacketMeta {
	return PacketMeta{
		Path:     uint8(ctr >> pathShift & 0x7f),
		Upgraded: ctr&phaseBit != 0,
		Number:   ctr & numberMask,
	}
}

type sessionKeys struct {
	send, recv cipher.AEAD
}

type Session struct {
	id        uint32
	initiator bool

	version uint8
	caps    Caps

	upgradeMu sync.Mutex
	chain     []byte
	upgraded  atomic.Bool
	phase     [2]atomic.Pointer[sessionKeys]
	sendNum   [2][MaxPaths]atomic.Uint64

	rxMu    [MaxPaths]sync.Mutex
	windows [2][MaxPaths]*replayWindow
}

func (s *Session) ID() uint32     { return s.id }
func (s *Session) Version() uint8 { return s.version }
func (s *Session) Has(c Caps) bool {
	return s.caps&c == c
}

func (s *Session) Upgraded() bool {
	return s.upgraded.Load()
}

func (s *Session) Seal(frame []byte) []byte { return s.seal(0, false, frame) }
func (s *Session) SealPath(path uint8, frame []byte) []byte {
	return s.seal(path, false, frame)
}
func (s *Session) SealInitial(frame []byte) []byte { return s.seal(0, true, frame) }

func (s *Session) nextSendSlot(path uint8, initial bool) (cipher.AEAD, uint64) {
	if path >= MaxPaths {
		panic("tsubasa: path out of range")
	}
	ph := 0
	if !initial && s.upgraded.Load() {
		ph = 1
	}
	k := s.phase[ph].Load()
	num := s.sendNum[ph][path].Add(1) - 1
	if num > numberMask {
		panic("tsubasa: packet numbers exhausted")
	}
	ctr := uint64(ph)<<63 | uint64(path)<<pathShift | num
	return k.send, ctr
}

func (s *Session) seal(path uint8, initial bool, frame []byte) []byte {
	aead, ctr := s.nextSendSlot(path, initial)
	out := make([]byte, 12, 12+len(frame)+tagSize)
	binary.BigEndian.PutUint32(out[0:4], s.id)
	binary.BigEndian.PutUint64(out[4:12], ctr)
	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], ctr)
	return aead.Seal(out, nonce[:], frame, out[0:12])
}

// SealPathInPlace seals plainLen bytes already stored at buf[12 : 12+plainLen]
// in place, writing the 12-byte header before it and the GCM tag after it.
// buf must have length at least 12+plainLen+tagSize.
func (s *Session) SealPathInPlace(buf []byte, path uint8, plainLen int) ([]byte, uint64) {
	aead, ctr := s.nextSendSlot(path, false)
	binary.BigEndian.PutUint32(buf[0:4], s.id)
	binary.BigEndian.PutUint64(buf[4:12], ctr)
	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], ctr)
	sealed := aead.Seal(buf[:12], nonce[:], buf[12:12+plainLen], buf[0:12])
	return sealed, ctr
}

func (s *Session) Open(wire []byte) ([]byte, error) {
	pt, _, err := s.OpenPacket(wire)
	return pt, err
}

func (s *Session) OpenPacket(wire []byte) ([]byte, PacketMeta, error) {
	return s.OpenPacketInto(nil, wire)
}

// OpenPacketInto decrypts wire, appending plaintext to dst[:0], avoiding allocation when dst has enough capacity.
func (s *Session) OpenPacketInto(dst, wire []byte) ([]byte, PacketMeta, error) {
	if len(wire) < 12+tagSize {
		return nil, PacketMeta{}, ErrShort
	}
	if id := binary.BigEndian.Uint32(wire[0:4]); id != s.id {
		return nil, PacketMeta{}, ErrWrongSession
	}
	ctr := binary.BigEndian.Uint64(wire[4:12])
	pk := ParseCounter(ctr)
	ph := 0
	if pk.Upgraded {
		ph = 1
	}
	k := s.phase[ph].Load()
	if k == nil || pk.Path >= MaxPaths {
		return nil, PacketMeta{}, ErrAuth
	}
	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], ctr)
	pt, err := k.recv.Open(dst[:0], nonce[:], wire[12:], wire[0:12])
	if err != nil {
		return nil, PacketMeta{}, ErrAuth
	}
	s.rxMu[pk.Path].Lock()
	w := s.windows[ph][pk.Path]
	if w == nil {
		w = new(replayWindow)
		s.windows[ph][pk.Path] = w
	}
	v := w.admit(pk.Number)
	s.rxMu[pk.Path].Unlock()
	switch v {
	case replayDuplicate:
		return nil, PacketMeta{}, ErrReplay
	case replayTooOld:
		return nil, PacketMeta{}, ErrReplayTooOld
	}
	return pt, pk, nil
}

func (s *Session) Upgrade(shared, transcript []byte) error {
	s.upgradeMu.Lock()
	defer s.upgradeMu.Unlock()
	if s.chain == nil {
		return ErrNoUpgrade
	}
	prk, err := hkdf.Extract(sha256.New, shared, s.chain)
	if err != nil {
		return err
	}
	h := sha256.Sum256(transcript)
	k, err := directionalKeys(prk, "pq v1|"+string(h[:]), s.initiator)
	if err != nil {
		return err
	}
	s.phase[1].Store(k)
	s.upgraded.Store(true)
	s.chain = nil
	return nil
}

func directionalKeys(prk []byte, context string, initiator bool) (*sessionKeys, error) {
	kC2S, err := hkdf.Expand(sha256.New, prk, "tsubasa key c2s "+context, keySize)
	if err != nil {
		return nil, err
	}
	kS2C, err := hkdf.Expand(sha256.New, prk, "tsubasa key s2c "+context, keySize)
	if err != nil {
		return nil, err
	}
	sendKey, recvKey := kS2C, kC2S
	if initiator {
		sendKey, recvKey = kC2S, kS2C
	}
	send, err := newGCM(sendKey)
	if err != nil {
		return nil, err
	}
	recv, err := newGCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &sessionKeys{send: send, recv: recv}, nil
}

func newSession(psk, dh, ephC, ephS []byte, sid uint32, initiator bool, version uint8, caps Caps) (*Session, error) {
	prk, err := hkdf.Extract(sha256.New, dh, psk)
	if err != nil {
		return nil, err
	}
	transcript := string(ephC) + string(ephS) + string([]byte{version})
	k, err := directionalKeys(prk, "v0|"+transcript, initiator)
	if err != nil {
		return nil, err
	}
	s := &Session{id: sid, initiator: initiator, version: version, caps: caps}
	s.phase[0].Store(k)
	if caps&CapPQ != 0 {
		var c [8]byte
		binary.LittleEndian.PutUint64(c[:], uint64(caps))
		if s.chain, err = hkdf.Expand(sha256.New, prk, "tsubasa chain v1|"+transcript+string(c[:]), keySize); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Initiator drives the client side of a handshake.
type Initiator struct {
	psk      []byte
	priv     *ecdh.PrivateKey
	min, max uint8
	caps     Caps
}

func NewInitiator(psk []byte) (*Initiator, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Initiator{
		psk:  psk,
		priv: priv,
		min:  MinProtocolVersion,
		max:  ProtocolVersion,
		caps: DefaultCapabilities,
	}, nil
}

func (i *Initiator) Offer(min, max uint8) { i.min, i.max = min, max }
func (i *Initiator) Announce(c Caps)      { i.caps = c }

func (i *Initiator) Hello() ([]byte, error) {
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(i.psk, ephC))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pt := make([]byte, HSPadTo-hsInitHead-tagSize)
	binary.BigEndian.PutUint64(pt, uint64(time.Now().Unix()))
	putFields(pt[8:], []byte{i.min, i.max}, i.caps)

	out := make([]byte, 0, HSPadTo)
	out = append(out, 0, 0, 0, 0)
	out = append(out, ephC...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, pt, ephC), nil
}

func (i *Initiator) Finish(resp []byte) (*Session, error) {
	if len(resp) < hsRespMin {
		return nil, ErrShort
	}
	ephS := resp[0:pubSize]
	nonce := resp[pubSize:hsRespHead]
	ct := resp[hsRespHead:]

	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(i.psk, concatBytes(ephC, ephS)))
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, ephS)
	if err != nil {
		return nil, ErrAuth
	}
	rawTS := binary.BigEndian.Uint64(pt[0:8])
	if rawTS > math.MaxInt64 {
		return nil, ErrStale
	}
	ts := int64(rawTS)
	now := time.Now().Unix()
	if ts < now-maxSkewS || ts > now+maxSkewS {
		return nil, ErrStale
	}
	sid := binary.BigEndian.Uint32(pt[8:12])
	versions, peerCaps, ok := parseFields(pt[12:])
	if !ok {
		return nil, ErrMalformed
	}
	if sid == 0 {
		if len(versions) == 2 {
			return nil, &VersionError{PeerMin: versions[0], PeerMax: versions[1], Min: i.min, Max: i.max}
		}
		return nil, ErrMalformed
	}
	if len(versions) != 1 || versions[0] < i.min || versions[0] > i.max {
		return nil, ErrMalformed
	}
	peer, err := ecdh.X25519().NewPublicKey(ephS)
	if err != nil {
		return nil, err
	}
	dh, err := i.priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	return newSession(i.psk, dh, ephC, ephS, sid, true, versions[0], i.caps&peerCaps)
}

// Responder handles the server side of a handshake.
type Responder struct {
	psks     [][]byte
	min, max uint8
	caps     Caps

	mu   sync.Mutex
	seen map[[pubSize]byte]int64
}

func NewResponder(psk []byte) *Responder { return NewMultiResponder([][]byte{psk}) }

func NewMultiResponder(psks [][]byte) *Responder {
	return &Responder{
		psks: psks,
		min:  MinProtocolVersion,
		max:  ProtocolVersion,
		caps: DefaultCapabilities,
		seen: make(map[[pubSize]byte]int64),
	}
}

func (r *Responder) Speak(min, max uint8) { r.min, r.max = min, max }
func (r *Responder) Announce(c Caps)      { r.caps = c }

func IsInit(pkt []byte) bool {
	return len(pkt) >= 4 && binary.BigEndian.Uint32(pkt[0:4]) == 0
}

func (r *Responder) Accept(pkt []byte) (resp []byte, s *Session, err error) {
	resp, s, _, err = r.AcceptKey(pkt, -1)
	return resp, s, err
}

func (r *Responder) AcceptKey(pkt []byte, only int) (resp []byte, s *Session, key int, err error) {
	if len(pkt) < hsInitMin {
		return nil, nil, 0, ErrShort
	}
	if !IsInit(pkt) {
		return nil, nil, 0, ErrNotInit
	}
	ephC := pkt[4 : 4+pubSize]
	nonce := pkt[4+pubSize : hsInitHead]
	ct := pkt[hsInitHead:]

	var pt []byte
	key = -1
	for i, psk := range r.psks {
		if only >= 0 && i != only {
			continue
		}
		openAEAD, err := newGCM(handshakeKey(psk, ephC))
		if err != nil {
			return nil, nil, 0, err
		}
		if pt, err = openAEAD.Open(nil, nonce, ct, ephC); err == nil {
			key = i
			break
		}
	}
	if key < 0 {
		return nil, nil, 0, ErrAuth
	}
	resp, s, err = r.accept(r.psks[key], ephC, pt)
	return resp, s, key, err
}

func (r *Responder) accept(psk, ephC, pt []byte) (resp []byte, s *Session, err error) {
	rawTS := binary.BigEndian.Uint64(pt[0:8])
	if rawTS > math.MaxInt64 {
		return nil, nil, ErrStale
	}
	ts := int64(rawTS)
	now := time.Now().Unix()
	if ts < now-maxSkewS || ts > now+maxSkewS {
		return nil, nil, ErrStale
	}
	versions, peerCaps, ok := parseFields(pt[8:])
	if !ok || len(versions) != 2 || versions[0] > versions[1] {
		return nil, nil, ErrMalformed
	}

	var key [pubSize]byte
	copy(key[:], ephC)
	r.mu.Lock()
	for k, t := range r.seen {
		if now-t > 2*maxSkewS {
			delete(r.seen, k)
		}
	}
	if _, dup := r.seen[key]; dup {
		r.mu.Unlock()
		return nil, nil, ErrReplay
	}
	r.seen[key] = now
	r.mu.Unlock()

	version := min(versions[1], r.max)
	if version < versions[0] || version < r.min {
		none := make([]byte, pubSize)
		if _, err := rand.Read(none); err != nil {
			return nil, nil, err
		}
		resp, err := r.respond(psk, ephC, none, now, 0, []byte{r.min, r.max})
		if err != nil {
			return nil, nil, err
		}
		return resp, nil, &VersionError{PeerMin: versions[0], PeerMax: versions[1], Min: r.min, Max: r.max}
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ephS := priv.PublicKey().Bytes()
	peer, err := ecdh.X25519().NewPublicKey(ephC)
	if err != nil {
		return nil, nil, err
	}
	dh, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	sid := randSessionID()
	sess, err := newSession(psk, dh, ephC, ephS, sid, false, version, r.caps&peerCaps)
	if err != nil {
		return nil, nil, err
	}
	resp, err = r.respond(psk, ephC, ephS, now, sid, []byte{version})
	if err != nil {
		return nil, nil, err
	}
	return resp, sess, nil
}

func (r *Responder) respond(psk, ephC, ephS []byte, now int64, sid uint32, versions []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pt := make([]byte, HSPadTo-hsRespHead-tagSize)
	binary.BigEndian.PutUint64(pt[0:8], uint64(now))
	binary.BigEndian.PutUint32(pt[8:12], sid)
	putFields(pt[12:], versions, r.caps)

	aead, err := newGCM(handshakeKey(psk, concatBytes(ephC, ephS)))
	if err != nil {
		return nil, err
	}
	resp := make([]byte, 0, HSPadTo)
	resp = append(resp, ephS...)
	resp = append(resp, nonce...)
	return aead.Seal(resp, nonce, pt, ephS), nil
}

func randSessionID() uint32 {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v
		}
	}
}

var ErrReplayTooOld error = replayTooOldError{}

type replayTooOldError struct{}

func (replayTooOldError) Error() string {
	return "tsubasa: packet counter older than the replay window"
}
func (replayTooOldError) Unwrap() error { return ErrReplay }

const (
	replayBlockBits  = 64
	replayRingBlocks = 128
	replayWindowSize = (replayRingBlocks - 1) * replayBlockBits
)

type replayWindow struct {
	last uint64
	ring [replayRingBlocks]uint64
	init bool
}

type replayVerdict int

const (
	replayAccepted replayVerdict = iota
	replayDuplicate
	replayTooOld
)

func (w *replayWindow) admit(ctr uint64) replayVerdict {
	if !w.init {
		w.init = true
		w.last = ctr
		w.mark(ctr)
		return replayAccepted
	}
	if ctr > w.last {
		cur, next := w.last/replayBlockBits, ctr/replayBlockBits
		for b, n := cur+1, 0; b <= next && n < replayRingBlocks; b, n = b+1, n+1 {
			w.ring[b%replayRingBlocks] = 0
		}
		w.last = ctr
		w.mark(ctr)
		return replayAccepted
	}
	if w.last-ctr >= replayWindowSize {
		return replayTooOld
	}
	blk := &w.ring[(ctr/replayBlockBits)%replayRingBlocks]
	bit := uint64(1) << (ctr % replayBlockBits)
	if *blk&bit != 0 {
		return replayDuplicate
	}
	*blk |= bit
	return replayAccepted
}

func (w *replayWindow) mark(ctr uint64) {
	w.ring[(ctr/replayBlockBits)%replayRingBlocks] |= uint64(1) << (ctr % replayBlockBits)
}
