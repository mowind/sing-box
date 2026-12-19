package crypto

import "encoding/binary"

// The methods in this file are sing-box additions to the upstream crypto
// package. They provide the in-place sealing and caller-buffer opening paths
// used by transport/tsubasa's link fast path while keeping the same wire
// format, key schedule, replay windows, and locking as Session.SealPath and
// Session.OpenPacket.

// SealPathInPlace seals plainLen bytes already stored at buf[12 : 12+plainLen]
// in place, writing the 12-byte header before it and the GCM tag after it.
// buf must have length at least 12+plainLen+tagSize. It uses the session's
// current key phase, so after Upgrade it seals under the second phase's keys.
func (s *Session) SealPathInPlace(buf []byte, path uint8, plainLen int) ([]byte, uint64) {
	if path >= MaxPaths {
		panic("crypto: path out of range")
	}
	s.mu.Lock()
	ph := 0
	if s.upgraded {
		ph = 1
	}
	k := s.phase[ph]
	num := s.sendNum[ph][path]
	s.sendNum[ph][path]++
	s.mu.Unlock()
	if k == nil {
		panic("crypto: the session has no keys of that phase")
	}
	if num > numberMask {
		panic("crypto: packet numbers exhausted")
	}
	ctr := uint64(ph)<<63 | uint64(path)<<pathShift | num
	binary.BigEndian.PutUint32(buf[0:4], s.id)
	binary.BigEndian.PutUint64(buf[4:12], ctr)
	sealed := k.send.Seal(buf[:12], nonceFor(ctr), buf[12:12+plainLen], buf[0:12])
	return sealed, ctr
}

// OpenPacketInto is OpenPacket that appends the plaintext to dst[:0], reusing
// dst's capacity when possible. It accepts the same packets and returns the
// same errors as OpenPacket.
func (s *Session) OpenPacketInto(dst, wire []byte) ([]byte, Packet, error) {
	if len(wire) < 12+tagSize {
		return nil, Packet{}, ErrShort
	}
	if id := binary.BigEndian.Uint32(wire[0:4]); id != s.id {
		return nil, Packet{}, ErrWrongSession
	}
	ctr := binary.BigEndian.Uint64(wire[4:12])
	pk := ParseCounter(ctr)
	ph := 0
	if pk.Upgraded {
		ph = 1
	}
	s.mu.Lock()
	k := s.phase[ph]
	s.mu.Unlock()
	if k == nil || pk.Path >= MaxPaths {
		return nil, Packet{}, ErrAuth
	}
	pt, err := k.recv.Open(dst[:0], nonceFor(ctr), wire[12:], wire[0:12])
	if err != nil {
		return nil, Packet{}, ErrAuth
	}
	s.mu.Lock()
	w := s.windows[ph][pk.Path]
	if w == nil {
		w = new(replayWindow)
		s.windows[ph][pk.Path] = w
	}
	v := w.admit(pk.Number)
	s.mu.Unlock()
	switch v {
	case replayDuplicate:
		return nil, Packet{}, ErrReplay
	case replayTooOld:
		return nil, Packet{}, ErrReplayTooOld
	}
	return pt, pk, nil
}
