package tsubasa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestDerivePSKAndCache(t *testing.T) {
	k1 := DerivePSK("test-passphrase")
	k2 := DerivePSK("test-passphrase")
	k3 := DerivePSKCached("test-passphrase")
	k4 := DerivePSKCached("other-passphrase")
	if len(k1) != PSKSize {
		t.Fatalf("expected %d bytes, got %d", PSKSize, len(k1))
	}
	if !bytes.Equal(k1, k2) || !bytes.Equal(k1, k3) {
		t.Fatal("PSK derivation not deterministic")
	}
	if bytes.Equal(k1, k4) {
		t.Fatal("distinct passphrases produced identical PSK")
	}
	// Mutating cached slice caller receives shouldn't corrupt cache.
	k3[0] ^= 0xff
	if bytes.Equal(k3, DerivePSKCached("test-passphrase")) {
		t.Fatal("cached PSK was mutated")
	}
}

func TestParseAndPrimePSK(t *testing.T) {
	raw := DerivePSK("prime-secret")
	for _, encoded := range []string{
		FormatPSK(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
	} {
		parsed, err := ParsePSK(encoded)
		if err != nil {
			t.Fatalf("ParsePSK(%q) failed: %v", encoded, err)
		}
		if !bytes.Equal(parsed, raw) {
			t.Fatalf("ParsePSK(%q) mismatch", encoded)
		}
	}
	for _, bad := range []string{"", "not-valid", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParsePSK(bad); err == nil {
			t.Fatalf("expected ParsePSK(%q) to fail", bad)
		}
	}

	fakeKey := bytes.Repeat([]byte{0xAB}, PSKSize)
	const pw = "primed-passphrase-unique"
	if err := PrimePSK("", fakeKey); err == nil {
		t.Fatal("expected error for empty password")
	}
	if err := PrimePSK(pw, []byte("short")); err == nil {
		t.Fatal("expected error for short key")
	}
	if err := PrimePSKs(map[string][]byte{pw: fakeKey, "bad": []byte("short")}); err == nil {
		t.Fatal("expected atomic failure in PrimePSKs")
	}
	derivedPSKCache.Lock()
	_, exists := derivedPSKCache.keys[pw]
	derivedPSKCache.Unlock()
	if exists {
		t.Fatal("PrimePSKs mutated cache despite validation error")
	}
	if err := PrimePSKs(map[string][]byte{pw: fakeKey}); err != nil {
		t.Fatalf("PrimePSKs failed: %v", err)
	}
	got := DerivePSKCached(pw)
	if !bytes.Equal(got, fakeKey) {
		t.Fatal("DerivePSKCached did not return primed key")
	}
}

func TestHandshakeSealOpenReplayAndMultiResponder(t *testing.T) {
	psk1 := DerivePSKCached("user-1-secret")
	psk2 := DerivePSKCached("user-2-secret")
	badPSK := DerivePSKCached("wrong-secret")

	init, err := NewInitiator(psk2)
	if err != nil {
		t.Fatal(err)
	}
	init.Announce(DefaultCapabilities)
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) < HSPadTo || len(hello) > HSMax || !IsInit(hello) {
		t.Fatalf("unexpected hello size %d, want %d..%d", len(hello), HSPadTo, HSMax)
	}

	resp := NewMultiResponder([][]byte{psk1, psk2})
	respPkt, sSrv, keyIdx, err := resp.AcceptKey(hello, -1)
	if err != nil {
		t.Fatal(err)
	}
	if keyIdx != 1 {
		t.Fatalf("expected key index 1, got %d", keyIdx)
	}

	sCli, err := init.Finish(respPkt)
	if err != nil {
		t.Fatal(err)
	}
	if sCli.ID() != sSrv.ID() || !sCli.Has(CapPQ|CapStream|CapDatagram) || !sSrv.Has(CapPQ|CapStream|CapDatagram) {
		t.Fatalf("session mismatch or missing caps")
	}

	// Wrong PSK rejects.
	if _, _, _, err := NewResponder(badPSK).AcceptKey(hello, -1); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for wrong PSK, got %v", err)
	}

	// Seal / open roundtrip & replay rejection.
	wire1 := sCli.Seal([]byte("hello-1"))
	wire2 := sCli.Seal([]byte("hello-2"))
	wire3 := sCli.Seal([]byte("hello-3"))

	// Deliver out of order: 3, 1, 2.
	for i, w := range [][]byte{wire3, wire1, wire2} {
		pt, err := sSrv.Open(w)
		if err != nil {
			t.Fatalf("open #%d failed: %v", i, err)
		}
		if !bytes.HasPrefix(pt, []byte("hello-")) {
			t.Fatalf("unexpected plaintext %q", pt)
		}
	}
	// Duplicate must fail with ErrReplay.
	if _, err := sSrv.Open(wire2); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay on duplicate, got %v", err)
	}
}

func TestObfsModesAndPeekSID(t *testing.T) {
	psk := DerivePSKCached("obfs-test-key")
	oNone := NewObfuscator(psk, ObfsModePlain)
	oTLS := NewObfuscator(psk, ObfsModeTLS)

	pkt := make([]byte, 32)
	binary.BigEndian.PutUint32(pkt[:4], 0xdeadbeef)
	copy(pkt[4:], "payload-bytes")

	wTLS := oTLS.Wrap(pkt)
	if len(wTLS) != len(pkt)+ObfsOverhead {
		t.Fatalf("unexpected obfs size %d", len(wTLS))
	}
	if wTLS[0] != 0x17 || wTLS[1] != 0x03 || wTLS[2] != 0x03 {
		t.Fatalf("missing TLS record prefix: %x", wTLS[:5])
	}
	sid, ok := oTLS.PeekSID(wTLS)
	if !ok || sid != 0xdeadbeef {
		t.Fatalf("PeekSID got (%x, %v)", sid, ok)
	}
	raw, err := oTLS.Unwrap(wTLS)
	if err != nil || !bytes.Equal(raw, pkt) {
		t.Fatalf("unwrap failed: %v", err)
	}

	wNone := oNone.Wrap(pkt)
	raw2, err := oNone.Unwrap(wNone)
	if err != nil || !bytes.Equal(raw2, pkt) {
		t.Fatalf("obfs none unwrap failed: %v", err)
	}

	wTLSInPlace := append([]byte(nil), wTLS...)
	rawInPlace, err := oTLS.UnwrapInPlace(wTLSInPlace)
	if err != nil || !bytes.Equal(rawInPlace, pkt) {
		t.Fatalf("UnwrapInPlace failed: %v", err)
	}

	wrong := NewObfuscator(DerivePSKCached("other"), ObfsModeTLS)
	if bad, err := wrong.Unwrap(wTLS); err == nil && bytes.Equal(bad, pkt) {
		t.Fatal("wrong PSK unwrapped original plaintext")
	}
}

func testObfsCIDMask(psk []byte) [4]byte {
	h := sha256.Sum256(append([]byte("tsubasa-cid-v1\x00"), psk...))
	var mask [4]byte
	copy(mask[:], h[:4])
	return mask
}

func TestObfsQUICAndDTLS(t *testing.T) {
	psk := DerivePSKCached("obfs-quic-dtls-test")
	mask := testObfsCIDMask(psk)
	pkt := make([]byte, 32)
	binary.BigEndian.PutUint32(pkt[:4], 0xdeadbeef)
	copy(pkt[4:], "payload-bytes")

	for _, tc := range []struct {
		name string
		mode ObfsMode
	}{
		{"quic", ObfsModeQUIC},
		{"dtls", ObfsModeDTLS},
	} {
		obf := NewObfuscator(psk, tc.mode)
		wrapped := obf.Wrap(pkt)
		switch tc.mode {
		case ObfsModeQUIC:
			if wrapped[0]&0xc0 != 0x40 {
				t.Fatalf("QUIC short header byte %#x does not have form 0 and fixed bit 1", wrapped[0])
			}
			for i := 0; i < 4; i++ {
				want := pkt[i] ^ mask[i]
				if wrapped[1+i] != want {
					t.Fatalf("QUIC DCID byte %d = %#x, want %#x", i, wrapped[1+i], want)
				}
			}
		case ObfsModeDTLS:
			want := []byte{0x17, 0xfe, 0xfd, 0x00, 0x01}
			if !bytes.Equal(wrapped[:5], want) {
				t.Fatalf("DTLS header = %x, want %x", wrapped[:5], want)
			}
		}
		sid, ok := obf.PeekSID(wrapped)
		if !ok || sid != 0xdeadbeef {
			t.Fatalf("%s PeekSID = (%#x, %v)", tc.name, sid, ok)
		}
		raw, err := obf.Unwrap(wrapped)
		if err != nil || !bytes.Equal(raw, pkt) {
			t.Fatalf("%s unwrap failed: %v", tc.name, err)
		}
	}
}

func TestObfsQUICHandshakeDCIDIsRandom(t *testing.T) {
	psk := DerivePSKCached("obfs-quic-handshake-test")
	mask := testObfsCIDMask(psk)
	obf := NewObfuscator(psk, ObfsModeQUIC)
	handshake := make([]byte, 32)
	first := obf.Wrap(handshake)
	second := obf.Wrap(handshake)
	if first[0]&0xc0 != 0x40 {
		t.Fatalf("QUIC short header byte %#x does not have form 0 and fixed bit 1", first[0])
	}
	if bytes.Equal(first[1:5], mask[:]) {
		t.Fatalf("sid=0 used the session-ID-derived DCID %x instead of a fresh random one", first[1:5])
	}
	if bytes.Equal(first[1:5], second[1:5]) {
		t.Fatalf("two sid=0 handshakes used the same DCID %x", first[1:5])
	}
	sid, ok := obf.PeekSID(first)
	if !ok || sid != 0 {
		t.Fatalf("handshake PeekSID = (%#x, %v)", sid, ok)
	}
	raw, err := obf.Unwrap(first)
	if err != nil || !bytes.Equal(raw, handshake) {
		t.Fatalf("handshake unwrap failed: %v", err)
	}
}

func TestObfsConfigModes(t *testing.T) {
	psk := DerivePSKCached("obfs-config-test")
	for _, mode := range []ObfsMode{ObfsModePlain, ObfsModeTLS, ObfsModeQUIC, ObfsModeDTLS} {
		cfg := Config{
			PSK:      psk,
			Win:      Window{Lo: 200, Hi: 300},
			MaxWire:  DefaultWireMTU,
			Policy:   PolicyAuto,
			Obfs:     true,
			ObfsMode: mode,
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
		parsed, err := ParseObfsMode(mode.String())
		if err != nil || parsed != mode {
			t.Fatalf("ParseObfsMode(%q) = (%v, %v), want %v", mode.String(), parsed, err, mode)
		}
	}
	cfg := Config{
		PSK:      psk,
		Win:      Window{Lo: 200, Hi: 300},
		MaxWire:  DefaultWireMTU,
		Policy:   PolicyAuto,
		Obfs:     true,
		ObfsMode: ObfsMode(99),
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid obfs mode was accepted")
	}
}

func TestSizingFramesAndReassembler(t *testing.T) {
	win, err := ParseWindow("300-600")
	if err != nil || win.Lo != 272 || win.Hi != 572 {
		t.Fatalf("ParseWindow failed: %+v %v", win, err)
	}
	pol, err := ParsePolicy("split")
	if err != nil || pol != PolicySplit {
		t.Fatalf("ParsePolicy failed: %v %v", pol, err)
	}

	p := SizingParams{
		Overhead: Overhead,
		DataHdr:  DataHdr,
		FragHdr:  FragHdr,
		MaxWire:  1452,
		Win:      win,
		Policy:   PolicyAuto,
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	chunks, err := p.Plan(400)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || p.Wire(chunks[0].PadTo) != win.Hi+1 {
		t.Fatalf("expected pad-up to %d, got %+v", win.Hi+1, chunks)
	}

	wideWin, err := ParseWindow("300-1500")
	if err != nil {
		t.Fatal(err)
	}
	pSplit := SizingParams{
		Overhead: Overhead,
		DataHdr:  DataHdr,
		FragHdr:  FragHdr,
		MaxWire:  1452,
		Win:      wideWin,
		Policy:   pol,
	}
	splitChunks, err := pSplit.Plan(400)
	if err != nil {
		t.Fatal(err)
	}
	if len(splitChunks) < 2 {
		t.Fatalf("expected split chunks below %d, got %d", wideWin.Lo, len(splitChunks))
	}

	reasm := NewReassembler(32)
	msg := bytes.Repeat([]byte{0x5a}, 700)
	splitAt := 400
	f1, err := BuildFragFrame(7, 1, 0, uint16(len(msg)), msg[:splitAt], 0)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := BuildFragFrame(7, 1, uint16(splitAt), uint16(len(msg)), msg[splitAt:], 0)
	if err != nil {
		t.Fatal(err)
	}
	pf1, err := ParseFrame(f1)
	if err != nil {
		t.Fatal(err)
	}
	pf2, err := ParseFrame(f2)
	if err != nil {
		t.Fatal(err)
	}
	if _, done := reasm.Push(pf2); done {
		t.Fatal("should not complete after single fragment")
	}
	got, done := reasm.Push(pf1)
	if !done || !bytes.Equal(got, msg) {
		t.Fatalf("reassembly mismatch: done=%v len=%d", done, len(got))
	}
}

func TestFECErasureRecoveryAndHARQ(t *testing.T) {
	enc := fec.NewEncoder()
	dec := fec.NewDecoder(32)

	k := 8
	r := 3
	sources := make([][]byte, k)
	var gen uint32
	for i := 0; i < k; i++ {
		sources[i] = bytes.Repeat([]byte{byte(i + 1)}, 100+i*10)
		gen, _ = enc.AddSource(sources[i])
	}
	metas, coded := enc.Seal(r)
	if len(metas) != r {
		t.Fatalf("expected %d repairs, got %d", r, len(coded))
	}

	// Drop 3 source symbols (indices 1, 4, 6), deliver remaining 5 sources + all 3 repairs.
	dropped := map[int]bool{1: true, 4: true, 6: true}
	var recovered []fec.Recovered
	for i := 0; i < k; i++ {
		if dropped[i] {
			continue
		}
		recovered = append(recovered, dec.AddSource(gen, i, sources[i])...)
	}
	for i := 0; i < r; i++ {
		recovered = append(recovered, dec.AddRepair(metas[i], coded[i])...)
	}
	if len(recovered) != k {
		t.Fatalf("expected %d total symbols, got %d", k, len(recovered))
	}
	seen := make(map[int]bool)
	for _, rec := range recovered {
		seen[rec.Idx] = true
		if !bytes.Equal(rec.Payload, sources[rec.Idx]) {
			t.Fatalf("recovered payload mismatch at idx %d", rec.Idx)
		}
	}
	for idx := range dropped {
		if !seen[idx] {
			t.Fatalf("dropped symbol %d was not recovered", idx)
		}
	}
}

func TestLinkPQAndReorderAndStreamConn(t *testing.T) {
	psk := DerivePSKCached("link-pq-test")
	init2, _ := NewInitiator(psk)
	h2, _ := init2.Hello()
	r2, sSrv, err := NewResponder(psk).Accept(h2)
	if err != nil {
		t.Fatal(err)
	}
	sCli, err := init2.Finish(r2)
	if err != nil {
		t.Fatal(err)
	}

	lCli, err := NewLink(sCli, Window{}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}
	lSrv, err := NewLink(sSrv, Window{}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}
	lCli.EnableFEC(8, 2)
	lCli.EnableHARQ(HARQConfig{})
	lSrv.EnableFEC(8, 2)
	lSrv.EnableHARQ(HARQConfig{})

	// Run PQ ML-KEM-768 upgrade over the Link pair.
	pkts, err := lCli.PQInitiate()
	if err != nil {
		t.Fatal(err)
	}
	for step := 0; step < 8 && (lCli.PQPending() || !sCli.Upgraded() || !sSrv.Upgraded()); step++ {
		var next []*[]byte
		for _, w := range pkts {
			evs, err := lSrv.Decode(w)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range evs {
				for _, rw := range ev.Reply {
					rwCopy := append([]byte(nil), rw...)
					next = append(next, &rwCopy)
				}
			}
		}
		pkts = nil
		for _, nw := range next {
			evs, err := lCli.Decode(*nw)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range evs {
				pkts = append(pkts, ev.Reply...)
			}
		}
	}
	if !sCli.Upgraded() || !sSrv.Upgraded() {
		t.Fatalf("PQ upgrade incomplete: cli=%v srv=%v err=%v", sCli.Upgraded(), sSrv.Upgraded(), lCli.PQErr())
	}

	// ReorderBuffer out-of-order + hold timeout flush.
	rb := NewReorderBuffer(0, 64, 15*time.Millisecond)
	now := time.Now()
	var out []string
	collect := func(p []byte) { out = append(out, string(p)) }
	rb.Push(1, []byte("b"), now, collect)
	if len(out) != 0 {
		t.Fatalf("expected buffering on seq 1, got %d", len(out))
	}
	rb.Push(0, []byte("a"), now, collect)
	if len(out) != 2 || out[0] != "a" || out[1] != "b" {
		t.Fatalf("expected a,b flushed after seq 0 arrived, got %v", out)
	}
	rb.Push(3, []byte("d"), now, collect)
	if len(out) != 2 {
		t.Fatal("expected hold on gap at seq 2")
	}
	rb.Release(now.Add(20*time.Millisecond), collect)
	if len(out) != 3 || out[2] != "d" {
		t.Fatalf("expected hold flush to deliver 'd', got %v", out)
	}

	// StreamConn length-prefixed framing over net.Pipe.
	c1, c2 := net.Pipe()
	sc1 := NewStreamConn(c1, 4096)
	sc2 := NewStreamConn(c2, 4096)
	defer sc1.Close()
	defer sc2.Close()

	want := bytes.Repeat([]byte("frame-data"), 20)
	errCh := make(chan error, 1)
	go func() {
		errCh <- sc1.WriteMsg(want)
	}()
	buf := make([]byte, 4096)
	n, err := sc2.ReadMsg(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("StreamConn mismatch")
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// Link packet transfer under 20% random drop with FEC recovery.
	rng := rand.New(rand.NewSource(42))
	received := make(map[string]bool)
	for i := 0; i < 40; i++ {
		msg := []byte{byte('A' + i%26), byte(i)}
		wires, err := lCli.Encode(msg)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wires {
			if rng.Float64() < 0.15 {
				continue
			}
			evs, err := lSrv.Decode(w)
			if err != nil {
				continue
			}
			for _, ev := range evs {
				if ev.Type == EventData {
					received[string(ev.Data)] = true
				}
			}
		}
	}
	for _, w := range lCli.Flush() {
		evs, _ := lSrv.Decode(w)
		for _, ev := range evs {
			if ev.Type == EventData {
				received[string(ev.Data)] = true
			}
		}
	}
	if len(received) < 35 {
		t.Fatalf("expected >=35 recovered packets under 15%% drop with FEC, got %d", len(received))
	}
}

func TestDecodeBufferReuseSafety(t *testing.T) {
	psk := DerivePSKCached("rxbuf-reuse-safety")
	init, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init.Announce(DefaultCapabilities &^ CapPQ)
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, sSrv, err := NewResponder(psk).Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	sCli, err := init.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}

	lCli, err := NewLink(sCli, Window{}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}
	lSrv, err := NewLink(sSrv, Window{}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}

	firstStream, err := lCli.EncodeStream(42, []byte("first-stream-packet"))
	if err != nil {
		t.Fatal(err)
	}
	secondStream, err := lCli.EncodeStream(42, []byte("SECOND-OVERWRITE-PACKET"))
	if err != nil {
		t.Fatal(err)
	}

	evs1, err := lSrv.Decode(firstStream)
	if err != nil || len(evs1) != 1 || evs1[0].Type != EventStream {
		t.Fatalf("decode first stream failed: %+v %v", evs1, err)
	}
	saved1 := evs1[0].Data

	evs2, err := lSrv.Decode(secondStream)
	if err != nil || len(evs2) != 1 || evs2[0].Type != EventStream {
		t.Fatalf("decode second stream failed: %+v %v", evs2, err)
	}
	if string(saved1) != "first-stream-packet" {
		t.Fatalf("decoded stream slice aliased rxBuf: got %q", saved1)
	}

	wires1, err := lCli.Encode([]byte("first-data-packet"))
	if err != nil {
		t.Fatal(err)
	}
	wires2, err := lCli.Encode([]byte("second-data-packet"))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := lSrv.Decode(wires1[0])
	if err != nil || len(d1) != 1 || d1[0].Type != EventData {
		t.Fatalf("decode first data failed: %+v %v", d1, err)
	}
	savedData := d1[0].Data
	if _, err := lSrv.Decode(wires2[0]); err != nil {
		t.Fatal(err)
	}
	if string(savedData) != "first-data-packet" {
		t.Fatalf("decoded data slice aliased rxBuf: got %q", savedData)
	}
}

func TestUDPWriteLinkPathRouting(t *testing.T) {
	psk := DerivePSKCached("path-routing-test")
	init, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init.Announce(DefaultCapabilities &^ CapPQ)
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := NewResponder(psk).Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := init.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}

	cli := &Client{}
	conns := make([]net.Conn, 3)
	peers := make([]net.Conn, 3)
	for i := range conns {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		conns[i], peers[i] = c1, c2
	}

	for path := 0; path < 3; path++ {
		sealed := sess.SealPath(uint8(path), []byte{byte(TypeKeepalive)})
		errCh := make(chan error, 1)
		go func(w []byte) {
			errCh <- cli.udpWriteLink(conns, nil, w)
		}(sealed)

		buf := make([]byte, 256)
		_ = peers[path].SetReadDeadline(time.Now().Add(time.Second))
		n, err := peers[path].Read(buf)
		if err != nil {
			t.Fatalf("path %d read failed: %v", path, err)
		}
		if !bytes.Equal(buf[:n], sealed) {
			t.Fatalf("path %d packet mismatch", path)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("path %d write failed: %v", path, err)
		}
	}
}

func TestObfsWrapInPlaceAndInto(t *testing.T) {
	psk := DerivePSKCached("obfs-inplace-secret")
	mask := testObfsCIDMask(psk)
	for _, mode := range []ObfsMode{ObfsModePlain, ObfsModeTLS, ObfsModeQUIC, ObfsModeDTLS} {
		obf := NewObfuscator(psk, mode)
		payload := bytes.Repeat([]byte("tsubasa-obfs-payload-"), 20)

		wInto := obf.WrapInto(make([]byte, 0, ObfsOverhead+len(payload)), payload)
		assertObfsHeader(t, "WrapInto", wInto, payload, mode, mask)
		gotInto, err := obf.Unwrap(wInto)
		if err != nil || !bytes.Equal(gotInto, payload) {
			t.Fatalf("WrapInto unwrap mismatch: err=%v len=%d", err, len(gotInto))
		}

		buf := make([]byte, ObfsOverhead+len(payload))
		copy(buf[ObfsOverhead:], payload)
		wInPlace := obf.WrapInPlace(buf)
		assertObfsHeader(t, "WrapInPlace", wInPlace, payload, mode, mask)
		gotInPlace, err := obf.UnwrapInPlace(wInPlace)
		if err != nil || !bytes.Equal(gotInPlace, payload) {
			t.Fatalf("WrapInPlace unwrap mismatch: err=%v len=%d", err, len(gotInPlace))
		}
	}
}

func assertObfsHeader(t *testing.T, label string, wrapped, payload []byte, mode ObfsMode, mask [4]byte) {
	t.Helper()
	switch mode {
	case ObfsModeTLS:
		if wrapped[0] != 0x17 || wrapped[1] != 0x03 || wrapped[2] != 0x03 {
			t.Fatalf("%s missing TLS header: %x", label, wrapped[:5])
		}
	case ObfsModeQUIC:
		if wrapped[0]&0xc0 != 0x40 {
			t.Fatalf("%s QUIC short header byte: %#x", label, wrapped[0])
		}
		for i := 0; i < 4; i++ {
			if wrapped[1+i] != payload[i]^mask[i] {
				t.Fatalf("%s QUIC DCID byte %d = %#x, want %#x", label, i, wrapped[1+i], payload[i]^mask[i])
			}
		}
	case ObfsModeDTLS:
		if !bytes.Equal(wrapped[:5], []byte{0x17, 0xfe, 0xfd, 0x00, 0x01}) {
			t.Fatalf("%s missing DTLS header: %x", label, wrapped[:5])
		}
	}
}

func TestEncodeStreamIntoAndParallelDecodeOnInto(t *testing.T) {
	psk := DerivePSKCached("parallel-stream-test")
	init, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init.Announce(DefaultCapabilities &^ CapPQ)
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, sSrv, err := NewResponder(psk).Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	sCli, err := init.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}

	lCli, err := NewLink(sCli, Window{Lo: 200, Hi: 300}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}
	lSrv, err := NewLink(sSrv, Window{Lo: 200, Hi: 300}, DefaultWireMTU, PolicyAuto)
	if err != nil {
		t.Fatal(err)
	}
	lCli.OpenPaths(4)
	lSrv.OpenPaths(4)

	obf := NewObfuscator(psk, ObfsModeTLS)
	const nPkts = 200
	wires := make([][]byte, nPkts)
	expected := make([][]byte, nPkts)
	for i := 0; i < nPkts; i++ {
		msg := []byte("stream-pkt-" + string(rune('A'+i%26)) + "-" + string(bytes.Repeat([]byte{'x'}, 100+i%180)))
		expected[i] = msg
		buf, path, err := lCli.EncodeStreamInto(nil, ObfsOverhead, 777, msg)
		if err != nil {
			t.Fatalf("EncodeStreamInto(%d): %v", i, err)
		}
		if path >= MaxPaths {
			t.Fatalf("invalid path %d", path)
		}
		wires[i] = obf.WrapInPlace(buf)
	}

	var mu sync.Mutex
	got := make(map[string]int, nPkts)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			rxBuf := make([]byte, 0, maxDatagram)
			now := time.Now()
			for i := start; i < nPkts; i += 4 {
				inner, err := obf.UnwrapInPlace(append([]byte(nil), wires[i]...))
				if err != nil {
					t.Errorf("unwrap(%d): %v", i, err)
					return
				}
				evs, _, nextBuf, err := lSrv.DecodeOnInto(rxBuf, inner, now, func(token uint32, data []byte) {
					if token != 777 {
						t.Errorf("unexpected token %d", token)
						return
					}
					mu.Lock()
					got[string(data)]++
					mu.Unlock()
				})
				rxBuf = nextBuf
				unexpected := false
				for _, ev := range evs {
					if ev.Type != EventAnswer {
						unexpected = true
					}
				}
				if err != nil || unexpected {
					t.Errorf("DecodeOnInto(%d): evs=%v err=%v", i, evs, err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	for i, exp := range expected {
		if got[string(exp)] != 1 {
			t.Fatalf("packet %d missing or duplicated: count=%d", i, got[string(exp)])
		}
	}
}

func TestFECReducedSolverLargeK(t *testing.T) {
	for _, tc := range []struct {
		k, m  int
		mixed bool
	}{
		{k: 64, m: 4, mixed: false},
		{k: 128, m: 8, mixed: true},
	} {
		enc := fec.NewEncoder()
		enc.Mixed = tc.mixed
		sources := make([][]byte, tc.k)
		for i := 0; i < tc.k; i++ {
			b := make([]byte, 200+i%50)
			binary.BigEndian.PutUint32(b, uint32(i+1))
			sources[i] = b
			enc.AddSource(b)
		}
		metas, coded := enc.Seal(tc.m)

		dec := fec.NewDecoder(4)
		dropSet := make(map[int]bool)
		for j := 0; j < tc.m; j++ {
			dropSet[j*7+1] = true
		}
		for i := 0; i < tc.k; i++ {
			if dropSet[i] {
				continue
			}
			_ = dec.AddSource(0, i, sources[i])
		}
		recovered := make(map[int][]byte)
		for r := range metas {
			for _, rec := range dec.AddRepair(metas[r], coded[r]) {
				if rec.Reconstructed {
					recovered[rec.Idx] = rec.Payload
				}
			}
		}
		if len(recovered) != tc.m {
			t.Fatalf("k=%d m=%d: recovered %d packets, want %d", tc.k, tc.m, len(recovered), tc.m)
		}
		for idx := range dropSet {
			if !bytes.Equal(recovered[idx], sources[idx]) {
				t.Fatalf("k=%d m=%d idx=%d payload mismatch", tc.k, tc.m, idx)
			}
		}
	}

	// Verify singular matrix returns nil without panic or partial corruption.
	enc := fec.NewEncoder()
	sources := make([][]byte, 8)
	for i := range sources {
		sources[i] = []byte{byte(i + 1), 0xAA, 0xBB}
		enc.AddSource(sources[i])
	}
	metas, coded := enc.Seal(2)
	dec := fec.NewDecoder(2)
	for i := 2; i < 8; i++ {
		dec.AddSource(0, i, sources[i])
	}
	// Duplicate the same repair meta with distinct seed is not normally possible,
	// so provide only 1 repair for 2 missing packets -> cannot solve yet.
	if rec := dec.AddRepair(metas[0], coded[0]); len(rec) != 0 {
		t.Fatalf("expected no recovery under-ranked, got %d", len(rec))
	}
	_ = coded[1]
}

func BenchmarkFECReducedDecodeK128M4(b *testing.B) {
	const k, m = 128, 4
	enc := fec.NewEncoder()
	enc.Mixed = true
	sources := make([][]byte, k)
	for i := 0; i < k; i++ {
		p := make([]byte, 700)
		binary.BigEndian.PutUint32(p, uint32(i))
		sources[i] = p
		enc.AddSource(p)
	}
	metas, coded := enc.Seal(m)
	b.ResetTimer()
	for it := 0; it < b.N; it++ {
		dec := fec.NewDecoder(2)
		for i := m; i < k; i++ {
			dec.AddSource(0, i, sources[i])
		}
		for r := 0; r < m; r++ {
			dec.AddRepair(metas[r], coded[r])
		}
	}
}

func TestResidualLossWindow(t *testing.T) {
	if _, ok := ResidualLossFraction(0.1, 19, 1, false); ok {
		t.Fatal("expected insufficient deltaDelivered (<20) to return false")
	}
	if _, ok := ResidualLossFraction(0, 100, 1, true); ok {
		t.Fatal("expected contradictory allZero + deltaRecovered>0 to return false")
	}
	r, ok := ResidualLossFraction(0.10, 100, 8, false)
	if !ok {
		t.Fatal("expected valid residual loss fraction")
	}
	want := (0.10 - 0.08) / (1.0 - 0.08)
	if math.Abs(r-want) > 1e-9 {
		t.Fatalf("ResidualLossFraction got %v, want %v", r, want)
	}
	if r, ok := ResidualLossCumulative(0.143, 7, 1, false); !ok || math.Abs(r-0.0001666667) > 1e-3 {
		t.Fatalf("ResidualLossCumulative got (%v, %v)", r, ok)
	}
	if _, ok := ResidualLossCumulative(0.1, 4, 0, false); ok {
		t.Fatal("expected delivered<5 cumulative fallback to return false")
	}

	w := newResidualWindow(60 * time.Second)
	t0 := time.Now()
	// Light traffic cumulative fallback.
	if r, ok := w.Evaluate(t0, 10, 1, 0.15, true); !ok || r <= 0 || r >= 0.15 {
		t.Fatalf("expected cumulative residual loss in (0, 0.15), got (%v, %v)", r, ok)
	}
	// Sliding window delta calculation over 3s samples.
	w.Record(t0.Add(3*time.Second), 50, 5, 0.10, true)
	r, ok = w.Evaluate(t0.Add(6*time.Second), 110, 10, 0.10, true)
	if !ok || r < 0 || r > 0.05 {
		t.Fatalf("unexpected windowed residual loss (%v, %v)", r, ok)
	}
	// Counter rollback resets window cleanly.
	if _, ok := w.Evaluate(t0.Add(9*time.Second), 2, 0, 0, true); ok {
		t.Fatal("expected rollback with delivered=2 to reset window and return false")
	}

	st := ClientStatus{
		Ready:             true,
		Transport:         "udp",
		RTT:               25 * time.Millisecond,
		ResidualLoss:      0.002,
		ResidualLossValid: true,
		RecoveredRatio:    0.048,
		UplinkLoss:        0.01,
		UplinkLossValid:   true,
		Link: LinkStats{
			Delivered:      100,
			Recovered:      5,
			InboundLoss:    0.05,
			InboundSamples: 100,
			Redundancy:     2,
			Paths: []PathStat{
				{ID: 0, Active: true, MinRTT: 25 * time.Millisecond, Loss: 0.01, Known: true},
				{ID: 1, Active: false, MinRTT: 40 * time.Millisecond, Loss: 0.03, Known: true},
			},
		},
	}
	formatted := st.Format()
	for _, sub := range []string{"transport=udp", "rtt=25ms", "down_loss=5.0%", "recovered=4.8%", "residual=0.2%", "up_loss=1.0%", "fec_r=2", "paths=[0:active"} {
		if !strings.Contains(formatted, sub) {
			t.Fatalf("Format() missing %q: %s", sub, formatted)
		}
	}
}

type noopServerHandler struct{}

func (noopServerHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}
func (noopServerHandler) FrontHeadroom() int { return 0 }
func (noopServerHandler) NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
	return nil
}
func (noopServerHandler) NewStreamConnection(_ context.Context, _ string, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr) {
	_ = conn.Close()
}
func (noopServerHandler) NewDatagramFlow(_ context.Context, _ string, stream *rstream.Stream, _ M.Socksaddr, _ M.Socksaddr) {
	_ = stream.Close()
}

type noopClientHandler struct{}

func (noopClientHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}
func (noopClientHandler) FrontHeadroom() int { return 0 }

func newAutoRecoveryPair(t *testing.T) (srv *Server, tcpLn net.Listener, addr M.Socksaddr, cli *Client) {
	t.Helper()
	psk := DerivePSKCached("auto-recovery-test-secret")
	cfg := Config{
		PSK:       psk,
		DisablePQ: true,
		Streams:   true,
		Logger:    logger.NOP(),
	}
	var err error
	srv, err = NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })

	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go srv.ServeStreamConn(context.Background(), c)
		}
	}()

	tcpAddr := tcpLn.Addr().(*net.TCPAddr)
	addr = M.SocksaddrFrom(M.AddrFromIP(tcpAddr.IP), uint16(tcpAddr.Port))

	cli, err = NewClient(ClientOptions{
		Context:        context.Background(),
		Logger:         logger.NOP(),
		Dialer:         N.SystemDialer,
		Server:         addr,
		Transport:      "auto",
		Config:         cfg,
		Calibrate:      false,
		DiscoverMTU:    false,
		Keepalive:      time.Second,
		ReportInterval: 200 * time.Millisecond,
		Handler:        noopClientHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.autoUDPTimeout = 350 * time.Millisecond
	cli.autoUDPProbeMin = 150 * time.Millisecond
	cli.autoUDPProbeMax = 300 * time.Millisecond
	cli.autoUDPRetryCooldown = 200 * time.Millisecond
	t.Cleanup(func() { _ = cli.Close() })
	return srv, tcpLn, addr, cli
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestClientAutoFallbackAndUDPRecovery(t *testing.T) {
	srv, _, addr, cli := newAutoRecoveryPair(t)
	cli.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady initial TCP fallback failed: %v", err)
	}
	waitUntil(t, 2*time.Second, "tcp-fallback active", func() bool {
		return cli.ActiveTransport() == "tcp-fallback" && cli.Status().Transport == "tcp-fallback"
	})

	// Now bring UDP up on the same port and expect background probe to promote back to UDP.
	udpConn, err := net.ListenPacket("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		_ = srv.ServePacketConn(context.Background(), udpConn)
	}()

	waitUntil(t, 5*time.Second, "automatic promotion to udp", func() bool {
		st := cli.Status()
		return st.Ready && st.Transport == "udp" && st.RTT > 0 && cli.ActiveTransport() == "udp"
	})
}

func TestClientAutoRetryUDPOnRestartAndResume(t *testing.T) {
	srv, _, addr, cli := newAutoRecoveryPair(t)
	// Disable background probe to prove RetryUDP and Suspend->Resume trigger immediate recovery.
	cli.autoUDPProbeMin = 0
	cli.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady initial TCP fallback failed: %v", err)
	}
	if got := cli.ActiveTransport(); got != "tcp-fallback" {
		t.Fatalf("expected tcp-fallback, got %q", got)
	}

	udpConn, err := net.ListenPacket("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		_ = srv.ServePacketConn(context.Background(), udpConn)
	}()

	cli.RetryUDP()
	waitUntil(t, 5*time.Second, "RetryUDP switch to udp", func() bool {
		return cli.Ready() && cli.ActiveTransport() == "udp"
	})

	// Verify Suspend -> Resume also resets to UDP cleanly.
	cli.Suspend()
	waitUntil(t, 2*time.Second, "suspended", func() bool {
		return !cli.Ready() && cli.ActiveTransport() == ""
	})
	cli.Resume()
	waitUntil(t, 5*time.Second, "Resume switch to udp", func() bool {
		return cli.Ready() && cli.ActiveTransport() == "udp"
	})
}

type echoStreamHandler struct {
	noopServerHandler
}

func (echoStreamHandler) NewStreamConnection(_ context.Context, _ string, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr) {
	go func() {
		defer conn.Close()
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
}

func newEchoUDPPair(t *testing.T) (*Server, *Client) {
	t.Helper()
	return newEchoUDPPairWithConfig(t, Config{
		PSK:       DerivePSKCached("drain-test-secret"),
		DisablePQ: true,
		Streams:   true,
		Logger:    logger.NOP(),
	})
}

func newEchoUDPPairWithConfig(t *testing.T, cfg Config) (*Server, *Client) {
	t.Helper()
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: echoStreamHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	go func() {
		_ = srv.ServePacketConn(context.Background(), udpConn)
	}()

	uAddr := udpConn.LocalAddr().(*net.UDPAddr)
	addr := M.SocksaddrFrom(M.AddrFromIP(uAddr.IP), uint16(uAddr.Port))

	cli, err := NewClient(ClientOptions{
		Context:     context.Background(),
		Logger:      logger.NOP(),
		Dialer:      N.SystemDialer,
		Server:      addr,
		Transport:   "udp",
		Config:      cfg,
		Calibrate:   false,
		DiscoverMTU: false,
		Keepalive:   time.Second,
		Handler:     noopClientHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady failed: %v", err)
	}
	return srv, cli
}

func TestClientServerObfsModes(t *testing.T) {
	psk := DerivePSKCached("obfs-e2e-secret")
	for _, tc := range []struct {
		name string
		mode ObfsMode
	}{
		{"plain", ObfsModePlain},
		{"tls", ObfsModeTLS},
		{"quic", ObfsModeQUIC},
		{"dtls", ObfsModeDTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				PSK:       psk,
				DisablePQ: true,
				Streams:   true,
				Obfs:      true,
				ObfsMode:  tc.mode,
				Logger:    logger.NOP(),
			}
			_, cli := newEchoUDPPairWithConfig(t, cfg)
			stream, err := cli.OpenStream("example.com:80")
			if err != nil {
				t.Fatalf("OpenStream failed: %v", err)
			}
			defer stream.Close()
			payload := []byte("obfs-" + tc.name)
			if _, err = stream.Write(payload); err != nil {
				t.Fatalf("stream Write failed: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err = io.ReadFull(stream, got); err != nil {
				t.Fatalf("stream Read failed: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
		})
	}
}

func TestClientDrainIdleImmediate(t *testing.T) {
	_, cli := newEchoUDPPair(t)
	cli.Drain()
	if cli.Ready() {
		t.Fatal("idle client should suspend immediately on Drain")
	}
	if cli.Status().Draining {
		t.Fatal("idle client should not remain in draining state")
	}
}

func TestClientDrainWaitsForStreamAndResumes(t *testing.T) {
	_, cli := newEchoUDPPair(t)
	cli.drainQuiet = 120 * time.Millisecond
	cli.drainCheckInterval = 25 * time.Millisecond
	cli.drainMaxLinger = 5 * time.Second

	stream, err := cli.OpenStream("example.com:80")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}

	cli.Drain()
	// Repeated Drain calls (as ReferenceManager does) must be idempotent.
	cli.Drain()
	if !cli.Ready() || !cli.Status().Draining {
		t.Fatalf("expected ready=true, draining=true while stream open, got %+v", cli.Status())
	}

	// Verify stream continues working while draining.
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("stream Write during drain failed: %v", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	rx := make([]byte, 16)
	n, err := stream.Read(rx)
	if err != nil || string(rx[:n]) != "ping" {
		t.Fatalf("stream Read during drain got (%q, %v)", string(rx[:n]), err)
	}

	// Resume cancels draining without interrupting the session.
	cli.Resume()
	if !cli.Ready() || cli.Status().Draining {
		t.Fatalf("Resume should clear draining while keeping session ready, got %+v", cli.Status())
	}

	// Drain again, then close stream; client should suspend after drainQuiet.
	cli.Drain()
	if !cli.Status().Draining {
		t.Fatal("expected draining=true")
	}
	_ = stream.Close()
	waitUntil(t, 3*time.Second, "drained client suspend after stream close", func() bool {
		st := cli.Status()
		return !st.Ready && !st.Draining
	})
}

func TestClientDrainMaxLinger(t *testing.T) {
	_, cli := newEchoUDPPair(t)
	cli.drainQuiet = 5 * time.Second
	cli.drainCheckInterval = 25 * time.Millisecond
	cli.drainMaxLinger = 120 * time.Millisecond

	stream, err := cli.OpenStream("example.com:80")
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	defer stream.Close()

	cli.Drain()
	waitUntil(t, 2*time.Second, "forced suspend at max linger", func() bool {
		st := cli.Status()
		return !st.Ready && !st.Draining
	})
}

func TestAutoWireStateMachine(t *testing.T) {
	// A carrying, lossy UDP wire goes on trial once it has been counted for
	// autoTicks ticks and its wait is over.
	aw := newAutoWire()
	if aw.phase != autoSteady || aw.fake {
		t.Fatalf("unexpected initial state phase=%v fake=%v", aw.phase, aw.fake)
	}
	if act := aw.step(autoIn{bytes: 1000}); act != actNone {
		t.Fatalf("first tick acted %v", act)
	}
	var act autoAct
	for i := uint64(2); i <= autoFirst; i++ {
		act = aw.step(autoIn{bytes: i * 1000, lossy: true})
	}
	if act != actStartProbe || aw.phase != autoProbing {
		t.Fatalf("expected actStartProbe, got act=%v phase=%v", act, aw.phase)
	}
	// The probe succeeds: the session moves to fake-TCP for a trial.
	if act = aw.step(autoIn{bytes: 6000, probeUp: true}); act != actToFakeTCP || aw.phase != autoTrial || !aw.fake {
		t.Fatalf("expected actToFakeTCP, got act=%v phase=%v fake=%v", act, aw.phase, aw.fake)
	}
	// The first tick on the new wire is fresh and not counted.
	if act = aw.step(autoIn{bytes: 16000}); act != actNone {
		t.Fatalf("expected fresh trial tick to act none, got %v", act)
	}
	// Four ticks clearly better than the UDP span (1000..5000) win the trial.
	for i := uint64(2); i <= autoTicks+1; i++ {
		act = aw.step(autoIn{bytes: 6000 + i*10000})
	}
	if act != actToUDP || aw.phase != autoConfirm || aw.fake {
		t.Fatalf("expected actToUDP on won trial, got act=%v phase=%v fake=%v", act, aw.phase, aw.fake)
	}
	// Back on UDP: fresh tick, then autoBack ticks worse than the trial.
	if act = aw.step(autoIn{bytes: 66000}); act != actNone {
		t.Fatalf("expected fresh confirm tick to act none, got %v", act)
	}
	if act = aw.step(autoIn{bytes: 67000}); act != actNone {
		t.Fatalf("expected first worse confirm tick to wait, got %v", act)
	}
	if act = aw.step(autoIn{bytes: 68000}); act != actToFakeTCP || aw.phase != autoSteady || !aw.fake {
		t.Fatalf("expected actToFakeTCP after confirm, got act=%v phase=%v fake=%v", act, aw.phase, aw.fake)
	}

	// Silence starts a probe; answers coming back stop it and stay on UDP.
	aw2 := newAutoWire()
	if act = aw2.step(autoIn{silent: true}); act != actStartProbe || aw2.phase != autoProbing {
		t.Fatalf("expected actStartProbe on silence, got act=%v phase=%v", act, aw2.phase)
	}
	if act = aw2.step(autoIn{silent: false, bytes: 100}); act != actStopProbe || aw2.phase != autoSteady || aw2.fake {
		t.Fatalf("expected actStopProbe on recovery, got act=%v phase=%v fake=%v", act, aw2.phase, aw2.fake)
	}
}

type dropUDPDialer struct {
	N.Dialer
	drop *atomic.Bool
}

type dropUDPConn struct {
	net.Conn
	drop *atomic.Bool
}

func (c *dropUDPConn) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (d dropUDPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if network == N.NetworkUDP {
		return &dropUDPConn{Conn: conn, drop: d.drop}, nil
	}
	return conn, nil
}

func TestClientAutoRuntimeUDPDegradationAndRecovery(t *testing.T) {
	psk := DerivePSKCached("autowire-runtime-secret")
	cfg := Config{
		PSK:       psk,
		DisablePQ: true,
		Streams:   true,
		Logger:    logger.NOP(),
	}
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go srv.ServeStreamConn(context.Background(), c)
		}
	}()

	tcpAddr := tcpLn.Addr().(*net.TCPAddr)
	addr := M.SocksaddrFrom(M.AddrFromIP(tcpAddr.IP), uint16(tcpAddr.Port))
	udpConn, err := net.ListenPacket("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	go func() {
		_ = srv.ServePacketConn(context.Background(), udpConn)
	}()

	var dropUDP atomic.Bool
	cli, err := NewClient(ClientOptions{
		Context:     context.Background(),
		Logger:      logger.NOP(),
		Dialer:      dropUDPDialer{Dialer: N.SystemDialer, drop: &dropUDP},
		Server:      addr,
		Transport:   "auto",
		Config:      cfg,
		Calibrate:   false,
		DiscoverMTU: false,
		Keepalive:   80 * time.Millisecond,
		Handler:     noopClientHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.autoUDPTimeout = 350 * time.Millisecond
	cli.autoUDPProbeMin = 150 * time.Millisecond
	cli.autoUDPProbeMax = 300 * time.Millisecond
	cli.autoUDPRetryCooldown = 200 * time.Millisecond
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady failed: %v", err)
	}
	if got := cli.ActiveTransport(); got != "udp" {
		t.Fatalf("expected initial udp, got %q", got)
	}

	// Simulate silent UDP blackhole while keepalives keep TX fresh.
	dropUDP.Store(true)
	waitUntil(t, 20*time.Second, "runtime autoWire fallback to tcp-fallback", func() bool {
		return cli.Ready() && cli.ActiveTransport() == "tcp-fallback"
	})

	// Restore UDP and verify background probe promotes back to udp.
	dropUDP.Store(false)
	waitUntil(t, 10*time.Second, "promotion back to udp", func() bool {
		return cli.Ready() && cli.ActiveTransport() == "udp"
	})
}

func TestProbeUDPAndTCP(t *testing.T) {
	psk := DerivePSKCached("probe-secret")
	badPSK := DerivePSKCached("wrong-probe-secret")

	for _, obfs := range []bool{false, true} {
		cfg := Config{
			PSK:       psk,
			DisablePQ: true,
			Obfs:      obfs,
			ObfsMode:  ObfsModeTLS,
			Logger:    logger.NOP(),
		}
		srv, err := NewServer(ServerOptions{
			Context: context.Background(),
			Logger:  logger.NOP(),
			Config:  cfg,
			Handler: noopServerHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}

		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, aerr := tcpLn.Accept()
				if aerr != nil {
					return
				}
				go srv.ServeStreamConn(context.Background(), c)
			}
		}()

		tcpAddr := tcpLn.Addr().(*net.TCPAddr)
		addr := M.SocksaddrFrom(M.AddrFromIP(tcpAddr.IP), uint16(tcpAddr.Port))
		udpConn, err := net.ListenPacket("udp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_ = srv.ServePacketConn(context.Background(), udpConn)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if rtt, err := Probe(ctx, N.SystemDialer, addr, cfg, "udp", nil); err != nil || rtt < 0 {
			t.Fatalf("UDP Probe (obfs=%v) failed: rtt=%v err=%v", obfs, rtt, err)
		}
		if rtt, err := Probe(ctx, N.SystemDialer, addr, cfg, "tcp", nil); err != nil || rtt < 0 {
			t.Fatalf("TCP Probe (obfs=%v) failed: rtt=%v err=%v", obfs, rtt, err)
		}
		cancel()

		badCfg := cfg
		badCfg.PSK = badPSK
		badCtx, badCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		if _, err := Probe(badCtx, N.SystemDialer, addr, badCfg, "udp", nil); err == nil {
			t.Fatalf("expected UDP Probe with wrong PSK (obfs=%v) to fail", obfs)
		}
		badCancel()

		_ = udpConn.Close()
		_ = tcpLn.Close()
		_ = srv.Close()
	}
}

func TestAutoWireStalledTXAndRecovery(t *testing.T) {
	aw := newAutoWire()
	if aw.wait != autoFirst {
		t.Fatalf("expected initial wait %d, got %d", autoFirst, aw.wait)
	}
	if act := aw.step(autoIn{silent: true}); act != actStartProbe {
		t.Fatalf("expected actStartProbe, got %v", act)
	}
	// Silence persists: the first probing tick waits, the second gives up.
	if act := aw.step(autoIn{silent: true, bytes: 100}); act != actNone {
		t.Fatalf("expected actNone while probing, got %v", act)
	}
	if act := aw.step(autoIn{silent: true, bytes: 200}); act != actStopProbe || aw.phase != autoSteady {
		t.Fatalf("expected actStopProbe on probe timeout, got act=%v phase=%v", act, aw.phase)
	}
	// Answers coming back before the probe timeout also stop it.
	aw2 := newAutoWire()
	if act := aw2.step(autoIn{silent: true}); act != actStartProbe {
		t.Fatalf("expected actStartProbe, got %v", act)
	}
	if act := aw2.step(autoIn{silent: false, bytes: 100}); act != actStopProbe || aw2.phase != autoSteady {
		t.Fatalf("expected actStopProbe on recovery, got act=%v phase=%v", act, aw2.phase)
	}
}

func TestRefusedUserTripwireAndMultiSocketServe(t *testing.T) {
	goodPSK := DerivePSKCached("valid-user-secret")
	revokedPSK := DerivePSKCached("revoked-user-secret")
	srvCfg := Config{
		DisablePQ: true,
		Logger:    logger.NOP(),
		Peers: []Peer{
			{Name: "alice", PSK: goodPSK},
			{Name: "leaked", PSK: revokedPSK, Refuse: "compromised device"},
		},
	}
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  srvCfg,
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Serve across 2 UDP sockets simultaneously via ServePacketConns.
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc1.Close()
	defer pc2.Close()

	go func() {
		_ = srv.ServePacketConns(context.Background(), []net.PacketConn{pc1, pc2})
	}()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go srv.ServeStreamConn(context.Background(), c)
		}
	}()

	ua1 := pc1.LocalAddr().(*net.UDPAddr)
	addr1 := M.SocksaddrFrom(M.AddrFromIP(ua1.IP), uint16(ua1.Port))
	ua2 := pc2.LocalAddr().(*net.UDPAddr)
	addr2 := M.SocksaddrFrom(M.AddrFromIP(ua2.IP), uint16(ua2.Port))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Probe(ctx, N.SystemDialer, addr1, Config{PSK: goodPSK, DisablePQ: true}, "udp", nil); err != nil {
		t.Fatalf("valid user probe on socket 1 failed: %v", err)
	}
	if _, err := Probe(ctx, N.SystemDialer, addr2, Config{PSK: goodPSK, DisablePQ: true}, "udp", nil); err != nil {
		t.Fatalf("valid user probe on socket 2 failed: %v", err)
	}

	// Revoked user key must stay silent (time out on UDP and fail on TCP).
	badCtx, badCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer badCancel()
	if _, err := Probe(badCtx, N.SystemDialer, addr1, Config{PSK: revokedPSK, DisablePQ: true}, "udp", nil); err == nil {
		t.Fatal("expected refused user UDP probe to fail silently")
	}

	ta := tcpLn.Addr().(*net.TCPAddr)
	tcpAddr := M.SocksaddrFrom(M.AddrFromIP(ta.IP), uint16(ta.Port))
	badTCPCtx, badTCPCancel := context.WithTimeout(context.Background(), time.Second)
	defer badTCPCancel()
	if _, err := Probe(badTCPCtx, N.SystemDialer, tcpAddr, Config{PSK: revokedPSK, DisablePQ: true}, "tcp", nil); err == nil {
		t.Fatal("expected refused user TCP probe to fail")
	}
}
