package tsubasa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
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
	if len(hello) != HSPadTo || !IsInit(hello) {
		t.Fatalf("unexpected hello size %d", len(hello))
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
	if out := rb.Push(1, []byte("b"), now); len(out) != 0 {
		t.Fatalf("expected buffering on seq 1, got %d", len(out))
	}
	if out := rb.Push(0, []byte("a"), now); len(out) != 2 {
		t.Fatalf("expected 2 flushed after seq 0 arrived, got %d", len(out))
	}
	if out := rb.Push(3, []byte("d"), now); len(out) != 0 {
		t.Fatal("expected hold on gap at seq 2")
	}
	if out := rb.Flush(now.Add(20 * time.Millisecond)); len(out) != 1 || string(out[0]) != "d" {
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
