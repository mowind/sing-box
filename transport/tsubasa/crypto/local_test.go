package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestSealPathInPlaceAndOpenPacketInto(t *testing.T) {
	client, server := sessionPair(t, 0)
	plain := []byte("sing-box in-place payload")
	const path = uint8(3)

	buf := make([]byte, 12+len(plain)+tagSize)
	copy(buf[12:], plain)
	sealed, ctr := client.SealPathInPlace(buf, path, len(plain))
	if len(sealed) != 12+len(plain)+tagSize {
		t.Fatalf("unexpected sealed length %d", len(sealed))
	}
	if &sealed[0] != &buf[0] {
		t.Fatal("SealPathInPlace did not seal in place")
	}
	if got := binary.BigEndian.Uint64(sealed[4:12]); got != ctr {
		t.Fatalf("header counter %x != returned counter %x", got, ctr)
	}
	pk := ParseCounter(ctr)
	if pk.Path != path || pk.Upgraded || pk.Number != 0 {
		t.Fatalf("unexpected counter fields %+v", pk)
	}

	// A fresh session seals the same counter for the same (phase, path).
	other, _ := sessionPair(t, 0)
	reference := other.SealPath(path, plain)
	if got := binary.BigEndian.Uint64(reference[4:12]); got != ctr {
		t.Fatalf("SealPath counter %x differs from SealPathInPlace counter %x", got, ctr)
	}

	dst := make([]byte, 5, 64)
	pt, gotPK, err := server.OpenPacketInto(dst, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatalf("unexpected plaintext %q", pt)
	}
	if gotPK != (Packet{Path: path, Upgraded: false, Number: 0}) {
		t.Fatalf("unexpected packet metadata %+v", gotPK)
	}
	if len(pt) == 0 || &pt[0] != &dst[0] {
		t.Fatal("OpenPacketInto did not reuse dst")
	}
	if _, _, err := server.OpenPacketInto(nil, sealed); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate: got %v, want ErrReplay", err)
	}
}

func TestOpenPacketIntoErrors(t *testing.T) {
	client, server := sessionPair(t, 0)

	wire := client.Seal([]byte("short test"))
	if _, _, err := server.OpenPacketInto(nil, wire[:12+tagSize-1]); !errors.Is(err, ErrShort) {
		t.Fatalf("short packet: got %v, want ErrShort", err)
	}

	wire1 := client.Seal([]byte("first"))
	if _, _, err := server.OpenPacketInto(nil, wire1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := server.OpenPacketInto(nil, wire1); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate: got %v, want ErrReplay", err)
	}

	wire2 := client.Seal([]byte("second"))
	tampered := append([]byte(nil), wire2...)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := server.OpenPacketInto(nil, tampered); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered packet: got %v, want ErrAuth", err)
	}

	wrongID := append([]byte(nil), wire2...)
	wrongID[0] ^= 0xff
	if _, _, err := server.OpenPacketInto(nil, wrongID); !errors.Is(err, ErrWrongSession) {
		t.Fatalf("wrong session: got %v, want ErrWrongSession", err)
	}
}

func TestSealPathInPlaceAfterUpgrade(t *testing.T) {
	client, server := sessionPair(t, CapPQ)
	shared := []byte("sing-box upgrade shared secret")
	transcript := []byte("sing-box upgrade transcript")
	if err := client.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	if !client.Upgraded() {
		t.Fatal("client did not upgrade")
	}

	plain := []byte("after upgrade")
	buf := make([]byte, 12+len(plain)+tagSize)
	copy(buf[12:], plain)
	sealed, ctr := client.SealPathInPlace(buf, 1, len(plain))
	pk := ParseCounter(ctr)
	if !pk.Upgraded || pk.Path != 1 || pk.Number != 0 {
		t.Fatalf("unexpected upgraded counter fields %+v", pk)
	}

	// The server has not upgraded yet, so the second-phase packet cannot open.
	if _, _, err := server.OpenPacketInto(nil, sealed); !errors.Is(err, ErrAuth) {
		t.Fatalf("second phase before upgrade: got %v, want ErrAuth", err)
	}
	if err := server.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	pt, gotPK, err := server.OpenPacketInto(nil, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) || !gotPK.Upgraded || gotPK.Path != 1 {
		t.Fatalf("unexpected upgraded open: %q %+v", pt, gotPK)
	}

	// SealInitial still uses phase 0 and opens with Upgraded false.
	initial := client.SealInitial([]byte("initial"))
	pt, gotPK, err = server.OpenPacketInto(nil, initial)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "initial" || gotPK.Upgraded {
		t.Fatalf("unexpected initial open: %q %+v", pt, gotPK)
	}
}
