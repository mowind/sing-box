package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func testPSKBytes() []byte {
	psk := make([]byte, PSKSize)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	return psk
}

func TestParseAndFormatPSK(t *testing.T) {
	psk := testPSKBytes()
	encoded := FormatPSK(psk)
	if len(encoded) != base64.StdEncoding.EncodedLen(PSKSize) {
		t.Fatalf("unexpected formatted PSK length %d", len(encoded))
	}
	inputs := []string{
		encoded,
		" \n\t" + encoded + " \r\n",
		hex.EncodeToString(psk),
		base64.RawStdEncoding.EncodeToString(psk),
		base64.URLEncoding.EncodeToString(psk),
		base64.RawURLEncoding.EncodeToString(psk),
	}
	for _, input := range inputs {
		got, err := ParsePSK(input)
		if err != nil {
			t.Fatalf("ParsePSK(%q) error: %v", input, err)
		}
		if !bytes.Equal(got, psk) {
			t.Fatalf("ParsePSK(%q) returned wrong key", input)
		}
	}
	for _, bad := range []string{
		"",
		"   ",
		"not-a-psk",
		base64.StdEncoding.EncodeToString(make([]byte, PSKSize-1)),
		hex.EncodeToString(make([]byte, PSKSize-1)),
		strings.Repeat("z", 64),
	} {
		if _, err := ParsePSK(bad); err == nil {
			t.Fatalf("ParsePSK(%q) succeeded, want error", bad)
		}
	}
}

func TestPrimePSKAndDerivePSKCached(t *testing.T) {
	if err := PrimePSK("", make([]byte, PSKSize)); err == nil {
		t.Fatal("PrimePSK accepted an empty key")
	}
	if err := PrimePSK("sing-box-prime-short", make([]byte, PSKSize-1)); err == nil {
		t.Fatal("PrimePSK accepted a short PSK")
	}
	want := bytes.Repeat([]byte{0xab}, PSKSize)
	src := append([]byte(nil), want...)
	if err := PrimePSK("sing-box-prime-test", src); err != nil {
		t.Fatal(err)
	}
	src[0] = 0
	got := DerivePSKCached("sing-box-prime-test")
	if !bytes.Equal(got, want) {
		t.Fatal("DerivePSKCached did not return the primed PSK")
	}
	got[0] = 0
	again := DerivePSKCached("sing-box-prime-test")
	if !bytes.Equal(again, want) {
		t.Fatal("DerivePSKCached returned a shared slice")
	}
}

func TestPrimePSKsIsAtomicAndCopies(t *testing.T) {
	goodKey := "sing-box-atomic-good"
	badKey := "sing-box-atomic-bad"
	good := bytes.Repeat([]byte{0x11}, PSKSize)
	if err := PrimePSKs(map[string][]byte{
		goodKey: good,
		badKey:  make([]byte, PSKSize-1),
	}); err == nil {
		t.Fatal("PrimePSKs accepted an invalid entry")
	}
	lock := PSKCacheLock()
	keys := PSKCacheKeys()
	lock.Lock()
	_, goodExists := keys[goodKey]
	_, badExists := keys[badKey]
	lock.Unlock()
	if goodExists || badExists {
		t.Fatal("PrimePSKs mutated the cache before validating every entry")
	}
	second := bytes.Repeat([]byte{0x22}, PSKSize)
	if err := PrimePSKs(map[string][]byte{goodKey: good, "sing-box-atomic-second": second}); err != nil {
		t.Fatal(err)
	}
	if got := DerivePSKCached(goodKey); !bytes.Equal(got, good) {
		t.Fatal("first primed key missing")
	}
	if got := DerivePSKCached("sing-box-atomic-second"); !bytes.Equal(got, second) {
		t.Fatal("second primed key missing")
	}
}
