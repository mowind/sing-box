package process

import (
	"net/netip"
	"testing"
	"time"
)

func TestRefreshGateDutyCycle(t *testing.T) {
	now := time.Unix(1000, 0)
	gate := refreshGate{
		now: func() time.Time { return now },
	}

	calls := 0
	// First refresh takes 10ms -> next 40ms ((refreshDuty-1)*10ms) must be gated.
	ok := gate.refresh(func() error {
		calls++
		now = now.Add(10 * time.Millisecond)
		return nil
	})
	if !ok || calls != 1 {
		t.Fatalf("expected initial refresh to run, ok=%v calls=%d", ok, calls)
	}

	now = now.Add(25 * time.Millisecond)
	if gate.refresh(func() error { calls++; return nil }) {
		t.Fatal("expected refresh within cooldown to be suppressed")
	}
	if calls != 1 {
		t.Fatalf("expected calls=1, got %d", calls)
	}

	now = now.Add(15 * time.Millisecond) // exact end of 40ms cooldown
	ok = gate.refresh(func() error {
		calls++
		now = now.Add(5 * time.Millisecond)
		return nil
	})
	if !ok || calls != 2 {
		t.Fatalf("expected refresh after cooldown, ok=%v calls=%d", ok, calls)
	}

	gate.reset()
	ok = gate.refresh(func() error { calls++; return nil })
	if !ok || calls != 3 {
		t.Fatalf("expected refresh immediately after reset, ok=%v calls=%d", ok, calls)
	}
}

func TestSocketTableLookup(t *testing.T) {
	tbl := buildSocketTable([]socketFlow{
		{
			proto:      sockProtoTCP,
			localAddr:  netip.MustParseAddr("192.168.1.10"),
			localPort:  50000,
			remoteAddr: netip.MustParseAddr("1.1.1.1"),
			remotePort: 443,
			pid:        101,
		},
		{
			proto:      sockProtoTCP,
			localAddr:  netip.MustParseAddr("192.168.1.10"),
			localPort:  50000,
			remoteAddr: netip.MustParseAddr("8.8.8.8"),
			remotePort: 443,
			pid:        102,
		},
		{
			proto:     sockProtoUDP,
			localAddr: netip.MustParseAddr("0.0.0.0"),
			localPort: 5353,
			pid:       201,
		},
		{
			proto:     sockProtoUDP,
			localAddr: netip.MustParseAddr("::"),
			localPort: 6000,
			pid:       202,
		},
	})

	pid, ok := tbl.lookup(sockProtoTCP, netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:443"))
	if !ok || pid != 102 {
		t.Fatalf("expected TCP exact match pid 102, got pid=%d ok=%v", pid, ok)
	}

	// Unbound IPv4 UDP fallback.
	pid, ok = tbl.lookup(sockProtoUDP, netip.MustParseAddrPort("192.168.1.10:5353"), netip.MustParseAddrPort("1.1.1.1:53"))
	if !ok || pid != 201 {
		t.Fatalf("expected UDP v4 unspecified fallback pid 201, got pid=%d ok=%v", pid, ok)
	}

	// Unbound IPv6 UDP fallback, must not match IPv4 queries.
	pid, ok = tbl.lookup(sockProtoUDP, netip.MustParseAddrPort("[fe80::1]:6000"), netip.MustParseAddrPort("[2001:4860:4860::8888]:53"))
	if !ok || pid != 202 {
		t.Fatalf("expected UDP v6 unspecified fallback pid 202, got pid=%d ok=%v", pid, ok)
	}
	if _, ok := tbl.lookup(sockProtoUDP, netip.MustParseAddrPort("192.168.1.10:6000"), netip.MustParseAddrPort("1.1.1.1:53")); ok {
		t.Fatal("IPv6 unspecified socket must not match IPv4 flow")
	}
}

func TestPIDPathCacheEpochInvalidation(t *testing.T) {
	c := newPIDPathCache()
	_, epoch1, ok := c.lookup(42)
	if ok {
		t.Fatal("expected initial cache miss")
	}
	c.store(42, `C:\old.exe`, epoch1)
	if path, _, ok := c.lookup(42); !ok || path != `C:\old.exe` {
		t.Fatalf("expected cached old.exe, got %q ok=%v", path, ok)
	}

	// Start lookup in epoch1, invalidate (table refresh), then stale store arrives.
	_, staleEpoch, ok := c.lookup(77)
	if ok {
		t.Fatal("expected miss for pid 77")
	}
	c.invalidate()
	if _, _, ok := c.lookup(42); ok {
		t.Fatal("expected pid 42 invalidated after refresh")
	}
	c.store(77, `C:\stale-pid-reused.exe`, staleEpoch)
	if path, _, ok := c.lookup(77); ok {
		t.Fatalf("expected stale-epoch store to be rejected, got %q", path)
	}
}
