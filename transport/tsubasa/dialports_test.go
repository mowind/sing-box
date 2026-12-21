package tsubasa

import (
	"net"
	"testing"
)

// A handshake that is not answered sends the next to the server's next port,
// round and round; one found answering takes the next there. A server of
// one port, or one not heard from, leaves the address the client was given.
func TestTheNextHandshakeGoesToAPortFoundAnswering(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
	c := &Client{}
	key := server.String()
	if got := c.dialAddr(server); got.Port != 4000 {
		t.Fatalf("with nothing heard the handshake goes to %d", got.Port)
	}
	if next := c.dialFailedKey(key, uint16(server.Port), true); next != 0 || c.dialAddr(server).Port != 4000 {
		t.Fatal("a server not heard from has no other port to go to")
	}
	c.learnPortsKey(key, []uint16{4000, 4001, 4002})
	for _, want := range []int{4001, 4002, 4000, 4001} {
		tried := c.dialAddr(server)
		if next := c.dialFailedKey(key, uint16(tried.Port), true); int(next) != want || c.dialAddr(server).Port != want {
			t.Fatalf("no answer on %d: the next goes to %d, not %d", tried.Port, c.dialAddr(server).Port, want)
		}
	}
	c.dialOnKey(key, 4002)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port found answering does not take the next handshake")
	}
	c.dialOnKey(key, 5000)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port the server did not say it has took the next handshake")
	}
	c.learnPortsKey(key, []uint16{4000})
	if c.dialAddr(server).Port != 4000 || c.dialFailedKey(key, 4000, true) != 0 {
		t.Fatal("a server that now has one port is not reached at the address given")
	}
}

// Each server keeps its own plan: what one server says of its ports, or a
// handshake failing to it, leaves another server's address alone. The
// address the plan returns keeps the server's IP and zone.
func TestEachServerKeepsItsOwnDialPlan(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5000}
	c := &Client{}
	c.learnPortsKey(a.String(), []uint16{4000, 4001})
	c.learnPortsKey(b.String(), []uint16{5000, 5001})
	if next := c.dialFailedKey(a.String(), 4000, true); next != 4001 {
		t.Fatalf("no answer on a's given port: the next goes to %d, want 4001", next)
	}
	if got := c.dialAddr(a); got.Port != 4001 || !got.IP.Equal(a.IP) || got.Zone != a.Zone {
		t.Fatalf("a's next handshake goes to %v, want port 4001 at %v with zone %q", got, a.IP, a.Zone)
	}
	if got := c.dialAddr(b); got.Port != 5000 {
		t.Fatalf("failing a handshake with a moved b's next handshake to %d", got.Port)
	}
	c.dialOnKey(b.String(), 4001)
	if got := c.dialAddr(b); got.Port != 5000 {
		t.Fatalf("a port b never named took b's next handshake to %d", got.Port)
	}

	zone := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 6000, Zone: "eth0"}
	c.learnPortsKey(zone.String(), []uint16{6000, 6001})
	c.dialFailedKey(zone.String(), 6000, true)
	if got := c.dialAddr(zone); got.Port != 6001 || got.Zone != "eth0" || !got.IP.Equal(zone.IP) {
		t.Fatalf("a zoned server's next handshake goes to %v, want port 6001 with zone eth0", got)
	}
}

// A port the session was made on stops answering: a flow to another port that
// carries the traffic moves the next handshake there (dialOn); with no such
// flow, the next handshake is sent to the session's port, goes unanswered, and
// the one after it rotates to the server's next port (dialFailed).
func TestHandshakeLeavesAPortThatStoppedAnswering(t *testing.T) {
	t.Run("a flow to another port carries the traffic", func(t *testing.T) {
		server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
		c := &Client{}
		c.learnPortsKey(server.String(), []uint16{4000, 4001, 4002, 4003})
		c.dialOnKey(server.String(), 4003)
		if got := c.dialAddr(server); got.Port != 4003 {
			t.Fatalf("the next handshake goes to %d, want the port found answering, 4003", got.Port)
		}
	})
	t.Run("nothing but the session's port tried yet", func(t *testing.T) {
		server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
		c := &Client{}
		c.learnPortsKey(server.String(), []uint16{4000, 4001, 4002, 4003})
		if got := c.dialAddr(server); got.Port != 4000 {
			t.Fatalf("with no flow to another port the next handshake goes to %d already", got.Port)
		}
		if next := c.dialFailedKey(server.String(), 4000, true); next != 4001 {
			t.Fatalf("after an unanswered handshake the next goes to %d, want 4001", next)
		}
		if got := c.dialAddr(server); got.Port != 4001 {
			t.Fatalf("after an unanswered handshake the next handshake goes to %d, want 4001", got.Port)
		}
	})
}

// A server that redirects a range of ports to its listening port names no
// ports of its own: each new session draws a fresh port from the configured
// range, a handshake that goes unanswered moves to the next port in order and
// wraps at the end, and the address keeps the server's IP and zone.
func TestStaticPortRangeDrawsFreshPortsAndRotatesOnFailure(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000, Zone: "eth0"}
	c := &Client{
		cfg: Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(n int) int {
			if n != 3 {
				t.Fatalf("picked from %d ports, want 3", n)
			}
			return 1
		},
	}
	key := server.String()
	if got := c.dialStart(key, true); got != 15001 {
		t.Fatalf("first handshake goes to %d, want 15001", got)
	}
	if got := c.dialAddr(server); got.Port != 15001 || !got.IP.Equal(server.IP) || got.Zone != "eth0" {
		t.Fatalf("dialAddr = %v, want port 15001 at %v with zone eth0", got, server.IP)
	}
	if got := c.dialStart(key, true); got != 15002 {
		t.Fatalf("a fresh draw picked %d again; want 15002", got)
	}
	if got := c.dialAddr(server).Port; got != 15002 {
		t.Fatalf("dialAddr port = %d, want 15002", got)
	}
	if next := c.dialFailedKey(key, 15002, true); next != 15000 {
		t.Fatalf("after 15002 failed the next goes to %d, want 15000", next)
	}
	if got := c.dialStart(key, true); got != 15000 {
		t.Fatalf("the handshake after a failure goes to %d, want 15000", got)
	}
	if next := c.dialFailedKey(key, 15000, true); next != 15001 {
		t.Fatalf("after 15000 failed the next goes to %d, want 15001", next)
	}
	if got := c.dialStart(key, true); got != 15001 {
		t.Fatalf("the handshake after a failure goes to %d, want 15001", got)
	}
	if next := c.dialFailedKey(key, 15001, true); next != 15002 {
		t.Fatalf("after 15001 failed the next goes to %d, want 15002", next)
	}
	if next := c.dialFailedKey(key, 15002, true); next != 15000 {
		t.Fatalf("a failure on 15002 goes to %d, want 15000", next)
	}
	if got := c.dialAddr(server).Port; got != 15000 {
		t.Fatalf("dialAddr after dialFailed = %d, want 15000", got)
	}
}

func TestStaticPortRangeSinglePort(t *testing.T) {
	c := &Client{
		cfg: Config{ServerPortRange: PortRange{First: 15300, Last: 15300}},
		dialPick: func(n int) int {
			if n != 1 {
				t.Fatalf("picked from %d ports, want 1", n)
			}
			return 0
		},
	}
	key := "example.com:15300"
	if got := c.dialStart(key, true); got != 15300 {
		t.Fatalf("single-port range picks %d, want 15300", got)
	}
	if next := c.dialFailedKey(key, 15300, true); next != 0 {
		t.Fatalf("a single port has no next port, got %d", next)
	}
	if got := c.dialStart(key, true); got != 15300 {
		t.Fatalf("after the only port failed the next handshake goes to %d, want 15300", got)
	}
}

// The static range is for UDP handshakes only: fake-TCP keeps the server's
// base port and still uses the ports the server named.
func TestStaticPortRangeOnlyOnUDP(t *testing.T) {
	c := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15001}},
		dialPick: func(int) int { return 0 },
	}
	key := "example.com:15300"
	if got := c.dialStart(key, false); got != 0 {
		t.Fatalf("fake-TCP used the static range: port %d", got)
	}
	if next := c.dialFailedKey(key, 15300, false); next != 0 {
		t.Fatalf("fake-TCP rotated through the static range: port %d", next)
	}
	c.learnPortsKey(key, []uint16{15300, 15301})
	if got := c.dialStart(key, false); got != 0 {
		t.Fatalf("fake-TCP handshake before a failure goes to %d, want the base port", got)
	}
	if next := c.dialFailedKey(key, 15300, false); next != 15301 {
		t.Fatalf("fake-TCP after a failure goes to %d, want the server's next port 15301", next)
	}
	if got := c.dialStart(key, false); got != 15301 {
		t.Fatalf("fake-TCP handshake goes to %d, want 15301", got)
	}
	if got := c.dialPortFor(key, false); got != 15301 {
		t.Fatalf("dialPortFor(fake-TCP) = %d, want 15301", got)
	}
	if got := c.dialStart(key, true); got != 15301 {
		t.Fatalf("a server that named its ports is not overridden by the range: got %d, want 15301", got)
	}
	c.learnPortsKey(key, []uint16{15300})
	if got := c.dialStart(key, true); got != 15000 {
		t.Fatalf("after the server named one port the range applies again: got %d, want 15000", got)
	}
}

func TestStaticPortRangeServerPortsTakePriority(t *testing.T) {
	c := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(int) int { return 1 },
	}
	key := "example.com:15300"
	if got := c.dialStart(key, true); got != 15001 {
		t.Fatalf("first handshake goes to %d, want 15001", got)
	}
	c.learnPortsKey(key, []uint16{4000, 4001})
	if got := c.dialStart(key, true); got != 0 {
		t.Fatalf("after the server named ports the handshake goes to %d, want the base port", got)
	}
	if next := c.dialFailedKey(key, 4000, true); next != 4001 {
		t.Fatalf("after a failure the handshake goes to %d, want the server's next port 4001", next)
	}
	if got := c.dialStart(key, true); got != 4001 {
		t.Fatalf("handshake goes to %d, want 4001", got)
	}
	c.learnPortsKey(key, []uint16{4000})
	if got := c.dialStart(key, true); got != 15001 {
		t.Fatalf("after the server named one port the range applies again: got %d, want 15001", got)
	}
}

func TestStaticPortRangeDialOnAndLearnPorts(t *testing.T) {
	c := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(int) int { return 0 },
	}
	key := "example.com:15300"
	if got := c.dialStart(key, true); got != 15000 {
		t.Fatalf("first handshake goes to %d, want 15000", got)
	}
	c.dialOnKey(key, 15002)
	if got := c.dialStart(key, true); got != 15002 {
		t.Fatalf("a port in the range found answering takes the next handshake to %d, want 15002", got)
	}
	c.dialOnKey(key, 20000)
	if got := c.dialPort(key); got != 15002 {
		t.Fatalf("a port outside the range changed the plan to %d, want 15002", got)
	}
	if got := c.dialStart(key, true); got != 15000 {
		t.Fatalf("a fresh draw after 15002 goes to %d, want 15000", got)
	}

	c2 := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(int) int { return 0 },
	}
	c2.dialStart(key, true)
	c2.learnPortsKey(key, []uint16{15000, 15002})
	if got := c2.dialStart(key, true); got != 15000 {
		t.Fatalf("a named port inside the range is kept: got %d, want 15000", got)
	}
	if next := c2.dialFailedKey(key, 15000, true); next != 15002 {
		t.Fatalf("after 15000 failed the next goes to %d, want the server's next port 15002", next)
	}
}

func TestStaticPortRangeWrapsAt65535AndNoRangeStaysPut(t *testing.T) {
	c := &Client{cfg: Config{ServerPortRange: PortRange{First: 65534, Last: 65535}}}
	key := "example.com:1"
	if next := c.dialFailedKey(key, 65535, true); next != 65534 {
		t.Fatalf("after 65535 failed the next goes to %d, want 65534", next)
	}
	if next := c.dialFailedKey(key, 65534, true); next != 65535 {
		t.Fatalf("after 65534 failed the next goes to %d, want 65535", next)
	}
	if got := c.dialPortFor(key, true); got != 65535 {
		t.Fatalf("dialPortFor(UDP) = %d, want 65535", got)
	}
	if got := c.dialPortFor(key, false); got != 0 {
		t.Fatalf("dialPortFor(fake-TCP) = %d, want the base port", got)
	}

	plain := &Client{}
	if got := plain.dialStart(key, true); got != 0 {
		t.Fatalf("without a range dialStart = %d, want the base port", got)
	}
	if got := plain.dialFailedKey(key, 4000, true); got != 0 {
		t.Fatalf("without a range dialFailed = %d, want the base port", got)
	}
}
