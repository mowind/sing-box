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
	at := func(port int) *net.UDPAddr { return &net.UDPAddr{IP: server.IP, Port: port} }
	if got := c.dialAddr(server); got.Port != 4000 {
		t.Fatalf("with nothing heard the handshake goes to %d", got.Port)
	}
	if next := c.dialFailed(server, server); next != 0 || c.dialAddr(server).Port != 4000 {
		t.Fatal("a server not heard from has no other port to go to")
	}
	c.learnPorts(server, []uint16{4000, 4001, 4002})
	for _, want := range []int{4001, 4002, 4000, 4001} {
		tried := c.dialAddr(server)
		if next := c.dialFailed(server, tried); int(next) != want || c.dialAddr(server).Port != want {
			t.Fatalf("no answer on %d: the next goes to %d, not %d", tried.Port, c.dialAddr(server).Port, want)
		}
	}
	c.dialOn(server, 4002)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port found answering does not take the next handshake")
	}
	c.dialOn(server, 5000)
	if c.dialAddr(server).Port != 4002 {
		t.Fatal("a port the server did not say it has took the next handshake")
	}
	c.learnPorts(server, []uint16{4000})
	if c.dialAddr(server).Port != 4000 || c.dialFailed(server, at(4000)) != 0 {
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
	c.learnPorts(a, []uint16{4000, 4001})
	c.learnPorts(b, []uint16{5000, 5001})
	if next := c.dialFailed(a, a); next != 4001 {
		t.Fatalf("no answer on a's given port: the next goes to %d, want 4001", next)
	}
	if got := c.dialAddr(a); got.Port != 4001 || !got.IP.Equal(a.IP) || got.Zone != a.Zone {
		t.Fatalf("a's next handshake goes to %v, want port 4001 at %v with zone %q", got, a.IP, a.Zone)
	}
	if got := c.dialAddr(b); got.Port != 5000 {
		t.Fatalf("failing a handshake with a moved b's next handshake to %d", got.Port)
	}
	c.dialOn(b, 4001)
	if got := c.dialAddr(b); got.Port != 5000 {
		t.Fatalf("a port b never named took b's next handshake to %d", got.Port)
	}

	zone := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 6000, Zone: "eth0"}
	c.learnPorts(zone, []uint16{6000, 6001})
	c.dialFailed(zone, zone)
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
		c.learnPorts(server, []uint16{4000, 4001, 4002, 4003})
		c.dialOn(server, 4003)
		if got := c.dialAddr(server); got.Port != 4003 {
			t.Fatalf("the next handshake goes to %d, want the port found answering, 4003", got.Port)
		}
	})
	t.Run("nothing but the session's port tried yet", func(t *testing.T) {
		server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
		c := &Client{}
		c.learnPorts(server, []uint16{4000, 4001, 4002, 4003})
		if got := c.dialAddr(server); got.Port != 4000 {
			t.Fatalf("with no flow to another port the next handshake goes to %d already", got.Port)
		}
		if next := c.dialFailed(server, server); next != 4001 {
			t.Fatalf("after an unanswered handshake the next goes to %d, want 4001", next)
		}
		if got := c.dialAddr(server); got.Port != 4001 {
			t.Fatalf("after an unanswered handshake the next handshake goes to %d, want 4001", got.Port)
		}
	})
}
