package tsubasa

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func udpListen(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	setUDPBuffers(c) // as ListenUDP gives the commands' wire sockets
	return c
}

func newPortSet(t *testing.T, n int) *PortSet {
	t.Helper()
	set := &PortSet{via: make(map[netip.AddrPort]portVia)}
	for i := 0; i < n; i++ {
		set.socks = append(set.socks, udpListen(t))
	}
	t.Cleanup(func() { _ = set.Close() })
	return set
}

// Where the answer to a flow leaves from is the port the flow came to, on the
// word of a datagram that authenticated; one that did not moves nothing that
// one has, and decides only while nothing else is known.
func TestAFlowIsAnsweredFromThePortItCameTo(t *testing.T) {
	set := newPortSet(t, 3)
	flow := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4000}
	if got := set.sockFor(flow); got != 0 {
		t.Fatalf("a flow never seen is answered from port %d of the set, want the first", got)
	}
	set.note(flow, 2, false)
	if got := set.sockFor(flow); got != 2 {
		t.Fatalf("a flow seen at the third port, nothing else known of it, is answered from %d", got)
	}
	set.note(flow, 1, true)
	if got := set.sockFor(flow); got != 1 {
		t.Fatalf("a flow that authenticated at the second port is answered from %d", got)
	}
	// A forged datagram from the same source address proves nothing and must
	// not move a mapping that an authenticated datagram has pinned.
	set.note(flow, 2, false)
	if got := set.sockFor(flow); got != 1 {
		t.Fatalf("a datagram that proved nothing moved an authenticated flow's answers to port %d", got)
	}
	set.note(flow, 0, true)
	if got := set.sockFor(flow); got != 0 {
		t.Fatalf("a flow that authenticated at another port is answered from %d", got)
	}
	set.mu.Lock()
	set.via[flowKey(flow)] = portVia{sock: 0, sure: true, at: time.Now().Add(-2 * viaLife).Unix()}
	set.mu.Unlock()
	set.prune(time.Now())
	if _, kept := set.via[flowKey(flow)]; kept {
		t.Fatal("a flow not seen for twice as long as flows are kept is still kept")
	}

	// An unauthenticated mapping dies the same way.
	flow2 := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 4001}
	set.note(flow2, 2, false)
	set.mu.Lock()
	set.via[flowKey(flow2)] = portVia{sock: 2, sure: false, at: time.Now().Add(-viaLife - time.Second).Unix()}
	set.mu.Unlock()
	set.prune(time.Now())
	if _, kept := set.via[flowKey(flow2)]; kept {
		t.Fatal("a flow not seen for longer than flows are kept is still kept")
	}
}

// A receive loop reads each port through its listener, and whatever socket of
// the set writes back to that flow uses the port the flow came to.
func TestPortSetListenersReadAndAnswerFromTheirOwnPort(t *testing.T) {
	set := newPortSet(t, 2)
	src, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	ports := set.ports()
	if len(ports) != 2 || int(ports[0]) != set.socks[0].LocalAddr().(*net.UDPAddr).Port || int(ports[1]) != set.socks[1].LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("ports() = %v, want the ports of the set's two sockets", ports)
	}
	if got := set.LocalAddr().String(); got != set.socks[0].LocalAddr().String() {
		t.Fatalf("LocalAddr() = %s, want the first socket's %s", got, set.socks[0].LocalAddr())
	}
	listeners := set.listeners()
	if len(listeners) != 2 {
		t.Fatalf("listeners() = %d wires, want 2", len(listeners))
	}
	for i, l := range listeners {
		if l.LocalAddr().String() != set.socks[i].LocalAddr().String() {
			t.Fatalf("listener %d is on %s, want %s", i, l.LocalAddr(), set.socks[i].LocalAddr())
		}
	}

	// Send to the second port and read it through its listener: the flow is
	// now known to reach the second socket, though nothing has authenticated.
	dst := set.socks[1].LocalAddr().(*net.UDPAddr)
	if _, err := src.WriteToUDP([]byte("ping"), dst); err != nil {
		t.Fatal(err)
	}
	if err := listeners[1].SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, from, err := listeners[1].ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ping" || from.Port != src.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("listener 1 read %q from %v, want ping from %v", buf[:n], from, src.LocalAddr())
	}
	if got := set.sockFor(from); got != 1 {
		t.Fatalf("the flow read at port 1 is routed to socket %d", got)
	}

	// Writing back through another listener still leaves from the port the
	// flow came to.
	if _, err := listeners[0].WriteToUDP([]byte("pong"), from); err != nil {
		t.Fatal(err)
	}
	if err := src.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, backFrom, err := src.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "pong" || backFrom.Port != int(ports[1]) {
		t.Fatalf("the answer came from port %d, want %d", backFrom.Port, ports[1])
	}

	// Confirming the flow through the listener that read it marks it sure.
	listeners[1].(*portSock).confirm(from)
	set.mu.RLock()
	v, ok := set.via[flowKey(from)]
	set.mu.RUnlock()
	if !ok || !v.sure || int(v.sock) != 1 {
		t.Fatalf("after confirm the flow is %+v, want sure on socket 1", v)
	}

	// A listener closes only itself; the set owns the sockets.
	if err := listeners[0].Close(); err != nil {
		t.Fatalf("portSock.Close() = %v, want nil", err)
	}
}

// A PortSet itself reads its first socket, carries deadlines to all of them,
// and closes all of them.
func TestPortSetReadFromUDPDeadlineAndClose(t *testing.T) {
	set := newPortSet(t, 2)
	src, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.WriteToUDP([]byte("first"), set.socks[0].LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if err := set.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, _, err := set.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "first" {
		t.Fatalf("ReadFromUDP = %q, %v; want first from the first socket", buf[:n], err)
	}
	if err := set.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := set.ReadFromUDP(buf); err == nil {
		t.Fatal("a past deadline on the set did not apply to its first socket")
	}
	if err := set.Close(); err != nil {
		t.Fatalf("PortSet.Close() = %v, want nil", err)
	}
	for i, c := range set.socks {
		if _, _, err := c.ReadFromUDP(buf); err == nil {
			t.Errorf("socket %d is still usable after the set was closed", i)
		}
	}
}

// listenRange reads a single port or HOST:FIRST-LAST, and rejects malformed
// ranges and ranges longer than a client can be told of.
func TestListenRangeParsesPortsAndRejectsBadRanges(t *testing.T) {
	host, first, last, ranged, err := listenRange("127.0.0.1:4000")
	if err != nil || ranged || host != "127.0.0.1" || first != 0 || last != 0 {
		t.Fatalf("single port: host=%q first=%d last=%d ranged=%v err=%v", host, first, last, ranged, err)
	}
	host, first, last, ranged, err = listenRange("127.0.0.1:4000-4002")
	if err != nil || !ranged || host != "127.0.0.1" || first != 4000 || last != 4002 {
		t.Fatalf("range: host=%q first=%d last=%d ranged=%v err=%v", host, first, last, ranged, err)
	}
	if _, first, last, ranged, err = listenRange("127.0.0.1:1-64"); err != nil || !ranged || first != 1 || last != 64 {
		t.Fatalf("a range of MaxPorts (%d) ports was refused: first=%d last=%d ranged=%v err=%v", MaxPorts, first, last, ranged, err)
	}
	_, _, _, _, err = listenRange("127.0.0.1:1-65")
	want := `tsubasa: listen "127.0.0.1:1-65": 65 ports, and a client is told of 64 at most`
	if err == nil || err.Error() != want {
		t.Fatalf("range over MaxPorts = %v, want %q", err, want)
	}
	for _, bad := range []string{
		"127.0.0.1:9-8",
		"127.0.0.1:0-3",
		"127.0.0.1:1-70000",
		"127.0.0.1:a-b",
		"127.0.0.1:4000-",
		"127.0.0.1:-4000",
	} {
		_, _, _, _, err := listenRange(bad)
		if err == nil {
			t.Errorf("listenRange took %q", bad)
			continue
		}
		if !strings.HasPrefix(err.Error(), "tsubasa: listen ") || !strings.Contains(err.Error(), "FIRST-LAST") {
			t.Errorf("listenRange(%q) error = %q, want a tsubasa: listen FIRST-LAST error", bad, err)
		}
	}
	if _, _, _, _, err := listenRange("not-an-address"); err == nil {
		t.Fatal("listenRange took an address with no host and port")
	}
}

// ListenPorts takes one port or a range of them.
func TestListenPortsTakesARange(t *testing.T) {
	c := udpListen(t)
	base := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	if base > 65533 {
		t.Skipf("port %d has no room for a range of three", base)
	}
	w, err := ListenPorts(fmt.Sprintf("127.0.0.1:%d-%d", base, base+2), false)
	if err != nil {
		t.Skipf("three ports from %d on are not all free: %v", base, err)
	}
	defer w.Close()
	set, ok := w.(*PortSet)
	if !ok {
		t.Fatalf("a range of three ports gave %T, want *PortSet", w)
	}
	ports := set.ports()
	if len(ports) != 3 || int(ports[0]) != base || int(ports[2]) != base+2 {
		t.Fatalf("a range of three ports gave ports %v, want %d..%d", ports, base, base+2)
	}
	if len(set.listeners()) != 3 {
		t.Fatalf("a range of three ports has %d listeners, want 3", len(set.listeners()))
	}
	for _, bad := range []string{"127.0.0.1:9-8", "127.0.0.1:0-3", "127.0.0.1:1-200", "127.0.0.1:a-b"} {
		if w, err := ListenPorts(bad, false); err == nil {
			w.Close()
			t.Errorf("ListenPorts took %q", bad)
		}
	}
	one, err := ListenPorts("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	if _, ok := one.(*net.UDPConn); !ok {
		t.Fatalf("one port gave %T, want the socket itself", one)
	}
}
