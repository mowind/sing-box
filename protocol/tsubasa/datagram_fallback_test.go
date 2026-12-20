package tsubasa

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

type fallbackIncoming struct {
	data []byte
	addr net.Addr
}

type fallbackPacketConn struct {
	closeOnce sync.Once
	closed    chan struct{}
	incoming  chan fallbackIncoming
	readErr   chan error

	mu     sync.Mutex
	writes []netip.AddrPort
}

func newFallbackPacketConn() *fallbackPacketConn {
	return &fallbackPacketConn{
		closed:   make(chan struct{}),
		incoming: make(chan fallbackIncoming, 4),
		readErr:  make(chan error, 1),
	}
}

func (c *fallbackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case err := <-c.readErr:
		return 0, nil, err
	case packet := <-c.incoming:
		return copy(p, packet.data), packet.addr, nil
	}
}

func (c *fallbackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("unexpected packet address type")
	}
	c.mu.Lock()
	c.writes = append(c.writes, udpAddr.AddrPort())
	c.mu.Unlock()
	return len(p), nil
}

func (c *fallbackPacketConn) writeAddrs() []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]netip.AddrPort(nil), c.writes...)
}

func (c *fallbackPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *fallbackPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *fallbackPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fallbackPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fallbackPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestDatagramPacketConnFallsBackPerDestination(t *testing.T) {
	ownPrefix := netip.MustParsePrefix("10.9.0.0/24")
	packetConn := newFallbackPacketConn()
	var streamTargets []string
	openCount := 0
	packetConnObject := newDatagramPacketConn(func(target string) (*rstream.Stream, error) {
		streamTargets = append(streamTargets, target)
		return nil, errors.New("stream path unavailable")
	})
	packetConnObject.useStream = func(address netip.Addr) bool {
		return !ownPrefix.Contains(address.Unmap())
	}
	packetConnObject.openPacket = func(destination M.Socksaddr) (net.PacketConn, error) {
		openCount++
		return packetConn, nil
	}
	defer packetConnObject.Close()

	// The first target is outside the tunnel network and uses a stream.
	outside := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:53"))
	_, err := packetConnObject.WriteTo([]byte("outside"), outside)
	require.ErrorContains(t, err, "stream path unavailable")
	require.Equal(t, []string{"192.0.2.1:53"}, streamTargets)

	// A later target inside the tunnel network falls back to a packet conn.
	inside := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	n, err := packetConnObject.WriteTo([]byte("inside"), inside)
	require.NoError(t, err)
	require.Equal(t, len("inside"), n)
	require.Equal(t, 1, openCount)
	// Another address of the same family reuses the packet conn.
	inside2 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.4:53"))
	_, err = packetConnObject.WriteTo([]byte("inside2"), inside2)
	require.NoError(t, err)
	require.Equal(t, 1, openCount)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("10.9.0.2:53"),
		netip.MustParseAddrPort("10.9.0.4:53"),
	}, packetConn.writeAddrs())

	// Replies from the packet conn are returned by ReadFrom.
	replyAddr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	packetConn.incoming <- fallbackIncoming{data: []byte("reply"), addr: replyAddr}
	require.NoError(t, packetConnObject.SetReadDeadline(time.Now().Add(2*time.Second)))
	buffer := make([]byte, 32)
	n, addr, err := packetConnObject.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "reply", string(buffer[:n]))
	require.Equal(t, replyAddr.String(), addr.String())

	require.NoError(t, packetConnObject.Close())
	select {
	case <-packetConn.closed:
	default:
		t.Fatal("the packet conn was not closed")
	}
}

type fallbackDevice struct {
	device.Device
	mu     sync.Mutex
	opened []M.Socksaddr
	conns  map[bool]*fallbackPacketConn
}

func (d *fallbackDevice) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened = append(d.opened, destination)
	ipv4 := destination.IsIPv4()
	if d.conns == nil {
		d.conns = make(map[bool]*fallbackPacketConn)
	}
	conn, loaded := d.conns[ipv4]
	if !loaded {
		conn = newFallbackPacketConn()
		d.conns[ipv4] = conn
	}
	return conn, nil
}

func (d *fallbackDevice) openedDestinations() []M.Socksaddr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]M.Socksaddr(nil), d.opened...)
}

func (d *fallbackDevice) conn(ipv4 bool) *fallbackPacketConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns[ipv4]
}

func TestClientDatagramPacketConnDispatchesOwnNetworkTargets(t *testing.T) {
	dev := &fallbackDevice{}
	endpoint := &ClientEndpoint{
		localAddresses: []netip.Prefix{
			netip.MustParsePrefix("10.9.0.0/24"),
			netip.MustParsePrefix("fd09::/64"),
		},
		device:     dev,
		streamsUDP: true,
	}
	require.True(t, endpoint.datagramDispatch(M.ParseSocksaddrHostPort("10.9.0.2", 53)))
	require.True(t, endpoint.datagramDispatch(M.ParseSocksaddrHostPort("192.0.2.1", 53)))
	require.True(t, endpoint.datagramDispatch(M.ParseSocksaddrHostPort("fd09::2", 53)))
	require.False(t, (&ClientEndpoint{}).datagramDispatch(M.ParseSocksaddrHostPort("192.0.2.1", 53)))
	packetConn := endpoint.newClientDatagramPacketConn(context.Background())
	defer packetConn.Close()
	// A first target in the tunnel network still opens the packet path, and a
	// later target of the other family must not reuse its packet conn.
	inside4 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	_, err := packetConn.WriteTo([]byte("inside4"), inside4)
	require.NoError(t, err)
	inside6 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[fd09::2]:53"))
	_, err = packetConn.WriteTo([]byte("inside6"), inside6)
	require.NoError(t, err)
	opened := dev.openedDestinations()
	require.Len(t, opened, 2)
	require.Equal(t, "10.9.0.2:53", opened[0].String())
	require.Equal(t, "[fd09::2]:53", opened[1].String())
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:53")}, dev.conn(true).writeAddrs())
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("[fd09::2]:53")}, dev.conn(false).writeAddrs())
	// Another address of the IPv4 family reuses the IPv4 packet conn.
	inside4b := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.4:53"))
	_, err = packetConn.WriteTo([]byte("inside4b"), inside4b)
	require.NoError(t, err)
	require.Len(t, dev.openedDestinations(), 2)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("10.9.0.2:53"),
		netip.MustParseAddrPort("10.9.0.4:53"),
	}, dev.conn(true).writeAddrs())
}

func TestDatagramPacketConnStartsInsideThenUsesEachPath(t *testing.T) {
	ownPrefix := netip.MustParsePrefix("10.9.0.0/24")
	own6Prefix := netip.MustParsePrefix("fd09::/64")
	packet4 := newFallbackPacketConn()
	packet6 := newFallbackPacketConn()
	var streamTargets []string
	conn := newDatagramPacketConn(func(target string) (*rstream.Stream, error) {
		streamTargets = append(streamTargets, target)
		return nil, errors.New("stream path unavailable")
	})
	defer conn.Close()
	conn.useStream = func(address netip.Addr) bool {
		address = address.Unmap()
		return !ownPrefix.Contains(address) && !own6Prefix.Contains(address)
	}
	opens := 0
	conn.openPacket = func(destination M.Socksaddr) (net.PacketConn, error) {
		opens++
		if destination.IsIPv4() {
			return packet4, nil
		}
		return packet6, nil
	}
	// The first target is in the tunnel network and goes as packets.
	inside4 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	n, err := conn.WriteTo([]byte("inside4"), inside4)
	require.NoError(t, err)
	require.Equal(t, len("inside4"), n)
	require.Empty(t, streamTargets)
	require.Equal(t, 1, opens)
	// A later target outside the tunnel network may use a stream.
	outside := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:53"))
	_, err = conn.WriteTo([]byte("outside"), outside)
	require.ErrorContains(t, err, "stream path unavailable")
	require.Equal(t, []string{"192.0.2.1:53"}, streamTargets)
	require.Equal(t, 1, opens)
	// A target of the other family in the tunnel network opens its own conn.
	inside6 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[fd09::2]:53"))
	_, err = conn.WriteTo([]byte("inside6"), inside6)
	require.NoError(t, err)
	require.Equal(t, 2, opens)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("10.9.0.2:53")}, packet4.writeAddrs())
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("[fd09::2]:53")}, packet6.writeAddrs())
}

func TestDatagramPacketConnClosesPacketConnOnReadError(t *testing.T) {
	first := newFallbackPacketConn()
	second := newFallbackPacketConn()
	opens := 0
	conn := newDatagramPacketConn(nil)
	conn.useStream = func(netip.Addr) bool { return false }
	conn.openPacket = func(M.Socksaddr) (net.PacketConn, error) {
		opens++
		if opens == 1 {
			return first, nil
		}
		return second, nil
	}
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.9.0.2:53"))
	_, err := conn.WriteTo([]byte("one"), addr)
	require.NoError(t, err)
	require.Equal(t, 1, opens)
	first.readErr <- errors.New("read failed")
	select {
	case <-first.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the packet conn was not closed after a read error")
	}
	// A later write opens a fresh packet conn instead of reusing the failed one.
	_, err = conn.WriteTo([]byte("two"), addr)
	require.NoError(t, err)
	require.Equal(t, 2, opens)
	require.NoError(t, conn.Close())
	select {
	case <-second.closed:
	default:
		t.Fatal("the replacement packet conn was not closed with the connection")
	}
}
