package tsubasa

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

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

	mu     sync.Mutex
	writes []netip.AddrPort
}

func newFallbackPacketConn() *fallbackPacketConn {
	return &fallbackPacketConn{
		closed:   make(chan struct{}),
		incoming: make(chan fallbackIncoming, 4),
	}
}

func (c *fallbackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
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
