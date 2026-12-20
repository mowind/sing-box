package tsubasa

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// TestAdapterOwnNetworkGoesAsPackets ports the yamabiko rule that destinations
// in the adapter's own tunnel network bypass streams and travel as packets.
func TestAdapterOwnNetworkGoesAsPackets(t *testing.T) {
	ep := &ClientEndpoint{
		localAddresses: []netip.Prefix{
			netip.MustParsePrefix("10.9.0.2/24"),
			netip.MustParsePrefix("fd09::2/64"),
			netip.MustParsePrefix("10.8.0.99/24"),
		},
		streamsTCP: true,
		streamsUDP: true,
	}
	for _, address := range []string{"10.9.0.1", "10.9.0.2", "10.9.0.3", "10.9.0.254", "10.8.0.1", "fd09::1", "fd09::3", "::ffff:10.9.0.3"} {
		addr := netip.MustParseAddr(address)
		require.True(t, ep.onTunnelNetwork(addr), address)
		require.False(t, ep.streamsAvailableFor(N.NetworkTCP, addr), address)
		require.False(t, ep.streamsAvailableFor(N.NetworkUDP, addr), address)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, addr), address)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkUDP, addr), address)
	}
	for _, address := range []string{"192.0.2.1", "10.9.1.1", "10.8.1.1", "2001:db8::1", "fd08::3"} {
		addr := netip.MustParseAddr(address)
		require.False(t, ep.onTunnelNetwork(addr), address)
	}
	require.False(t, ep.onTunnelNetwork(netip.Addr{}))
	require.False(t, ep.streamsAvailableFor("unix", netip.MustParseAddr("192.0.2.1")))
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow("unix", netip.MustParseAddr("192.0.2.1")))
}
