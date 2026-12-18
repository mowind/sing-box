package tsubasa

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestUsableIPv4Host(t *testing.T) {
	invalid := []string{
		"10.9.0.0/24",
		"10.9.0.255/24",
		"192.168.1.0/30",
		"192.168.1.3/30",
		"172.16.0.0/16",
	}
	for _, s := range invalid {
		p := netip.MustParsePrefix(s)
		require.Error(t, usableIPv4Host(p), "expected error for %s", s)
	}

	valid := []string{
		"10.9.0.1/24",
		"10.9.0.2/24",
		"192.168.1.1/30",
		"192.168.1.2/30",
		"10.0.0.0/31",
		"10.0.0.1/31",
		"10.0.0.1/32",
		"fd00::1/64",
	}
	for _, s := range valid {
		p := netip.MustParsePrefix(s)
		require.NoError(t, usableIPv4Host(p), "unexpected error for %s", s)
	}
}

func TestValidateTunnelPrefixesRejectsInvalidAddress(t *testing.T) {
	err := validateTunnelPrefixes("tsubasa-client", []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})
	require.Error(t, err)
	require.Contains(t, err.Error(), "subnet network address")

	err = validateTunnelPrefixes("tsubasa-server", []netip.Prefix{netip.MustParsePrefix("10.9.0.255/24")})
	require.Error(t, err)
	require.Contains(t, err.Error(), "subnet broadcast address")
}

type fakeWireDialer struct {
	localIP net.IP
}

func (f fakeWireDialer) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return &fakeUDPConn{local: &net.UDPAddr{IP: f.localIP, Port: 41000}, remote: destination.UDPAddr()}, nil
}

func (f fakeWireDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

type fakeUDPConn struct {
	net.Conn
	local, remote net.Addr
}

func (f *fakeUDPConn) LocalAddr() net.Addr  { return f.local }
func (f *fakeUDPConn) RemoteAddr() net.Addr { return f.remote }
func (f *fakeUDPConn) Close() error         { return nil }

func TestCheckWireOutsideDetectsTunnelLoop(t *testing.T) {
	localPrefixes := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")}
	server := M.ParseSocksaddr("203.0.113.10:443")

	err := checkWireOutside(context.Background(), fakeWireDialer{localIP: net.ParseIP("192.168.1.10")}, server, localPrefixes, "")
	require.NoError(t, err)

	err = checkWireOutside(context.Background(), fakeWireDialer{localIP: net.ParseIP("10.9.0.2")}, server, localPrefixes, "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "route back into the tunnel")
}

func TestCheckWireOutsideSafeWithRealLoopbackSocket(t *testing.T) {
	err := checkWireOutside(
		context.Background(),
		N.SystemDialer,
		M.ParseSocksaddr("127.0.0.1:9999"),
		[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
		"",
	)
	require.Error(t, err)
	_ = option.TsubasaClientEndpointOptions{}
}
