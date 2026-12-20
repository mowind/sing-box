package tsubasa

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

type reachProtocolServerHandler struct {
	memTun *tun.MemoryTun
}

func (h *reachProtocolServerHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}

func (h *reachProtocolServerHandler) FrontHeadroom() int { return 0 }

func (h *reachProtocolServerHandler) NewOutboundQueue(handler func([]*buf.Buffer)) *tun.OutboundQueue {
	return h.memTun.NewOutboundQueue(handler)
}

func (h *reachProtocolServerHandler) NewStreamConnection(_ context.Context, _ string, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr) {
	_ = conn.Close()
}

func (h *reachProtocolServerHandler) NewDatagramFlow(_ context.Context, _ string, stream *rstream.Stream, _ M.Socksaddr, _ M.Socksaddr) {
	_ = stream.Close()
}

type reachProtocolClientHandler struct{}

func (reachProtocolClientHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}

func (reachProtocolClientHandler) FrontHeadroom() int { return 0 }

type reachDNSRouter struct {
	adapter.DNSRouter
	lookup func(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r *reachDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(ctx, domain, options)
}

type reachMetadataRouter struct {
	adapter.Router
	metadata chan adapter.InboundContext
}

func (r *reachMetadataRouter) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.metadata <- metadata
	_ = conn.Close()
}

func (r *reachMetadataRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.metadata <- metadata
	_ = conn.Close()
}

func TestResolvedAddressesReachRoutingMetadata(t *testing.T) {
	router := &reachMetadataRouter{metadata: make(chan adapter.InboundContext, 2)}
	ep := &ServerEndpoint{endpointBase: endpointBase{router: router, logger: log.NewNOPFactory().Logger()}}
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	source := M.SocksaddrFrom(netip.MustParseAddr("10.9.0.2"), 12345)
	destination := M.Socksaddr{Fqdn: "target.example", Port: 80}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	ep.newConnection(context.Background(), "user", nil, serverConn, source, destination, addresses, nil, nil)
	metadata := <-router.metadata
	require.Equal(t, destination, metadata.Destination)
	require.Equal(t, addresses, metadata.DestinationAddresses)

	clientConn, serverConn = net.Pipe()
	defer clientConn.Close()
	ep.newPacketConnection(context.Background(), "user", nil, bufio.NewUnbindPacketConn(serverConn), source, destination, addresses, nil, nil)
	metadata = <-router.metadata
	require.Equal(t, destination, metadata.Destination)
	require.Equal(t, addresses, metadata.DestinationAddresses)
}

func reachProtocolIPv4UDPPacket(src, dst string, payload []byte) []byte {
	s := net.ParseIP(src).To4()
	d := net.ParseIP(dst).To4()
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], s)
	copy(pkt[16:20], d)
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

// TestRefuseClientAddress checks the endpoint-side stream guard: a client's
// registered inner address and local targets are refused unless allowed.
func TestRefuseClientAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := tsubasa.DerivePSKCached("protocol client address guard pre-shared key, long")
	cfg := tsubasa.Config{
		PSK:       psk,
		Win:       tsubasa.Window{Lo: 312, Hi: 532},
		MaxWire:   1452,
		Policy:    tsubasa.PolicyAuto,
		Idle:      30 * time.Second,
		Streams:   true,
		Datagrams: true,
		Logger:    logger.NOP(),
	}
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srvConn.Close() })
	srvHandler := &reachProtocolServerHandler{memTun: tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 65535})}
	srv, err := tsubasa.NewServer(tsubasa.ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: srvHandler})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	cli, err := tsubasa.NewClient(tsubasa.ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    M.SocksaddrFrom(M.AddrFromIP(net.IPv4(127, 0, 0, 1)), uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)),
		Transport: "udp",
		Config:    cfg,
		Keepalive: time.Second,
		Handler:   reachProtocolClientHandler{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
	require.NoError(t, cli.WaitReady(rctx))
	rcancel()
	pkt := reachProtocolIPv4UDPPacket("10.9.0.2", "192.0.2.1", []byte("register"))
	b := buf.NewSize(len(pkt))
	_, _ = b.Write(pkt)
	require.NoError(t, cli.WritePacketBuffers([]*buf.Buffer{b}))
	clientAddr := netip.MustParseAddr("10.9.0.2")
	deadline := time.Now().Add(5 * time.Second)
	for !srv.Holds(clientAddr) {
		require.True(t, time.Now().Before(deadline), "the server did not learn the client's address")
		time.Sleep(10 * time.Millisecond)
	}
	ep := &ServerEndpoint{cfg: tsubasa.Config{}, server: srv}
	require.ErrorContains(t, ep.refuseStreamAddress(clientAddr), "a client's address")
	require.NoError(t, ep.refuseStreamAddress(netip.MustParseAddr("10.9.0.3")))
	require.NoError(t, ep.refuseStreamAddress(netip.MustParseAddr("192.0.2.1")))
	for _, blocked := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1"} {
		require.ErrorContains(t, ep.refuseStreamAddress(netip.MustParseAddr(blocked)), "tsubasa: refusing a stream to")
	}
	_, err = ep.refuseStreamDestination(ctx, M.SocksaddrFrom(clientAddr, 80))
	require.ErrorContains(t, err, "a client's address")
	_, err = ep.refuseStreamDestination(ctx, M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 80))
	require.NoError(t, err)

	resolverErr := errors.New("resolver down")
	destination := M.Socksaddr{Fqdn: "target.example", Port: 80}
	for _, testCase := range []struct {
		name     string
		router   *reachDNSRouter
		contains string
	}{
		{name: "mixed", router: &reachDNSRouter{lookup: func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), clientAddr}, nil
		}}, contains: "a client's address"},
		{name: "public", router: &reachDNSRouter{lookup: func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}}},
		{name: "empty", router: &reachDNSRouter{lookup: func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
			return nil, nil
		}}, contains: "resolved to no address"},
		{name: "error", router: &reachDNSRouter{lookup: func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
			return nil, resolverErr
		}}, contains: "cannot resolve the target"},
		{name: "no router", contains: "cannot resolve the target"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ep := &ServerEndpoint{cfg: tsubasa.Config{}, server: srv}
			if testCase.router != nil {
				ep.dnsRouter = testCase.router
			}
			addresses, err := ep.refuseStreamDestination(ctx, destination)
			if testCase.contains == "" {
				require.NoError(t, err)
				if testCase.name == "public" {
					require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, addresses)
				}
				return
			}
			require.ErrorContains(t, err, testCase.contains)
			if testCase.name == "error" {
				require.ErrorIs(t, err, resolverErr)
			}
		})
	}

	ep.cfg.ClientToClient = true
	require.NoError(t, ep.refuseStreamAddress(clientAddr))
	ep.cfg.ClientToClient = false
	ep.server = nil
	require.NoError(t, ep.refuseStreamAddress(clientAddr))

	t.Run("final target check", func(t *testing.T) {
		ep.cfg.ClientToClient = false
		ep.server = srv
		ep.localAddresses = []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")}
		ep.dnsRouter = &reachDNSRouter{lookup: func(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
			require.Equal(t, adapter.DNSQueryOptions{}, options, "stream targets must be resolved for every address family the exit supports")
			switch domain {
			case "blocked.example":
				return []netip.Addr{clientAddr}, nil
			case "public.example":
				return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
			default:
				return nil, errors.New("unexpected lookup")
			}
		}}

		// The endpoint rewrites the server's own tunnel address to loopback
		// before routing, so the final check has to refuse it again.
		metadata := adapter.InboundContext{Destination: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 80)}
		require.ErrorContains(t, ep.checkStreamDestination(ctx, &metadata), "tsubasa: refusing a stream to 127.0.0.1")
		metadata = adapter.InboundContext{Destination: M.SocksaddrFrom(clientAddr, 80)}
		require.ErrorContains(t, ep.checkStreamDestination(ctx, &metadata), "a client's address")

		// A resolve action replaces DestinationAddresses with addresses the
		// initial check has not seen.
		metadata = adapter.InboundContext{
			Destination:          M.Socksaddr{Fqdn: "target.example", Port: 80},
			DestinationAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), clientAddr},
		}
		require.ErrorContains(t, ep.checkStreamDestination(ctx, &metadata), "a client's address")

		// An override to a domain has no resolved addresses yet; the final
		// check resolves and pins them.
		metadata = adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "blocked.example", Port: 80}}
		require.ErrorContains(t, ep.checkStreamDestination(ctx, &metadata), "a client's address")
		require.Equal(t, []netip.Addr{clientAddr}, metadata.DestinationAddresses)
		metadata = adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "public.example", Port: 80}}
		require.NoError(t, ep.checkStreamDestination(ctx, &metadata))
		require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, metadata.DestinationAddresses)

		// An IPv4-only tunnel must not restrict the exit's DNS resolution of a
		// stream target to IPv4.
		addresses, err := ep.refuseStreamDestination(ctx, M.Socksaddr{Fqdn: "public.example", Port: 443})
		require.NoError(t, err)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, addresses)

		ep.cfg.ClientToClient = true
		metadata = adapter.InboundContext{Destination: M.SocksaddrFrom(clientAddr, 80)}
		require.NoError(t, ep.checkStreamDestination(ctx, &metadata))
		metadata = adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "blocked.example", Port: 80}}
		require.NoError(t, ep.checkStreamDestination(ctx, &metadata))
		ep.cfg.ClientToClient = false
	})
}
