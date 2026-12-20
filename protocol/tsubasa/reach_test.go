package tsubasa

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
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
// registered inner address is refused unless client_to_client is on.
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
	err = ep.refuseClientAddress(clientAddr)
	require.ErrorContains(t, err, "a client's address")
	require.NoError(t, ep.refuseClientAddress(netip.MustParseAddr("10.9.0.3")))
	require.NoError(t, ep.refuseClientAddress(netip.MustParseAddr("192.0.2.1")))
	ep.cfg.ClientToClient = true
	require.NoError(t, ep.refuseClientAddress(clientAddr))
	ep.cfg.ClientToClient = false
	ep.server = nil
	require.NoError(t, ep.refuseClientAddress(clientAddr))
}
