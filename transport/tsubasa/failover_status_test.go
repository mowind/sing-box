package tsubasa

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestLinkSegmentStatusAndEncodeStatus(t *testing.T) {
	psk := DerivePSKCached("status-frame-secret")
	cfg := Config{PSK: psk, DisablePQ: true}
	init, err := cfg.newInitiator()
	require.NoError(t, err)
	resp := NewResponder(psk)
	resp.Announce(DefaultCapabilities &^ CapPQ)

	hello, err := init.Hello()
	require.NoError(t, err)
	reply, sSess, err := resp.Accept(hello)
	require.NoError(t, err)
	cSess, err := init.Finish(reply)
	require.NoError(t, err)

	sLink, err := NewLink(sSess, Window{Lo: 200, Hi: 1200}, DefaultWireMTU, PolicyAuto)
	require.NoError(t, err)
	cLink, err := NewLink(cSess, Window{Lo: 200, Hi: 1200}, DefaultWireMTU, PolicyAuto)
	require.NoError(t, err)

	snap := sLink.SegmentStatus()
	require.Equal(t, 0, snap.Hop)
	require.Equal(t, Window{Lo: 200, Hi: 1200}, snap.Win)

	wire := sLink.EncodeStatus(HopStatus{
		Hop:    2,
		MinRTT: 42 * time.Millisecond,
		Loss:   0.05,
		BtlBw:  1_250_000, // 10 Mbps
		Win:    Window{Lo: 300, Hi: 1100},
	})
	evs, err := cLink.Decode(wire)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, EventStatus, evs[0].Type)
	hs := evs[0].Status
	require.Equal(t, 2, hs.Hop)
	require.Equal(t, 42*time.Millisecond, hs.MinRTT)
	require.InDelta(t, 0.05, hs.Loss, 0.001)
	require.InDelta(t, 1_250_000, hs.BtlBw, 2000)
	require.Equal(t, Window{Lo: 300, Hi: 1100}, hs.Win)
}

func TestClientMultiServerFailover(t *testing.T) {
	psk := DerivePSKCached("multi-server-failover-secret")
	cfg := Config{
		PSK:       psk,
		DisablePQ: true,
		Logger:    logger.NOP(),
	}

	// Find an unused loopback UDP port that immediately refuses/fails.
	deadProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	deadUDPAddr := deadProbe.LocalAddr().(*net.UDPAddr)
	deadAddr := M.SocksaddrFrom(M.AddrFromIP(deadUDPAddr.IP), uint16(deadUDPAddr.Port))
	_ = deadProbe.Close()

	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: noopServerHandler{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })

	srvPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = srvPC.Close() })
	go func() {
		_ = srv.ServePacketConn(context.Background(), srvPC)
	}()

	srvUDPAddr := srvPC.LocalAddr().(*net.UDPAddr)
	server2Addr := M.SocksaddrFrom(M.AddrFromIP(srvUDPAddr.IP), uint16(srvUDPAddr.Port))

	cli, err := NewClient(ClientOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    deadAddr,
		Servers:   []M.Socksaddr{deadAddr, server2Addr},
		Transport: "udp",
		Config:    cfg,
		Keepalive: time.Second,
		Handler:   noopClientHandler{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	cli.Start()

	waitCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	require.NoError(t, cli.WaitReady(waitCtx))

	st := cli.Status()
	require.True(t, st.Ready)
	require.Equal(t, server2Addr.String(), st.Server)
	require.Equal(t, server2Addr.String(), st.Summary().Server)
}

func TestClientTracksHopStatus(t *testing.T) {
	psk := DerivePSKCached("hop-status-secret")
	cli, err := NewClient(ClientOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    M.ParseSocksaddr("127.0.0.1:8443"),
		Transport: "udp",
		Config: Config{
			PSK:       psk,
			DisablePQ: true,
			Logger:    logger.NOP(),
		},
		Handler: noopClientHandler{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	cli.recordHopStatus(HopStatus{Hop: 2, MinRTT: 35 * time.Millisecond, Loss: 0.02, BtlBw: 500_000, Win: Window{Lo: 100, Hi: 900}})
	cli.recordHopStatus(HopStatus{Hop: 1, MinRTT: 15 * time.Millisecond, Loss: 0.01, BtlBw: 1_000_000, Win: Window{Lo: 200, Hi: 1200}})

	st := cli.Status()
	require.Len(t, st.Hops, 2)
	require.Equal(t, 1, st.Hops[0].Hop)
	require.Equal(t, 2, st.Hops[1].Hop)

	sum := st.Summary()
	require.Len(t, sum.Hops, 2)
	require.Equal(t, int64(15), sum.Hops[0].MinRTTMS)
	require.Equal(t, int64(35), sum.Hops[1].MinRTTMS)
	require.Contains(t, st.Format(), "server=127.0.0.1:8443")
	require.Contains(t, st.Format(), "hops=2")
}
