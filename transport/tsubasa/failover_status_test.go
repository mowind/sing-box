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
