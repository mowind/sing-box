package tsubasa

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// idleSessionID says which session an idle client is on, or 0 if it has none.
func idleSessionID(cli *Client) uint32 {
	cli.udpMu.Lock()
	l := cli.udpLink
	cli.udpMu.Unlock()
	if l == nil {
		return 0
	}
	return l.ID()
}

// TestAnIdleClientMakesANewSessionWhenTheServerIsStartedAgain ports the
// idle-client restart check from upstream reach_test.go to 310.29: the server
// no longer answers keepalives itself, so an idle client keeps its session
// while its server lives, finds the session silent when the server starts
// again with none of its sessions, and makes another.
func TestAnIdleClientMakesANewSessionWhenTheServerIsStartedAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("idle client keepalive test pre-shared key, long")
	cfg := rc3LookBaseConfig(psk, "")
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	startServer := func(conn net.PacketConn) (context.CancelFunc, chan struct{}, *Server) {
		step, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: noopServerHandler{}})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		sctx, scancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = step.ServePacketConn(sctx, conn)
		}()
		return scancel, done, step
	}
	stop1, done1, srv1 := startServer(srvConn)
	t.Cleanup(func() {
		stop1()
		<-done1
		_ = srv1.Close()
	})
	startClient := func() *Client {
		t.Helper()
		return startTestClient(t, ctx, srvConn.LocalAddr().String(), cfg, nil, time.Second, noopClientHandler{})
	}
	cli := startClient()
	was := uint32(0)
	end := time.Now().Add(5 * time.Second)
	for was == 0 {
		was = idleSessionID(cli)
		if time.Now().After(end) {
			t.Fatal("the client made no session in 5 s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(3 * time.Second)
	if now := idleSessionID(cli); now != was {
		t.Fatalf("an idle client made a new session while its server was up (%d, was %d)", now, was)
	}
	// The server starts again on the same address, with none of its sessions.
	stop1()
	<-done1
	_ = srv1.Close()
	srvConn2, err := net.ListenUDP("udp", srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("rebinding the server's address: %v", err)
	}
	t.Cleanup(func() { _ = srvConn2.Close() })
	stop2, done2, srv2 := startServer(srvConn2)
	t.Cleanup(func() {
		stop2()
		<-done2
		_ = srv2.Close()
	})
	has := func(session uint32) bool {
		srv2.mu.Lock()
		defer srv2.mu.Unlock()
		return srv2.sessions[session] != nil
	}
	end = time.Now().Add(8 * time.Second)
	for {
		if now := idleSessionID(cli); now != 0 && now != was && has(now) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the idle client has no session with the server 8 s after its new start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
