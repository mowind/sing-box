package tsubasa

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// idleSessionState says the session a client is on and whether a keepalive
// of that session has been answered.
func idleSessionState(cli *Client) (uint32, bool) {
	cli.mu.Lock()
	heard := cli.kaHeard
	cli.mu.Unlock()
	cli.udpMu.Lock()
	l := cli.udpLink
	cli.udpMu.Unlock()
	if l == nil {
		return 0, false
	}
	return l.ID(), heard == l
}

// TestAnIdleClientMakesANewSessionWhenTheServerIsStartedAgain ports the
// idle-client keepalive check from upstream reach_test.go: an idle client
// whose answered keepalives stop being answered makes a new session, while a
// client of a server that has answered none is not given up on for that.
func TestAnIdleClientMakesANewSessionWhenTheServerIsStartedAgain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("idle client keepalive test pre-shared key, long")
	cfg := rc3LookBaseConfig(psk, "")
	cfg.Failover = 500 * time.Millisecond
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
		cli, err := NewClient(ClientOptions{
			Context:   ctx,
			Logger:    logger.NOP(),
			Dialer:    N.SystemDialer,
			Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
			Transport: "udp",
			Config:    cfg,
			Keepalive: time.Second,
			Handler:   noopClientHandler{},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() { _ = cli.Close() })
		cli.Start()
		rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
		err = cli.WaitReady(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		return cli
	}
	cli := startClient()
	unanswered := startClient()
	end := time.Now().Add(5 * time.Second)
	for {
		_, a := idleSessionState(cli)
		_, b := idleSessionState(unanswered)
		if a && b {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the server answered no keepalive in 5 s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	was, _ := idleSessionState(cli)
	other, _ := idleSessionState(unanswered)
	time.Sleep(3 * time.Second)
	if now, _ := idleSessionState(cli); now != was {
		t.Fatalf("an idle client whose keepalives were answered made a new session (%d, was %d)", now, was)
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
	unanswered.mu.Lock()
	unanswered.kaHeard = nil // as with a server that answers no keepalive
	unanswered.mu.Unlock()
	has := func(session uint32) bool {
		srv2.mu.Lock()
		defer srv2.mu.Unlock()
		return srv2.sessions[session] != nil
	}
	end = time.Now().Add(8 * time.Second)
	for {
		if now, _ := idleSessionState(cli); now != was && has(now) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the idle client has no session with the server 8 s after its new start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	if now, _ := idleSessionState(unanswered); now != other {
		t.Fatalf("a client of a server that answers no keepalive made a new session for want of an answer (%d, was %d)", now, other)
	}
}
