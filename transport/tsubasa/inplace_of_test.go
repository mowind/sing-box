package tsubasa

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// TestSessionInPlaceOfGetsCarriedAddresses ports the upstream handover rule:
// the session that takes the place of another gets its carried addresses at once,
// and a late keepalive of the replaced session does not take them back.
func TestSessionInPlaceOfGetsCarriedAddresses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("in place address handover test pre-shared key, long enough")
	cfg := rc3LookBaseConfig(psk, "")
	srvH := newC2CServerHandler(t)
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: srvH})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()

	cli := startTestClient(t, ctx, srvConn.LocalAddr().String(), cfg, nil, 300*time.Millisecond, &c2cClientHandler{inbound: make(chan []byte, 8)})
	learn := makeTestIPv4UDPPacket("10.9.0.2", "192.0.2.1", []byte("learn"))
	if err = cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(learn, 0)}); err != nil {
		t.Fatalf("WritePacketBuffers: %v", err)
	}
	select {
	case got := <-srvH.device:
		if string(got) != string(learn) {
			t.Fatal("the learning packet changed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the learning packet did not reach the device")
	}

	// A handshake this fresh is not made again; let its keepalives be answered.
	time.Sleep(1600 * time.Millisecond)
	cli.udpMu.Lock()
	old := cli.udpLink
	cli.udpMu.Unlock()
	if old == nil {
		t.Fatal("the client has no active session")
	}
	cli.reconnect(false)
	cli.udpMu.Lock()
	now := cli.udpLink
	cli.udpMu.Unlock()
	if now == nil || now == old {
		t.Fatal("no new session was made")
	}

	ip := netip.MustParseAddr("10.9.0.2")
	holder := func() any {
		srv.hub.mu.RLock()
		defer srv.hub.mu.RUnlock()
		return srv.hub.byIP[ip].owner
	}
	session := func(id uint32) *serverSession {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.sessions[id]
	}
	deadline := time.Now().Add(time.Second)
	for holder() != any(session(now.ID())) {
		if time.Now().After(deadline) {
			t.Fatal("the new session did not get the address of the one it took the place of")
		}
		time.Sleep(10 * time.Millisecond)
	}
	was := session(old.ID())
	if was == nil || was.kaAnswered.Load() == 0 {
		t.Fatal("the old session is gone already, or had no keepalive answered")
	}
	late, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	time.Sleep(600 * time.Millisecond) // a keepalive is answered twice a second at most
	if _, err = late.Write(old.Keepalive()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if holder() != any(session(now.ID())) {
		t.Fatal("a late keepalive of the replaced session took the address back")
	}
}
