package tsubasa

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestProbePortUsesStaticRangeWithoutChangingPlan(t *testing.T) {
	server := M.SocksaddrFrom(M.AddrFromIP(net.IPv4(192, 0, 2, 1)), 15300)
	key := server.String()
	c := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(int) int { return 0 },
	}
	if got := c.probeServer(server, true); got.Port != 15000 {
		t.Fatalf("probeServer without plan = %d, want 15000", got.Port)
	}
	if c.dial != nil {
		t.Fatalf("probe created a dial plan: %+v", c.dial)
	}
	c.dial = map[string]*dialPlan{key: {port: 15001}}
	if got := c.probeServer(server, true); got.Port != 15000 {
		t.Fatalf("probeServer with fresh plan = %d, want 15000", got.Port)
	}
	if p := c.dial[key]; p.port != 15001 || p.pending {
		t.Fatalf("probe changed fresh plan: %+v", p)
	}
	c.dial[key] = &dialPlan{port: 15001, pending: true}
	if got := c.probeServer(server, true); got.Port != 15001 {
		t.Fatalf("probeServer with pending plan = %d, want 15001", got.Port)
	}
	if p := c.dial[key]; p.port != 15001 || !p.pending {
		t.Fatalf("probe changed pending plan: %+v", p)
	}
	c.dial[key] = &dialPlan{ports: []uint16{4000, 4001}, port: 4001}
	if got := c.probeServer(server, true); got.Port != 4001 {
		t.Fatalf("probeServer with announced ports = %d, want 4001", got.Port)
	}
	plain := &Client{}
	if got := plain.probeServer(server, true); got.Port != 15300 {
		t.Fatalf("probeServer without range = %d, want 15300", got.Port)
	}
	if plain.dial != nil {
		t.Fatalf("probe without range created a plan: %+v", plain.dial)
	}
}

func TestProbeServerFakeTCPIgnoresStaticRange(t *testing.T) {
	server := M.SocksaddrFrom(M.AddrFromIP(net.IPv4(192, 0, 2, 1)), 15300)
	key := server.String()
	c := &Client{
		cfg:      Config{ServerPortRange: PortRange{First: 15000, Last: 15002}},
		dialPick: func(int) int { return 0 },
	}
	if got := c.probeServer(server, false); got.Port != 15300 {
		t.Fatalf("fakeTCP probeServer without plan = %d, want 15300", got.Port)
	}
	if c.dial != nil {
		t.Fatalf("fakeTCP probe created a dial plan: %+v", c.dial)
	}
	c.dial = map[string]*dialPlan{key: {port: 15001, pending: true}}
	if got := c.probeServer(server, false); got.Port != 15300 {
		t.Fatalf("fakeTCP probeServer with static plan = %d, want 15300", got.Port)
	}
	if p := c.dial[key]; p.port != 15001 || !p.pending {
		t.Fatalf("fakeTCP probe changed static plan: %+v", p)
	}
	c.dial[key] = &dialPlan{ports: []uint16{4000, 4001}, port: 4001}
	if got := c.probeServer(server, false); got.Port != 4001 {
		t.Fatalf("fakeTCP probeServer with announced ports = %d, want 4001", got.Port)
	}
	if p := c.dial[key]; p.port != 4001 || len(p.ports) != 2 {
		t.Fatalf("fakeTCP probe changed announced plan: %+v", p)
	}
}

type probeDialCapture struct {
	N.Dialer
	network     string
	destination M.Socksaddr
}

func (d *probeDialCapture) DialContext(_ context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.network = network
	d.destination = destination
	return nil, errors.New("probe dial captured")
}

func TestClientProbeFakeTCPUsesAnnouncedPortsOnly(t *testing.T) {
	psk := DerivePSKCached("probe-faketcp-secret")
	base := M.SocksaddrFrom(M.AddrFromIP(net.IPv4(192, 0, 2, 1)), 15300)
	key := base.String()
	cases := []struct {
		name        string
		transport   string
		dial        map[string]*dialPlan
		wantNetwork string
		wantPort    uint16
	}{
		{
			name:        "faketcp announced",
			transport:   "faketcp",
			dial:        map[string]*dialPlan{key: {ports: []uint16{4000, 4001}, port: 4001}},
			wantNetwork: "udp4",
			wantPort:    4001,
		},
		{
			name:        "faketcp ignores static range",
			transport:   "faketcp",
			dial:        map[string]*dialPlan{key: {port: 15001, pending: true}},
			wantNetwork: "udp4",
			wantPort:    15300,
		},
		{
			name:        "faketcp-auto fallback announced",
			transport:   "faketcp-auto",
			dial:        map[string]*dialPlan{key: {ports: []uint16{4000, 4001}, port: 4001}},
			wantNetwork: "udp4",
			wantPort:    4001,
		},
		{
			name:        "faketcp-auto fallback ignores static range",
			transport:   "faketcp-auto",
			dial:        map[string]*dialPlan{key: {port: 15001, pending: true}},
			wantNetwork: "udp4",
			wantPort:    15300,
		},
		{
			name:        "auto tcp fallback ignores static range",
			transport:   "auto",
			dial:        map[string]*dialPlan{key: {port: 15001, pending: true}},
			wantNetwork: "tcp",
			wantPort:    15300,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := *tc.dial[key]
			capture := &probeDialCapture{}
			client := &Client{
				dialer:    capture,
				server:    base,
				transport: tc.transport,
				cfg: Config{
					PSK:             psk,
					DisablePQ:       true,
					Logger:          logger.NOP(),
					ServerPortRange: PortRange{First: 15000, Last: 15002},
				},
				dialPick: func(int) int { return 0 },
				dial:     tc.dial,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, err := client.Probe(ctx); err == nil {
				t.Fatal("Probe succeeded without a dialer")
			}
			if capture.network != tc.wantNetwork || capture.destination.Port != tc.wantPort {
				t.Fatalf("Probe dialed %s %s, want %s port %d", capture.network, capture.destination, tc.wantNetwork, tc.wantPort)
			}
			plan := client.dial[key]
			if plan.port != before.port || plan.pending != before.pending || len(plan.ports) != len(before.ports) {
				t.Fatalf("Probe changed the dial plan: %+v, want %+v", plan, before)
			}
		})
	}
}

func TestClientProbeUsesStaticPortRange(t *testing.T) {
	psk := DerivePSKCached("probe-range-secret")
	cfg := Config{PSK: psk, DisablePQ: true, Logger: logger.NOP()}
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		_ = srv.ServePacketConn(context.Background(), pc)
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	listenPort := uint16(addr.Port)
	basePort := uint16(1)
	if listenPort == basePort {
		basePort = 2
	}
	client := &Client{
		dialer:    N.SystemDialer,
		server:    M.SocksaddrFrom(M.AddrFromIP(addr.IP), basePort),
		transport: "udp",
		cfg: Config{
			PSK:             psk,
			DisablePQ:       true,
			Logger:          logger.NOP(),
			ServerPortRange: PortRange{First: listenPort, Last: listenPort},
		},
		dialPick: func(int) int { return 0 },
	}
	key := client.server.String()
	client.dial = map[string]*dialPlan{key: {port: listenPort, pending: true}}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rtt, err := client.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe with server_port_range failed: %v", err)
	}
	if rtt < 0 {
		t.Fatalf("Probe returned negative RTT %v", rtt)
	}
	plan := client.dial[key]
	if plan.port != listenPort || !plan.pending {
		t.Fatalf("Probe changed the dial plan: port=%d pending=%v, want %d true", plan.port, plan.pending, listenPort)
	}
}

// A probe goes as the client's handshake: an init lost on the way is followed
// by another, and the probe answers, with the round trip of the init that was
// answered.
func TestProbeSendsAgainWhereAnInitIsLost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("probe-retry-secret")
	cfg := Config{PSK: psk, DisablePQ: true, Logger: logger.NOP()}
	srv, err := NewServer(ServerOptions{
		Context: ctx,
		Logger:  logger.NOP(),
		Config:  cfg,
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go func() {
		_ = srv.ServePacketConn(ctx, srvConn)
	}()

	// Between the two, a path that loses the first datagram it is given.
	shim, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer shim.Close()
	toServer, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer toServer.Close()
	var clientAddr atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 2048)
		for first := true; ; first = false {
			n, from, rerr := shim.ReadFromUDP(b)
			if rerr != nil {
				return
			}
			clientAddr.Store(from)
			if !first {
				_, _ = toServer.Write(b[:n])
			}
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			n, rerr := toServer.Read(b)
			if rerr != nil {
				return
			}
			if c := clientAddr.Load(); c != nil {
				_, _ = shim.WriteToUDP(b[:n], c)
			}
		}
	}()

	pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
	defer pcancel()
	rtt, err := Probe(pctx, N.SystemDialer, M.SocksaddrFromNet(shim.LocalAddr()), cfg, "udp", nil)
	if err != nil {
		t.Fatalf("a probe whose first init was lost: %v", err)
	}
	if rtt >= handshakeRetry {
		t.Errorf("rtt = %v: the wait for the lost init is counted", rtt)
	}
}
