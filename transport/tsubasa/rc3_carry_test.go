package tsubasa

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Keys of the carried chain in these tests: the chain's own key, which its
// hops share, and the key of the session's two ends, which no hop has.
var (
	rc3CarriedChainKey = DerivePSKCached("carried chain test: the chain's own pre-shared key, long enough")
	rc3CarriedEndKey   = DerivePSKCached("carried chain test: the far server's key, not the chain's")
)

// rc3CarriedHopConfig is the configuration of a hop of a chain that carries
// sessions: its own key, error correction, ordering and no streams of its own.
// oldHop makes the hop take none of what is sent bare, as a relay of a build
// before bare payloads would.
func rc3CarriedHopConfig(psk []byte, oldHop bool) Config {
	return Config{
		PSK:     psk,
		Win:     Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  PolicyAuto,
		Idle:    30 * time.Second,
		FEC:     FECConfig{Enabled: true, MaxGen: 16, HARQ: true},
		Reorder: true,
		noBare:  oldHop,
		Logger:  logger.NOP(),
	}
}

// rc3CarriedEndConfig is the configuration of either end of the session a
// chain carries: its own key, streams and datagrams. What is the hops' own
// (repairs, window, look) is taken out by carriedConfig/NewClient.
func rc3CarriedEndConfig(psk []byte) Config {
	return Config{
		PSK:       psk,
		Win:       Window{Lo: 312, Hi: 532},
		MaxWire:   1452,
		Policy:    PolicyAuto,
		Idle:      30 * time.Second,
		FEC:       FECConfig{Enabled: true, MaxGen: 16, HARQ: true},
		Reorder:   true,
		Streams:   true,
		Datagrams: true,
		Logger:    logger.NOP(),
	}
}

// rc3CarriedChain is a chain whose payload is sessions: a client with a
// chain's client of its own (ViaPSK), the hop that carries it (a carrier at
// the far end), and a server on the carried wire that takes streams and
// answers datagrams through its handler's queue.
type rc3CarriedChain struct {
	cli     *Client
	handler *rc3LookEchoHandler
	cliH    *rc3RelayHandler
	port    *CarryPort
	carrier *Server
	inner   *Server
	wire    *carriedWire
	addr    M.Socksaddr
}

func rc3NewCarriedChain(ctx context.Context, t *testing.T, oldHop bool) *rc3CarriedChain {
	t.Helper()
	h := newRC3LookEchoHandler(ctx, t)
	last := udpListen(t)
	t.Cleanup(func() { _ = last.Close() })
	hopCfg := rc3CarriedHopConfig(rc3CarriedChainKey, oldHop)
	hopCfg.Transport = "udp"
	hopCfg.Streams = false
	carrier, innerWire := NewCarrier(ctx, last, hopCfg)
	if carrier == nil {
		t.Fatal("NewCarrier: failed to create the carrier")
	}
	t.Cleanup(func() { _ = carrier.Close() })
	endCfg := rc3CarriedEndConfig(rc3CarriedEndKey)
	innerCfg := CarriedConfig(endCfg)
	innerCfg.MaxWire, _ = CarriedSizes(endCfg.maxWire())
	innerServer, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: innerCfg, Handler: h})
	if err != nil {
		t.Fatalf("NewServer on the carried wire: %v", err)
	}
	t.Cleanup(func() { _ = innerServer.Close() })
	go func() { _ = carrier.ServeWires(ctx, last) }()
	go func() { _ = innerServer.ServeWires(ctx, innerWire) }()
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
	addr := rc3Socksaddr(t, last.LocalAddr().String())
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    addr,
		Transport: "udp",
		Config:    rc3CarriedEndConfig(rc3CarriedEndKey),
		ViaPSK:    rc3CarriedChainKey,
		Keepalive: time.Second,
		Handler:   cliH,
	})
	if err != nil {
		t.Fatalf("NewClient through the chain: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("WaitReady through the chain: %v", err)
	}
	w, _ := innerWire.(*carriedWire)
	if w == nil {
		t.Fatalf("NewCarrier returned a wire of type %T, want *carriedWire", innerWire)
	}
	return &rc3CarriedChain{
		cli:     cli,
		handler: h,
		cliH:    cliH,
		port:    cli.cfg.carry,
		carrier: carrier,
		inner:   innerServer,
		wire:    w,
		addr:    addr,
	}
}

// rc3CarriedEchoRoundTrip sends a packet through a carried session and
// checks that it comes back through the server handler's in-memory queue.
func rc3CarriedEchoRoundTrip(ctx context.Context, t *testing.T, ch *rc3CarriedChain) {
	t.Helper()
	pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", bytes.Repeat([]byte{0x5a}, 600))
	if err := ch.cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
		t.Fatalf("WritePacketBuffers: %v", err)
	}
	select {
	case got := <-ch.cliH.inbound:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("echoed packet differs: %d bytes back of %d", len(got), len(pkt))
		}
	case <-ctx.Done():
		t.Fatal("the echoed packet did not come back")
	case <-time.After(5 * time.Second):
		t.Fatal("the echoed packet did not come back")
	}
}

// rc3CarryChannels lists the channels a chain's client has open on its port.
func rc3CarryChannels(p *CarryPort) []uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]uint16, 0, len(p.chans))
	for ch := range p.chans {
		out = append(out, ch)
	}
	return out
}

// Two ends keep a session of their own through a chain that carries it: the
// server at the end is reached under its own key, which no hop has, and
// datagrams and streams go between the two as they do over a socket. The
// stream packets go bare the whole way: 4 MB down is some three thousand
// packets and their reports up.
func TestCarriedSessionsCrossAChain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := rc3NewCarriedChain(ctx, t, false)
	rc3CarriedEchoRoundTrip(ctx, t, ch)
	source, err := ch.cli.OpenStream("source.test:9")
	if err != nil {
		t.Fatalf("OpenStream(source.test:9): %v", err)
	}
	_ = source.SetReadDeadline(time.Now().Add(60 * time.Second))
	if n, err := io.CopyN(io.Discard, source, 4<<20); err != nil {
		t.Fatalf("read %d of %d bytes of a stream through the chain: %v", n, 4<<20, err)
	}
	_ = source.Close()
	echo, err := ch.cli.OpenStream(ch.handler.echo)
	if err != nil {
		t.Fatalf("OpenStream(echo): %v", err)
	}
	if err := rc3EchoOver(echo, 256<<10); err != nil {
		t.Fatalf("stream echo through the chain: %v", err)
	}
	_ = echo.Close()
	rc3CarriedEchoRoundTrip(ctx, t, ch)
	if down, up := ch.port.cameBare.Load(), ch.wire.cameBare.Load(); down == 0 || up == 0 {
		t.Fatalf("stream packets through the chain: %d reached the client bare, %d the server: want both", down, up)
	}
}

// Through a hop that knows nothing of bare payloads (a relay of a build
// before them), a carried session's stream packets go as datagrams, behind
// their channel, and the stream is read all the same.
func TestACarriedStreamGoesAsDatagramsWhereAHopTakesNoneBare(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := rc3NewCarriedChain(ctx, t, true)
	rc3CarriedEchoRoundTrip(ctx, t, ch)
	echo, err := ch.cli.OpenStream(ch.handler.echo)
	if err != nil {
		t.Fatalf("OpenStream(echo): %v", err)
	}
	if err := rc3EchoOver(echo, 128<<10); err != nil {
		t.Fatalf("stream echo through the old hop: %v", err)
	}
	_ = echo.Close()
	if down, up := ch.port.cameBare.Load(), ch.wire.cameBare.Load(); down+up != 0 {
		t.Fatalf("%d packets reached the client bare, %d the server: the hop takes none", down, up)
	}
}

// A session through a chain that makes its handshake again takes a new
// channel, as over sockets it would a new port, goes on, and lets the old
// channel go.
func TestACarriedSessionIsMadeAgainOnANewChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := rc3NewCarriedChain(ctx, t, false)
	rc3CarriedEchoRoundTrip(ctx, t, ch)
	was := rc3CarryChannels(ch.port)
	if len(was) != 1 {
		t.Fatalf("%d channels open after the first session: want one", len(was))
	}
	oldSID := ch.cli.Status().SessionID
	ch.cli.RestartSession()
	waitUntil(t, 20*time.Second, "the carried session made again", func() bool {
		st := ch.cli.Status()
		return st.Ready && st.SessionID != 0 && st.SessionID != oldSID
	})
	waitUntil(t, 20*time.Second, "the old channel let go", func() bool {
		now := rc3CarryChannels(ch.port)
		return len(now) == 1 && now[0] != was[0]
	})
	rc3CarriedEchoRoundTrip(ctx, t, ch)
	echo, err := ch.cli.OpenStream(ch.handler.echo)
	if err != nil {
		t.Fatalf("OpenStream(echo) after the handshake made again: %v", err)
	}
	if err := rc3EchoOver(echo, 64<<10); err != nil {
		t.Fatalf("stream echo after the handshake made again: %v", err)
	}
	_ = echo.Close()
}

// A key that is not the far server's gets no session through the chain, and
// neither does a client that does not know the chain's key; the session the
// chain carries goes on.
func TestCarriedChainRefusesStrangers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := rc3NewCarriedChain(ctx, t, false)
	cases := []struct {
		name   string
		viaPSK []byte
		endPSK []byte
	}{
		{"wrong end key", rc3CarriedChainKey, DerivePSKCached("a key the far server does not have, long enough")},
		{"wrong chain key", DerivePSKCached("not the chain's key at all, long enough"), rc3CarriedEndKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := NewClient(ClientOptions{
				Context:   ctx,
				Logger:    logger.NOP(),
				Dialer:    N.SystemDialer,
				Server:    ch.addr,
				Transport: "udp",
				Config:    rc3CarriedEndConfig(tc.endPSK),
				ViaPSK:    tc.viaPSK,
				Keepalive: time.Second,
				Handler:   &rc3RelayHandler{},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = cli.Close() })
			cli.Start()
			rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
			defer rcancel()
			if err := cli.WaitReady(rctx); err == nil {
				t.Fatal("a session the chain should not carry was made")
			}
		})
	}
	rc3CarriedEchoRoundTrip(ctx, t, ch)
}
