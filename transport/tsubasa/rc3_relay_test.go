package tsubasa

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// rc3Lines is a logger that keeps what was said, for tests checking that an
// operator is told about an old peer.
type rc3Lines struct {
	logger.ContextLogger
	mu  sync.Mutex
	got []string
}

func newRC3Lines() *rc3Lines { return &rc3Lines{ContextLogger: logger.NOP()} }

func (l *rc3Lines) note(args ...any) {
	l.mu.Lock()
	l.got = append(l.got, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *rc3Lines) Debug(args ...any) { l.note(args...) }
func (l *rc3Lines) Info(args ...any)  { l.note(args...) }
func (l *rc3Lines) Warn(args ...any)  { l.note(args...) }
func (l *rc3Lines) Error(args ...any) { l.note(args...) }

func (l *rc3Lines) said(what string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.got {
		if strings.Contains(s, what) {
			return true
		}
	}
	return false
}

func (l *rc3Lines) dump() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.got, "\n")
}

// rc3TCPEcho is a TCP echo server on the loopback; dials, when given, counts
// the connections accepted.
func rc3TCPEcho(ctx context.Context, t testing.TB, dials *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if dials != nil {
				dials.Add(1)
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return ln.Addr().String()
}

// rc3TCPSource is a TCP server that sends n zero bytes to each connection.
func rc3TCPSource(ctx context.Context, t testing.TB, n int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write(make([]byte, n))
			}()
		}
	}()
	return ln.Addr().String()
}

// rc3UDPEcho is a UDP echo server on the loopback.
func rc3UDPEcho(ctx context.Context, t testing.TB) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = c.Close() })
	go func() {
		b := make([]byte, maxDatagram)
		for {
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			_, _ = c.WriteToUDP(b[:n], a)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

// rc3RelayHandler is a server handler for the stream relay tests. Its streams
// go to a TCP echo (most targets), to a source of 16 MB (source.test:9), to a
// sink (sink.test:9), or are reset (unreachable.test:1). Its UDP flows go to a
// UDP echo. Inbound tunnel packets are kept on inbound when it is set.
type rc3RelayHandler struct {
	noopServerHandler
	echo    string
	source  string
	sink    string
	udpEcho *net.UDPAddr
	udpIdle time.Duration
	inbound chan []byte
}

func (h *rc3RelayHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	if h.inbound != nil {
		for _, pb := range packetBuffers {
			p := append([]byte(nil), pb.Bytes()...)
			select {
			case h.inbound <- p:
			default:
			}
		}
	}
	buf.ReleaseMulti(packetBuffers)
	return nil
}

func (h *rc3RelayHandler) NewStreamConnection(ctx context.Context, _ string, conn net.Conn, _ M.Socksaddr, dest M.Socksaddr) {
	go h.serveStream(ctx, conn, dest.String())
}

func (h *rc3RelayHandler) serveStream(ctx context.Context, conn net.Conn, dest string) {
	switch dest {
	case "unreachable.test:1":
		h.resetStream(conn)
	case "source.test:9":
		h.pipeStream(ctx, conn, h.source)
	case "sink.test:9":
		h.pipeStream(ctx, conn, h.sink)
	default:
		h.pipeStream(ctx, conn, h.echo)
	}
}

func (h *rc3RelayHandler) resetStream(conn net.Conn) {
	if st, ok := conn.(*rstream.Stream); ok {
		st.Reset(3) // resetTarget, as the upstream relay does
		return
	}
	_ = conn.Close()
}

func (h *rc3RelayHandler) pipeStream(ctx context.Context, conn net.Conn, target string) {
	if target == "" {
		h.resetStream(conn)
		return
	}
	var d net.Dialer
	up, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		h.resetStream(conn)
		return
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(up, conn)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, up)
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	<-sent
	_ = up.Close()
}

func (h *rc3RelayHandler) NewDatagramFlow(ctx context.Context, _ string, stream *rstream.Stream, _ M.Socksaddr, _ M.Socksaddr) {
	go func() {
		defer stream.Close()
		if h.udpEcho == nil {
			return
		}
		conn, err := net.DialUDP("udp4", nil, h.udpEcho)
		if err != nil {
			return
		}
		defer conn.Close()
		flowCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var last atomic.Int64
		last.Store(time.Now().UnixNano())
		go func() {
			for {
				p, err := stream.ReadDatagram()
				if err != nil {
					cancel()
					return
				}
				last.Store(time.Now().UnixNano())
				_, _ = conn.Write(p)
			}
		}()
		buf := make([]byte, 2048)
		for {
			select {
			case <-flowCtx.Done():
				return
			default:
			}
			deadline := time.Now().Add(100 * time.Millisecond)
			if h.udpIdle > 0 {
				idleEnd := time.Unix(0, last.Load()).Add(h.udpIdle)
				if !time.Now().Before(idleEnd) {
					return
				}
				if idleEnd.Before(deadline) {
					deadline = idleEnd
				}
			}
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if err := stream.SendDatagram(buf[:n]); err != nil {
				return
			}
		}
	}()
}

// rc3LossyTap passes one client's datagrams to and from the server, dropping
// lossPct of them each way.
type rc3LossyTap struct {
	conn    *net.UDPConn
	server  *net.UDPAddr
	lossPct int
	rng     *rand.Rand
	mu      sync.Mutex
	client  *net.UDPAddr
}

func (tp *rc3LossyTap) run(ctx context.Context) {
	context.AfterFunc(ctx, func() { _ = tp.conn.Close() })
	buf := make([]byte, maxDatagram)
	for {
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		tp.mu.Lock()
		drop := tp.lossPct > 0 && tp.rng.Intn(100) < tp.lossPct
		var client *net.UDPAddr
		if from.String() == tp.server.String() {
			client = tp.client
		} else {
			tp.client = from
		}
		tp.mu.Unlock()
		if drop {
			continue
		}
		if client != nil {
			_, _ = tp.conn.WriteToUDP(buf[:n], client)
		} else {
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// rc3EchoOver writes n random bytes into a stream, half-closes it, and checks
// that all of them come back.
func rc3EchoOver(c net.Conn, n int) error {
	data := make([]byte, n)
	if _, err := crand.Read(data); err != nil {
		return err
	}
	writeDone := make(chan error, 1)
	go func() {
		if _, err := c.Write(data); err != nil {
			writeDone <- err
			return
		}
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		writeDone <- nil
	}()
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	got, err := io.ReadAll(c)
	if werr := <-writeDone; werr != nil {
		return werr
	}
	if err != nil {
		return fmt.Errorf("read back %d of %d bytes: %w", len(got), n, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("echo differs: %d bytes back of %d", len(got), n)
	}
	return nil
}

// rc3Pair is a relay server and client wired for the stream relay tests.
type rc3Pair struct {
	cli     *Client
	srv     *Server
	handler *rc3RelayHandler
	dials   *atomic.Int32
}

// rc3NewPair starts a server taking streams and its client, the two talking
// through a tap dropping tapLoss percent of the datagrams when tapLoss > 0.
// configure may change either side's Config (or the handler) before they run.
func rc3NewPair(ctx context.Context, t *testing.T, tapLoss int, configure func(srvCfg, cliCfg *Config, h *rc3RelayHandler)) *rc3Pair {
	t.Helper()
	var dials atomic.Int32
	h := &rc3RelayHandler{
		echo:    rc3TCPEcho(ctx, t, &dials),
		source:  rc3TCPSource(ctx, t, 16<<20),
		udpEcho: rc3UDPEcho(ctx, t),
	}
	base := Config{
		PSK:       DerivePSKCached("stream relay test pre-shared key, long"),
		Win:       Window{Lo: 312, Hi: 532},
		MaxWire:   1452,
		Policy:    PolicyAuto,
		Idle:      30 * time.Second,
		Streams:   true,
		Datagrams: true,
		Logger:    logger.NOP(),
	}
	srvCfg, cliCfg := base, base
	if configure != nil {
		configure(&srvCfg, &cliCfg, h)
	}
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: srvCfg.Logger, Config: srvCfg, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	target := srvConn.LocalAddr().(*net.UDPAddr)
	if tapLoss > 0 {
		tc := udpListen(t)
		t.Cleanup(func() { _ = tc.Close() })
		tap := &rc3LossyTap{conn: tc, server: target, lossPct: tapLoss, rng: rand.New(rand.NewSource(7))}
		go tap.run(ctx)
		target = tc.LocalAddr().(*net.UDPAddr)
	}
	cli, err := NewClient(ClientOptions{
		Context:     ctx,
		Logger:      cliCfg.Logger,
		Dialer:      N.SystemDialer,
		Server:      M.SocksaddrFrom(M.AddrFromIP(target.IP), uint16(target.Port)),
		Transport:   "udp",
		Config:      cliCfg,
		Calibrate:   false,
		DiscoverMTU: false,
		Keepalive:   time.Second,
		Handler:     noopClientHandler{},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	return &rc3Pair{cli: cli, srv: srv, handler: h, dials: &dials}
}

// A session carries TCP streams through a tunnel that loses 5% of its datagrams.
func TestStreamsCarryTCPThroughALossyTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := rc3NewPair(ctx, t, 5, nil)
	if !p.cli.StreamsAvailable() {
		t.Fatal("the server takes streams, but the session does not say so")
	}
	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func(i int) {
			c, err := p.cli.OpenStream("echo.test:7")
			if err != nil {
				done <- err
				return
			}
			done <- rc3EchoOver(c, (1+i)<<19)
		}(i)
	}
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	if n := p.dials.Load(); n != 4 {
		t.Fatalf("%d connections to the target, want 4", n)
	}
}

// A server that does not take streams opens none and says so.
func TestStreamsNeedTheServersConsent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := rc3NewPair(ctx, t, 0, func(srvCfg, _ *Config, _ *rc3RelayHandler) {
		srvCfg.Streams = false
	})
	if p.cli.StreamsAvailable() || p.cli.DatagramsAvailable() {
		t.Fatal("the session says it carries streams though the server takes none")
	}
	if _, err := p.cli.OpenStream("echo.test:7"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("OpenStream on a server without streams: %v", err)
	}
	if _, err := p.cli.OpenUDP("echo.test:7"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("OpenUDP on a server without streams: %v", err)
	}
}

// An end of 1.0.0-rc.2 and one of this build: the session comes up and carries
// packets, no stream is opened, and this build's end says which release its
// peer is.
func TestStreamsAreNotOpenedWithAnEndOfTheOldOnes(t *testing.T) {
	for _, oldServer := range []bool{false, true} {
		name := "old client"
		if oldServer {
			name = "old server"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			serverSaid, clientSaid := newRC3Lines(), newRC3Lines()
			p := rc3NewPair(ctx, t, 0, func(srvCfg, cliCfg *Config, h *rc3RelayHandler) {
				srvCfg.Streams = true
				srvCfg.oldStreams = oldServer
				srvCfg.Logger = serverSaid
				cliCfg.oldStreams = !oldServer
				cliCfg.Logger = clientSaid
				h.inbound = make(chan []byte, 4)
			})
			if p.cli.StreamsAvailable() || p.cli.DatagramsAvailable() {
				t.Errorf("old server %v: streams are offered", oldServer)
			}
			_, err := p.cli.OpenStream("echo.test:7")
			_, errUDP := p.cli.OpenUDP("echo.test:7")
			if oldServer {
				if !errors.Is(err, ErrNoStreams) || !errors.Is(errUDP, ErrNoStreams) {
					t.Errorf("a stream to a server of the old ones: %v, %v", err, errUDP)
				}
				// The client of this build warns about an old server, and its error says which release it is.
				for wait := time.Now().Add(2 * time.Second); !clientSaid.said("1.0.0-rc.2") && time.Now().Before(wait); {
					time.Sleep(20 * time.Millisecond)
				}
				if !clientSaid.said("1.0.0-rc.2") || serverSaid.said("1.0.0-rc.2") {
					t.Errorf("who said that the server is of the old ones: client %v, server %v", clientSaid.said("1.0.0-rc.2"), serverSaid.said("1.0.0-rc.2"))
				}
				if err != nil && !strings.Contains(err.Error(), "1.0.0-rc.2") {
					t.Errorf("the error for a server of the old ones does not say which release it is: %v", err)
				}
			} else {
				if !errors.Is(err, ErrNoStreams) || !errors.Is(errUDP, ErrNoStreams) {
					t.Errorf("a stream from a client of the old ones: %v, %v", err, errUDP)
				}
				if !serverSaid.said("1.0.0-rc.2") || clientSaid.said("1.0.0-rc.2") {
					t.Errorf("who said that the client is of the old ones: client %v, server %v", clientSaid.said("1.0.0-rc.2"), serverSaid.said("1.0.0-rc.2"))
				}
			}
			// Packets go on as before: an IPv4/UDP packet goes through the tunnel to the handler.
			pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", []byte("as a packet"))
			if err := p.cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
				t.Errorf("old server %v: sending a packet: %v", oldServer, err)
			}
			select {
			case got := <-p.handler.inbound:
				if !bytes.Equal(got, pkt) {
					t.Errorf("old server %v: the packet arrived changed", oldServer)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("old server %v: the packet never arrived", oldServer)
			}
		})
	}
}

// A target the server cannot reach resets the stream.
func TestStreamToAnUnreachableTargetIsReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := rc3NewPair(ctx, t, 0, nil)
	c, err := p.cli.OpenStream("unreachable.test:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read from a stream whose target was unreachable: %v", err)
	}
}

// A re-handshake to the same server keeps the streams open: the stream
// connection outlives the session.
func TestStreamsSurviveARehandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverSaid, clientSaid := newRC3Lines(), newRC3Lines()
	p := rc3NewPair(ctx, t, 0, func(srvCfg, cliCfg *Config, h *rc3RelayHandler) {
		srvCfg.Logger = serverSaid
		cliCfg.Logger = clientSaid
	})
	c, err := p.cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 64<<10)
	_, _ = crand.Read(first)
	if _, err := c.Write(first); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(first))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("before the re-handshake: %v", err)
	}
	before := p.cli.Status().SessionID
	p.cli.RestartSession()
	deadline := time.Now().Add(20 * time.Second)
	for {
		st := p.cli.Status()
		if st.Ready && st.SessionID != 0 && st.SessionID != before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a new session after RestartSession never came; before %d, status %+v\nclient log:\n%s\nserver log:\n%s", before, st, clientSaid.dump(), serverSaid.dump())
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(2500 * time.Millisecond) // the old session's grace is over: only the new one carries anything
	if err := rc3EchoOver(c, 256<<10); err != nil {
		t.Fatalf("after the re-handshake: %v", err)
	}
	if n := p.dials.Load(); n != 1 {
		t.Fatalf("%d connections to the target: the stream was opened again", n)
	}
}

// Right after a re-handshake the new session's datagrams are read at once, not
// after the read still waiting on the old wire gives up.
func TestNewSessionIsReadAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := rc3NewPair(ctx, t, 0, nil)
	c, err := p.cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	ping := func() time.Duration {
		start := time.Now()
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	ping()
	for i := 0; i < 5; i++ {
		ping() // the last datagram has just arrived: the next read waits its full deadline
		before := p.cli.Status().SessionID
		p.cli.RestartSession()
		waitUntil(t, 20*time.Second, "a new session after RestartSession", func() bool {
			st := p.cli.Status()
			return st.Ready && st.SessionID != 0 && st.SessionID != before
		})
		if d := ping(); d > 500*time.Millisecond {
			t.Fatalf("round %d: the first echo after a re-handshake took %v", i, d)
		}
	}
}

// UDP goes as datagrams on a stream: the server keeps a socket to the target
// and what the target sends back comes back; a flow idle for udpIdle is
// closed, and the client reads its end.
func TestUDPGoesAsDatagrams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := rc3NewPair(ctx, t, 0, func(_, _ *Config, h *rc3RelayHandler) {
		h.udpIdle = 400 * time.Millisecond
	})
	if !p.cli.DatagramsAvailable() {
		t.Fatal("the server takes streams, but the session carries no datagrams")
	}
	f, err := p.cli.OpenUDP("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := f.SendDatagram([]byte(fmt.Sprintf("datagram %d", i))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	got := map[string]bool{}
	for len(got) < 50 {
		_ = f.SetReadDeadline(time.Now().Add(2 * time.Second))
		d, err := f.ReadDatagram()
		if err != nil {
			t.Fatalf("%d of 50 echoed: %v", len(got), err)
		}
		got[string(d)] = true
	}
	// Idle: the server closes the flow, and this end reads that.
	start := time.Now()
	_ = f.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := f.ReadDatagram(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the flow went idle: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("an idle flow was closed after %v", took)
	}
}

// rc3IPUDPHeader is the IPv4 + UDP header that sits in front of the wire
// payload, counted as the upstream max rate tests count it.
const rc3IPUDPHeader = 28

// rc3WireTap passes one client's datagrams to and from the server, counting
// what each way takes on the wire, IP and UDP headers included.
type rc3WireTap struct {
	conn       *net.UDPConn
	server     *net.UDPAddr
	up, down   atomic.Int64
	clientAddr atomic.Pointer[net.UDPAddr]
}

func (tp *rc3WireTap) run(ctx context.Context) {
	context.AfterFunc(ctx, func() { _ = tp.conn.Close() })
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if from.String() == tp.server.String() {
			tp.down.Add(int64(n + rc3IPUDPHeader))
			if c := tp.clientAddr.Load(); c != nil {
				_, _ = tp.conn.WriteToUDP(buf[:n], c)
			}
		} else {
			tp.clientAddr.Store(from)
			tp.up.Add(int64(n + rc3IPUDPHeader))
			_, _ = tp.conn.WriteToUDP(buf[:n], tp.server)
		}
	}
}

// rc3RatePair runs a server whose streams go to a source of size bytes
// ("source.test:9"), to a sink that reads what it is sent ("sink.test:9",
// counted in sunk) or to an echo ("echo.test:9"), and n clients of it, each
// through a wireTap, with the MaxRates given.
func rc3RatePair(ctx context.Context, t *testing.T, serverRate, clientRate int64, n, size int, sunk *sync.WaitGroup) ([]*Client, []*rc3WireTap) {
	t.Helper()
	h := &rc3RelayHandler{
		echo:    rc3TCPEcho(ctx, t, new(atomic.Int32)),
		source:  rc3TCPSource(ctx, t, size),
		udpEcho: rc3UDPEcho(ctx, t),
	}
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	context.AfterFunc(ctx, func() { _ = sinkLn.Close() })
	h.sink = sinkLn.Addr().String()
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if got, _ := io.Copy(io.Discard, c); got == int64(size) && sunk != nil {
					sunk.Done()
				}
			}()
		}
	}()
	base := Config{
		PSK:       DerivePSKCached("max rate relay test pre-shared key"),
		MaxWire:   1452,
		Policy:    PolicyAuto,
		Idle:      30 * time.Second,
		Streams:   true,
		Datagrams: true,
		MaxRate:   serverRate,
		Logger:    logger.NOP(),
	}
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: base, Handler: h})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	cliCfg := base
	cliCfg.MaxRate = clientRate
	var clients []*Client
	var taps []*rc3WireTap
	for i := 0; i < n; i++ {
		tp := &rc3WireTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr)}
		t.Cleanup(func() { _ = tp.conn.Close() })
		go tp.run(ctx)
		target := tp.conn.LocalAddr().(*net.UDPAddr)
		cli, err := NewClient(ClientOptions{
			Context:   ctx,
			Logger:    logger.NOP(),
			Dialer:    N.SystemDialer,
			Server:    M.SocksaddrFrom(M.AddrFromIP(target.IP), uint16(target.Port)),
			Transport: "udp",
			Config:    cliCfg,
			Keepalive: time.Second,
			Handler:   noopClientHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cli.Close() })
		cli.Start()
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = cli.WaitReady(rctx)
		cancel()
		if err != nil {
			t.Fatalf("client %d: %v", i, err)
		}
		clients = append(clients, cli)
		taps = append(taps, tp)
	}
	return clients, taps
}

// A server's MaxRate bounds what its streams take on the wire all together:
// two clients downloading at once share it, alike.
func TestAServersMaxRateIsSharedByItsClients(t *testing.T) {
	const limit, size = 40e6, 8 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients, taps := rc3RatePair(ctx, t, limit, 0, 2, size, nil)
	var wg sync.WaitGroup
	down0 := taps[0].down.Load() + taps[1].down.Load()
	start := time.Now()
	took := make([]time.Duration, len(clients))
	for i, cli := range clients {
		wg.Add(1)
		go func(i int, cli *Client) {
			defer wg.Done()
			defer func() { took[i] = time.Since(start) }()
			c, err := cli.OpenStream("source.test:9")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			if n, err := io.Copy(io.Discard, c); n != size {
				t.Errorf("downloaded %d bytes: %v", n, err)
			}
		}(i, cli)
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	wire := float64(taps[0].down.Load()+taps[1].down.Load()-down0) * 8 / secs
	t.Logf("two downloads took %.2f Mbit/s of the wire together, %.2f of it theirs, under a limit of %.0f", wire/1e6, float64(2*size)*8/secs/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.6*limit {
		t.Errorf("two downloads took %.2f Mbit/s of the wire together, under a limit of %.0f", wire/1e6, limit/1e6)
	}
	if a, b := min(took[0], took[1]), max(took[0], took[1]); a < b*8/10 {
		t.Errorf("one download took %v and the other %v", a, b)
	}
}

// A stream connection that sends little takes little of a server's MaxRate:
// a download beside one gets nearly all of it.
func TestALightStreamLeavesTheRestToABusyOne(t *testing.T) {
	const limit, size = 40e6, 8 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients, taps := rc3RatePair(ctx, t, limit, 0, 2, size, nil)
	e, err := clients[1].OpenStream("echo.test:9")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		msg, back := make([]byte, 100), make([]byte, 100)
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := e.Write(msg); err != nil {
				return
			}
			if _, err := io.ReadFull(e, back); err != nil {
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	c, err := clients[0].OpenStream("source.test:9")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	down0 := taps[0].down.Load()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if n, err := io.Copy(io.Discard, c); n != size {
		t.Fatalf("downloaded %d bytes: %v", n, err)
	}
	wire := float64(taps[0].down.Load()-down0) * 8 / time.Since(start).Seconds()
	t.Logf("the download took %.2f Mbit/s of the wire beside a light stream, under a limit of %.0f", wire/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.85*limit {
		t.Errorf("the download took %.2f Mbit/s of the wire beside a light stream, under a limit of %.0f", wire/1e6, limit/1e6)
	}
}

// A client's MaxRate bounds what its uploads take on the wire.
func TestAClientsMaxRateHoldsItsUploads(t *testing.T) {
	const limit, size = 20e6, 4 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sunk sync.WaitGroup
	sunk.Add(1)
	clients, taps := rc3RatePair(ctx, t, 0, limit, 1, size, &sunk)
	c, err := clients[0].OpenStream("sink.test:9")
	if err != nil {
		t.Fatal(err)
	}
	up0 := taps[0].up.Load()
	start := time.Now()
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	sunk.Wait()
	secs := time.Since(start).Seconds()
	wire := float64(taps[0].up.Load()-up0) * 8 / secs
	t.Logf("the upload took %.2f Mbit/s of the wire, %.2f of it its own, under a limit of %.0f", wire/1e6, float64(size)*8/secs/1e6, limit/1e6)
	if wire > 1.02*limit || wire < 0.6*limit {
		t.Errorf("the upload took %.2f Mbit/s of the wire, under a limit of %.0f", wire/1e6, limit/1e6)
	}
}

// rc3PortsSeen is a server's socket that notes the ports its datagrams come from.
type rc3PortsSeen struct {
	*net.UDPConn
	mu    sync.Mutex
	ports map[int]bool
}

func (p *rc3PortsSeen) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := p.UDPConn.ReadFromUDP(b)
	if err == nil {
		p.mu.Lock()
		p.ports[addr.Port] = true
		p.mu.Unlock()
	}
	return n, addr, err
}

func (p *rc3PortsSeen) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.ReadFromUDP(b)
	if err != nil {
		return n, nil, err
	}
	return n, addr, nil
}

func (p *rc3PortsSeen) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ports)
}

// A client set to hop leaves its session for one from fresh ports every so
// often while it carries something, and what it carries does not notice: the
// streams go on, whole. One that carries nothing stays where it is.
func TestAClientHopsToFreshPortsUnderItsStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pair := func() (*Client, *rc3PortsSeen) {
		var dials atomic.Int32
		h := &rc3RelayHandler{
			echo:    rc3TCPEcho(ctx, t, &dials),
			source:  rc3TCPSource(ctx, t, 16<<20),
			udpEcho: rc3UDPEcho(ctx, t),
		}
		seen := &rc3PortsSeen{UDPConn: udpListen(t), ports: map[int]bool{}}
		t.Cleanup(func() { _ = seen.Close() })
		srvCfg := Config{
			PSK:       DerivePSKCached("stream relay test pre-shared key, long"),
			Win:       Window{Lo: 312, Hi: 532},
			MaxWire:   1452,
			Policy:    PolicyAuto,
			Idle:      30 * time.Second,
			Streams:   true,
			Datagrams: true,
			Logger:    logger.NOP(),
		}
		srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: srvCfg, Handler: h})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.ServePacketConn(ctx, seen) }()
		cliCfg := srvCfg
		cliCfg.Hop = 100 * time.Millisecond
		addr := seen.LocalAddr().(*net.UDPAddr)
		cli, err := NewClient(ClientOptions{
			Context:   ctx,
			Logger:    logger.NOP(),
			Dialer:    N.SystemDialer,
			Server:    M.SocksaddrFrom(M.AddrFromIP(addr.IP), uint16(addr.Port)),
			Transport: "udp",
			Config:    cliCfg,
			Keepalive: time.Second,
			Handler:   noopClientHandler{},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cli.Close() })
		cli.Start()
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := cli.WaitReady(rctx); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		return cli, seen
	}
	idle, idleSeen := pair()
	_ = idle
	busy, busySeen := pair()
	c, err := busy.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	long := make(chan struct{})
	go func() { // one stream open all the while, written a little at a time
		defer close(long)
		buf, back := make([]byte, 4096), make([]byte, 4096)
		for i := 0; i < 60; i++ {
			_, _ = crand.Read(buf)
			if _, err := c.Write(buf); err != nil {
				t.Errorf("the long stream, write %d: %v", i, err)
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, back); err != nil || !bytes.Equal(buf, back) {
				t.Errorf("the long stream, round %d: %v", i, err)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); { // and new ones, each whole
		s, err := busy.OpenStream("echo.test:7")
		if err != nil {
			t.Fatal(err)
		}
		if err := rc3EchoOver(s, 128<<10); err != nil {
			t.Fatalf("a stream under hopping: %v", err)
		}
		s.Close()
	}
	<-long
	if n := busySeen.count(); n < 3 {
		t.Errorf("a client set to hop, busy for six seconds, came from %d ports", n)
	}
	if n := idleSeen.count(); n != 1 {
		t.Errorf("a client that carried nothing came from %d ports", n)
	}
	t.Logf("ports the server saw: the busy client's %d, the idle one's %d", busySeen.count(), idleSeen.count())
}

// A client must come back when the server it was talking to restarts: the
// same address answers again, with none of the old sessions, and packets flow
// as before. The client below keeps hearing the old server's silence, so only
// its own failover can notice. Ported from upstream chain_restart_test.go
// TestChainRecoversWhenItsServerRestarts, at the transport level.
func TestClientRecoversWhenItsServerRestarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lg := newRC3Lines()
	psk := DerivePSKCached("server restart test pre-shared key, long enough")
	cfg := rc3LookBaseConfig(psk, "")
	cfg.Failover = time.Second
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	startSrv := func(conn net.PacketConn, h *rc3LookEchoHandler) (context.CancelFunc, chan struct{}, *Server) {
		srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: h})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		sctx, scancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.ServePacketConn(sctx, conn)
		}()
		return scancel, done, srv
	}
	stop1, done1, srv1 := startSrv(srvConn, newRC3LookEchoHandler(ctx, t))
	t.Cleanup(func() {
		stop1()
		<-done1
		_ = srv1.Close()
	})
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    lg,
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
		Transport: "udp",
		Config:    cfg,
		Keepalive: time.Second,
		Handler:   cliH,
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
	echo := func(what string, wait time.Duration) bool {
		t.Helper()
		pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", bytes.Repeat([]byte(what), 40))
		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) {
			_ = cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)})
			select {
			case got := <-cliH.inbound:
				if bytes.Equal(got, pkt) {
					return true
				}
			case <-time.After(100 * time.Millisecond):
			}
		}
		return false
	}
	if !echo("before the restart", 5*time.Second) {
		t.Fatal("no echo before the server restarted")
	}
	before := cli.Status().SessionID

	// The server restarts: the same address, none of its sessions.
	stop1()
	<-done1
	_ = srv1.Close()
	srvConn2, err := net.ListenUDP("udp", srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("rebinding the server's address: %v", err)
	}
	t.Cleanup(func() { _ = srvConn2.Close() })
	stop2, done2, srv2 := startSrv(srvConn2, newRC3LookEchoHandler(ctx, t))
	t.Cleanup(func() {
		stop2()
		<-done2
		_ = srv2.Close()
	})
	restarted := time.Now()
	for !echo("after the restart", 200*time.Millisecond) {
		if time.Since(restarted) > 10*time.Second {
			t.Fatalf("the client did not recover within 10s of its server restarting; logs:\n%s", lg.dump())
		}
	}
	if st := cli.Status(); !st.Ready || st.SessionID == before {
		t.Fatalf("recovered on the old session: ready=%v session=%d (was %d)", st.Ready, st.SessionID, before)
	}
	t.Logf("recovered %v after the server restarted", time.Since(restarted).Round(100*time.Millisecond))
}

// A client whose way out changes to the server makes a new session at once,
// keeps its streams across it, and does not make another for the same move.
// Ported from upstream streams_test.go.
func TestAClientWhoseWayOutMovedHasANewSessionAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("way out move test pre-shared key, long enough")
	var dials atomic.Int32
	echo := rc3TCPEcho(ctx, t, &dials)
	h := &rc3RelayHandler{echo: echo, udpEcho: rc3UDPEcho(ctx, t)}
	base := Config{
		PSK: psk, Win: Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: PolicyAuto,
		Idle: 30 * time.Second, Streams: true, Datagrams: true, Logger: logger.NOP(),
	}
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: base, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	var moved atomic.Bool
	ccfg := base
	ccfg.wayOutOf = func(*net.UDPAddr) (net.IP, error) {
		if moved.Load() {
			return net.IPv4(192, 0, 2, 2), nil
		}
		return net.IPv4(192, 0, 2, 1), nil
	}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
		Transport: "udp",
		Config:    ccfg,
		Keepalive: 5 * time.Second,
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
	session := func() uint32 { return cli.Status().SessionID }
	c, err := cli.OpenStream("echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	round := func(what string) {
		t.Helper()
		buf, back := make([]byte, 8192), make([]byte, 8192)
		_, _ = crand.Read(buf)
		if _, err := c.Write(buf); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, back); err != nil || !bytes.Equal(buf, back) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	round("before the way out moved")
	first := session()
	time.Sleep(2200 * time.Millisecond) // the way out stays, and so does the session
	if session() != first {
		t.Fatal("a new session was made with the way out where it was")
	}
	moved.Store(true)
	began := time.Now()
	for session() == first && time.Since(began) < 4*time.Second {
		time.Sleep(20 * time.Millisecond)
	}
	if session() == first {
		t.Fatal("four seconds after the way out moved the session is the old one")
	}
	t.Logf("a new session %v after the way out moved", time.Since(began).Round(10*time.Millisecond))
	round("after the way out moved")
	second := session()
	time.Sleep(2200 * time.Millisecond) // and it is not made again for the same move
	if session() != second {
		t.Fatal("another session was made though the way out had not moved again")
	}
}
