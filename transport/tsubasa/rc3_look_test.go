package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// rc3FakeTCPSite is a TCP server standing for the look's real site: once a
// connection has sent something it answers "site:", and then echoes every
// byte it is sent. Ported from upstream looktls_test.go.
func rc3FakeTCPSite(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				greeted := false
				for {
					n, err := c.Read(buf)
					if n > 0 {
						out := buf[:n]
						if !greeted {
							greeted, out = true, append([]byte("site:"), out...)
						}
						if _, werr := c.Write(out); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func rc3Socksaddr(t testing.TB, addr string) M.Socksaddr {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		t.Fatalf("host %q is not an IP", host)
	}
	return M.SocksaddrFrom(M.AddrFromIP(ip), uint16(port))
}

// rc3LookEchoHandler echoes inner IPv4 packets back through the queue the
// server wires per session, and serves TCP streams from rc3RelayHandler.
type rc3LookEchoHandler struct {
	rc3RelayHandler
	memTun *tun.MemoryTun
	mu     sync.Mutex
	queue  *tun.OutboundQueue
}

func newRC3LookEchoHandler(ctx context.Context, t testing.TB) *rc3LookEchoHandler {
	t.Helper()
	h := &rc3LookEchoHandler{
		rc3RelayHandler: rc3RelayHandler{
			echo:    rc3TCPEcho(ctx, t, nil),
			source:  rc3TCPSource(ctx, t, 16<<20),
			udpEcho: rc3UDPEcho(ctx, t),
		},
		memTun: tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 65535}),
	}
	t.Cleanup(func() {
		h.mu.Lock()
		q := h.queue
		h.mu.Unlock()
		if q != nil {
			_ = q.Close()
		}
	})
	return h
}

func (h *rc3LookEchoHandler) NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
	q := h.memTun.NewOutboundQueue(handler)
	h.mu.Lock()
	h.queue = q
	h.mu.Unlock()
	return q
}

func (h *rc3LookEchoHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	h.mu.Lock()
	q := h.queue
	h.mu.Unlock()
	if q == nil {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	q.WriteBuffers(packetBuffers)
	return nil
}

func rc3LookBaseConfig(psk []byte, look string) Config {
	return Config{
		PSK:       psk,
		Win:       Window{Lo: 312, Hi: 532},
		MaxWire:   1452,
		Policy:    PolicyAuto,
		Idle:      30 * time.Second,
		Streams:   true,
		Datagrams: true,
		Look:      look,
		Logger:    logger.NOP(),
	}
}

// A UDP session under the QUIC look is post-quantum and carries packets and
// reliable streams in the same way a plain session does.
func TestLookQUICEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("quic look end to end pre-shared key, long enough")
	h := newRC3LookEchoHandler(ctx, t)
	base := rc3LookBaseConfig(psk, "quic")
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: base, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	cliCfg := base
	cliCfg.LookName = "www.example.org"
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
		Transport: "udp",
		Config:    cliCfg,
		Keepalive: time.Second,
		Handler:   cliH,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
	defer rcancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	st := cli.Status()
	if !st.PQ {
		t.Fatal("the QUIC look session is not post-quantum")
	}
	if !cli.StreamsAvailable() || !cli.DatagramsAvailable() {
		t.Fatal("the QUIC look session does not announce streams and datagrams")
	}
	pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", bytes.Repeat([]byte{0x5a}, 600))
	if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
		t.Fatalf("WritePacketBuffers: %v", err)
	}
	select {
	case got := <-cliH.inbound:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("echoed packet differs: %d bytes back of %d", len(got), len(pkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the echoed packet did not come back under the QUIC look")
	}
	conn, err := cli.OpenStream(h.echo)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer conn.Close()
	if err := rc3EchoOver(conn, 64<<10); err != nil {
		t.Fatalf("stream under the QUIC look: %v", err)
	}
}

// Either name of the look gives a TCP stream session the TLS one: the session
// comes out of the look's handshake with post-quantum keys, and messages of
// every size cross and come back.
func TestLookTLSStreamTransport(t *testing.T) {
	for _, tc := range []struct{ server, client string }{{"quic", "tls"}, {"tls", "quic"}} {
		t.Run(tc.server+"-"+tc.client, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			psk := DerivePSKCached("tls look stream test pre-shared key, long enough")
			h := newRC3LookEchoHandler(ctx, t)
			scfg := rc3LookBaseConfig(psk, tc.server)
			scfg.LookTarget = rc3FakeTCPSite(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: scfg, Handler: h})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go srv.ServeStreamConn(ctx, c)
				}
			}()
			ccfg := rc3LookBaseConfig(psk, tc.client)
			ccfg.LookName = "www.example.org"
			cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
			cli, err := NewClient(ClientOptions{
				Context:   ctx,
				Logger:    logger.NOP(),
				Dialer:    N.SystemDialer,
				Server:    rc3Socksaddr(t, ln.Addr().String()),
				Transport: "tcp",
				Config:    ccfg,
				Keepalive: time.Second,
				Handler:   cliH,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			t.Cleanup(func() { _ = cli.Close() })
			cli.Start()
			rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
			defer rcancel()
			if err := cli.WaitReady(rctx); err != nil {
				t.Fatalf("WaitReady: %v", err)
			}
			st := cli.Status()
			if !st.PQ {
				t.Fatal("the look's session is not post-quantum")
			}
			if st.Transport != "tcp" {
				t.Fatalf("active transport is %q, want tcp", st.Transport)
			}
			for _, n := range []int{1, 500, 533, 1500, 8000} {
				msg := bytes.Repeat([]byte{byte(n)}, n)
				pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", msg)
				if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
					t.Fatalf("WritePacketBuffers(%d): %v", n, err)
				}
				select {
				case got := <-cliH.inbound:
					if !bytes.Equal(got, pkt) {
						t.Fatalf("%d-byte message came back as %d other bytes", n, len(got)-28)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("%d-byte message did not come back", n)
				}
			}
		})
	}
}

// What the client puts on the wire under the look is TLS records and nothing
// else: a hello, then a ChangeCipherSpec, then application data, each record's
// length matching what follows.
func TestLookTLSSendsOnlyRecords(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("tls look records test pre-shared key, long enough")
	h := newRC3LookEchoHandler(ctx, t)
	scfg := rc3LookBaseConfig(psk, "quic")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: scfg, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeStreamConn(ctx, c)
		}
	}()
	tap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tap.Close() })
	sent := make(chan []byte, 256)
	go func() {
		c, err := tap.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		s, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer s.Close()
		go func() { _, _ = io.Copy(c, s) }()
		b := make([]byte, 32<<10)
		for {
			n, err := c.Read(b)
			if n > 0 {
				sent <- append([]byte(nil), b[:n]...)
				if _, werr := s.Write(b[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	ccfg := rc3LookBaseConfig(psk, "tls")
	ccfg.LookName = "www.example.org"
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, tap.Addr().String()),
		Transport: "tcp",
		Config:    ccfg,
		Keepalive: time.Second,
		Handler:   cliH,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
	defer rcancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	for i := 0; i < 3; i++ {
		pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", make([]byte, 700))
		if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
			t.Fatalf("WritePacketBuffers: %v", err)
		}
		select {
		case <-cliH.inbound:
		case <-time.After(3 * time.Second):
			t.Fatal("no echo")
		}
	}
	var wire []byte
	for done := false; !done; {
		select {
		case b := <-sent:
			wire = append(wire, b...)
		case <-time.After(200 * time.Millisecond):
			done = true
		}
	}
	var types []byte
	for at := 0; at < len(wire); {
		if len(wire)-at < 5 || wire[at+1] != 3 {
			t.Fatalf("at byte %d of %d the client's bytes are not a record", at, len(wire))
		}
		n := int(wire[at+3])<<8 | int(wire[at+4])
		if at+5+n > len(wire) {
			t.Fatalf("a record of %d bytes at %d runs past the %d sent", n, at, len(wire))
		}
		if wire[at] == 23 && n >= 64 && bytes.Contains(wire[at+5:at+5+n], make([]byte, 16)) {
			t.Fatal("sixteen zero bytes in a row inside an application-data record")
		}
		types = append(types, wire[at])
		at += 5 + n
	}
	if len(types) < 6 || types[0] != 22 || types[1] != 20 || strings.Trim(string(types[2:]), "\x17") != "" {
		t.Fatalf("record types %v; want a hello, a ChangeCipherSpec, then application data only", types)
	}
}

// Whoever opens a connection any other way talks to the site: a stranger, a
// client with another key, and a client whose key the server refuses. None of
// them takes the server's place, and a client of the server's own still gets
// in while they are connected.
func TestLookTLSCarriesStrangersToTheSite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	good := DerivePSKCached("tls look strangers test pre-shared key, long enough")
	refused := DerivePSKCached("tls look refused test pre-shared key, long enough")
	h := newRC3LookEchoHandler(ctx, t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	scfg := rc3LookBaseConfig(good, "quic")
	scfg.LookTarget = rc3FakeTCPSite(t)
	scfg.Peers = []Peer{{Name: "gone", PSK: refused, Refuse: "revoked"}}
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: scfg, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeStreamConn(ctx, c)
		}
	}()
	stranger, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	_ = stranger.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stranger.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("site:GET / HTTP/1.1\r\n\r\n"))
	if _, err := io.ReadFull(stranger, got); err != nil || string(got) != "site:GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("the stranger read %q, %v; want the site's answer to all it sent", got, err)
	}
	for name, psk := range map[string][]byte{
		"another key":   DerivePSKCached("tls look wrong test pre-shared key, long enough"),
		"a refused key": refused,
	} {
		ccfg := rc3LookBaseConfig(psk, "tls")
		ccfg.LookName = "www.example.org"
		cli, err := NewClient(ClientOptions{
			Context:   ctx,
			Logger:    logger.NOP(),
			Dialer:    N.SystemDialer,
			Server:    rc3Socksaddr(t, ln.Addr().String()),
			Transport: "tcp",
			Config:    ccfg,
			Keepalive: time.Second,
			Handler:   noopClientHandler{},
		})
		if err != nil {
			t.Fatalf("%s: NewClient: %v", name, err)
		}
		cli.Start()
		wctx, wcancel := context.WithTimeout(ctx, 2*time.Second)
		err = cli.WaitReady(wctx)
		wcancel()
		_ = cli.Close()
		if err == nil {
			t.Fatalf("%s: got a session", name)
		}
	}
	ccfg := rc3LookBaseConfig(good, "tls")
	ccfg.LookName = "www.example.org"
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 8)}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, ln.Addr().String()),
		Transport: "tcp",
		Config:    ccfg,
		Keepalive: time.Second,
		Handler:   cliH,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
	defer rcancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("the server's own client, with a stranger connected: %v", err)
	}
	pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", []byte("through"))
	if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
		t.Fatalf("WritePacketBuffers: %v", err)
	}
	select {
	case echoed := <-cliH.inbound:
		if !bytes.Equal(echoed, pkt) {
			t.Fatalf("echo differs: %q", echoed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no echo")
	}
}

// A datagram end has no TLS look: it says so instead of running bare.
func TestLookTLSOverDatagramIsRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("tls look datagram test pre-shared key, long enough")
	cfg := rc3LookBaseConfig(psk, "tls")
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: &rc3RelayHandler{}})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	conn := udpListen(t)
	t.Cleanup(func() { _ = conn.Close() })
	if err := srv.ServePacketConn(ctx, conn); !errors.Is(err, errLookNeedsStream) {
		t.Fatalf("a UDP server with the TLS look: %v, want %v", err, errLookNeedsStream)
	}
	// A client set to the TLS look over the datagram transport must not run
	// bare: against a plain server it never gets a session.
	plainCfg := rc3LookBaseConfig(psk, "")
	plainSrv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: plainCfg, Handler: &rc3RelayHandler{}})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = plainSrv.Close() })
	plainConn := udpListen(t)
	t.Cleanup(func() { _ = plainConn.Close() })
	go func() { _ = plainSrv.ServePacketConn(ctx, plainConn) }()
	ccfg := rc3LookBaseConfig(psk, "tls")
	ccfg.LookName = "www.example.org"
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, plainConn.LocalAddr().String()),
		Transport: "udp",
		Config:    ccfg,
		Keepalive: time.Second,
		Handler:   noopClientHandler{},
	})
	if err == nil {
		cli.Start()
		wctx, wcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		err = cli.WaitReady(wctx)
		wcancel()
		_ = cli.Close()
	}
	if err == nil {
		t.Fatal("a datagram client with the TLS look ran bare")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a datagram client with the TLS look did not refuse: %v", err)
	}
}

// rc3FakeUDPSite answers every datagram of a first flight's size with four of
// 1000 bytes, as a site answers a ClientHello with a flight longer than it.
// It counts the datagrams that reached it. Ported from upstream look_test.go.
func rc3FakeUDPSite(t *testing.T) (*net.UDPAddr, *atomic.Int64) {
	t.Helper()
	c := udpListen(t)
	t.Cleanup(func() { _ = c.Close() })
	got := new(atomic.Int64)
	go func() {
		rbuf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(rbuf)
			if err != nil {
				return
			}
			got.Add(1)
			if n >= 1000 {
				for i := 0; i < 4; i++ {
					_, _ = c.WriteToUDP(bytes.Repeat([]byte{byte('A' + i)}, 1000), from)
				}
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr), got
}

// With a site to carry them to, a stranger's QUIC-shaped flight gets the
// site's answer -- and no more of it than three times what the stranger sent
// -- while a client of the server's own is served as ever, on the same port.
func TestLookQUICCarriesStrangersToTheSite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("quic look strangers test pre-shared key, long enough")
	site, reached := rc3FakeUDPSite(t)
	h := newRC3LookEchoHandler(ctx, t)
	scfg := rc3LookBaseConfig(psk, "quic")
	scfg.LookTarget = site.String()
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: scfg, Handler: h})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	ccfg := rc3LookBaseConfig(psk, "quic")
	ccfg.LookName = "www.example.org"
	cliH := &rc3RelayHandler{inbound: make(chan []byte, 16)}
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
		Transport: "udp",
		Config:    ccfg,
		Keepalive: time.Second,
		Handler:   cliH,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()
	rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
	defer rcancel()
	if err := cli.WaitReady(rctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
	echo := func(what string) bool {
		t.Helper()
		pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", bytes.Repeat([]byte(what), 40))
		for try := 0; try < 5; try++ {
			if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
				return false
			}
			select {
			case got := <-cliH.inbound:
				if bytes.Equal(got, pkt) {
					return true
				}
			case <-time.After(400 * time.Millisecond):
			}
		}
		return false
	}
	if !echo("the server's own client") {
		t.Fatal("no echo")
	}
	// The client's handshake ended with the packets a QUIC client sends on
	// having its server's flight. They are the server's own client's, and none
	// of them is the site's business.
	time.Sleep(150 * time.Millisecond)
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d datagrams of the server's own client went to the site", n)
	}

	// A stranger: a browser-shaped flight under a PSK the server does not hold.
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewPCG(4, 4))
	_, flight, err := mimic.StartHandshake(tmpl, DerivePSK("a stranger's PSK, long enough"), "www.example.org", mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	sent := 0
	for _, d := range flight {
		if _, err := stranger.Write(d); err != nil {
			t.Fatal(err)
		}
		sent += len(d)
	}
	// The site answers each of the two datagrams with 4000 bytes: 8000 for 2500
	// sent. Seven datagrams fit under three times 2500; the eighth waits.
	got, letters := 0, ""
	rbuf := make([]byte, 2048)
	_ = stranger.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	for {
		n, err := stranger.Read(rbuf)
		if err != nil {
			break
		}
		got += n
		letters += string(rbuf[0])
	}
	if got != 7000 || got > 3*sent {
		t.Fatalf("the stranger got %d bytes (%q) for %d sent; want 7000, the site's answer up to three times what it sent", got, letters, sent)
	}
	if strings.Trim(letters, "ABCD") != "" {
		t.Fatalf("what the stranger got is not the site's: %q", letters)
	}
	// The stranger's later datagrams go to the site too, whatever they are, and
	// make room for what waited.
	if _, err := stranger.Write(append([]byte{0x41}, make([]byte, 399)...)); err != nil {
		t.Fatal(err)
	}
	_ = stranger.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	if n, err := stranger.Read(rbuf); err != nil || n != 1000 {
		t.Fatalf("after 400 more bytes from the stranger: %d bytes, %v; want the datagram that waited", n, err)
	}
	// And the server's own client is none the worse.
	if !echo("still served") {
		t.Fatal("the server's own client stopped being served")
	}
}

// The look's configuration: its clashes, its name rules and what it takes from
// each end's datagram. Ported from upstream look_test.go TestQUICLookConfig.
func TestLookQUICConfig(t *testing.T) {
	baseLook := func() Config {
		return Config{
			PSK:      DerivePSKCached("quic look config test pre-shared key, long enough"),
			Win:      Window{Lo: 312, Hi: 532},
			MaxWire:  1452,
			Policy:   PolicyAuto,
			Idle:     30 * time.Second,
			Look:     "quic",
			LookName: "www.example.org",
			Logger:   logger.NOP(),
		}
	}
	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"the look and the obfuscation": {func(c *Config) { c.Obfs = true }, "takes the obfuscation's place"},
		"a look that is not one":       {func(c *Config) { c.Look = "http" }, "invalid look"},
		"a name without the look":      {func(c *Config) { c.Look = "" }, "without the look"},
	} {
		cfg := baseLook()
		tc.change(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want an error containing %q", name, err, tc.want)
		}
	}
	for _, transport := range []string{"faketcp", "auto"} {
		cfg := baseLook()
		cfg.Transport = transport
		if err := cfg.Validate(); err != nil {
			t.Errorf("the look with the %s transport: %v", transport, err)
		}
	}
	if err := baseLook().Validate(); err != nil {
		t.Fatalf("the look's own configuration: %v", err)
	}
	// A client needs the name to ask for; a server does not.
	cfg := baseLook()
	cfg.LookName = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a server's configuration, without a name: %v", err)
	}
	_, err := NewClient(ClientOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, "127.0.0.1:9"),
		Transport: "udp",
		Config:    cfg,
		Handler:   noopClientHandler{},
	})
	if err == nil || !strings.Contains(err.Error(), "server name") {
		t.Fatalf("a client without a name to ask for: %v", err)
	}
	// The look's bytes are in the size budget where the obfuscation's seventeen
	// were, and each end counts its own: a client's packets carry a connection ID
	// and a server's none.
	if c, s := baseLook().wireOverhead(false), baseLook().wireOverhead(true); c != 9 || s != 1 {
		t.Fatalf("the look takes %d bytes of a client's datagram and %d of a server's, want 9 and 1", c, s)
	}
	plain := baseLook()
	plain.Look, plain.LookName, plain.Obfs = "", "", true
	if c, s := plain.wireOverhead(false), plain.wireOverhead(true); c != 17 || s != 17 {
		t.Fatalf("the obfuscation takes %d and %d bytes, want 17 at both ends", c, s)
	}
}
