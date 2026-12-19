package tsubasa

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// captureServerHandler hands every decoded inbound packet to the test.
type captureServerHandler struct {
	noopServerHandler
	got chan []byte
}

func (h *captureServerHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, pb := range packetBuffers {
		b := append([]byte(nil), pb.Bytes()...)
		select {
		case h.got <- b:
		default:
		}
	}
	buf.ReleaseMulti(packetBuffers)
	return nil
}

// makeTestIPv4UDPPacket builds a minimal well-formed IPv4/UDP packet.
func makeTestIPv4UDPPacket(src, dst string, payload []byte) []byte {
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

// Junk for a record of any size is whole messages in the stream's framing, to
// the byte: a reader takes them one by one and is left with nothing over.
func TestServerStreamJunkIsWholeMessages(t *testing.T) {
	if streamJunk(0) != nil || streamJunk(1) != nil {
		t.Fatal("junk for a record no message fits")
	}
	for n := 2; n <= 6000; n++ {
		b := streamJunk(n)
		if len(b) != n {
			t.Fatalf("junk for %d bytes is %d", n, len(b))
		}
		for at := 0; at < n; {
			if n-at < 2 {
				t.Fatalf("junk for %d bytes ends with %d bytes that are no message", n, n-at)
			}
			m := int(b[at])<<8 | int(b[at+1])
			if m > maxDatagram || at+2+m > n {
				t.Fatalf("junk for %d bytes: a message of %d at %d", n, m, at)
			}
			at += 2 + m
		}
	}
}

// A server under the QUIC look answers nothing that is not a handshake of this
// build under one of its keys: no error, no reply.
func TestServerQUICLookAnswersNothingToStrangers(t *testing.T) {
	psk := DerivePSKCached("quic look strangers test pre-shared key, long enough")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := NewServer(ServerOptions{
		Context: ctx,
		Logger:  logger.NOP(),
		Config:  Config{PSK: psk, Look: "quic", Streams: true, Logger: logger.NOP()},
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()
	server := srvConn.LocalAddr().(*net.UDPAddr)

	probe, err := net.DialUDP("udp", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	for _, n := range []int{1, 20, 200, 1200, 1250, 1400} {
		for _, first := range []byte{0x00, 0x41, 0xc3, 0xe3, 0xff} {
			d := make([]byte, n)
			for i := range d {
				d[i] = byte(i*7 + n)
			}
			d[0] = first
			if _, err := probe.Write(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = probe.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := probe.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("the server answered a datagram of no form with %d bytes", n)
	}
}

// A handshake under the QUIC look makes a session, and a data packet of it
// reaches the handler; the packet's inner source is bound to that session.
func TestServerQUICLookHandshakeDeliversData(t *testing.T) {
	psk := DerivePSKCached("quic look handshake test pre-shared key, long enough")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := &captureServerHandler{got: make(chan []byte, 4)}
	srv, err := NewServer(ServerOptions{
		Context: ctx,
		Logger:  logger.NOP(),
		Config:  Config{PSK: psk, Look: "quic", Streams: true, Logger: logger.NOP()},
		Handler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()

	clientConn, err := net.Dial("udp", srvConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	ccfg := Config{PSK: psk, Look: "quic", LookName: "www.example.org"}
	sess, _, err := handshakeQUIC(clientConn.(*net.UDPConn), ccfg)
	if err != nil {
		t.Fatalf("client look handshake: %v", err)
	}
	if !sess.Upgraded() {
		t.Fatal("session is not secured")
	}
	l, err := ccfg.linkConfig().newLink(sess, false)
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "server session", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		_, ok := srv.sessions[l.ID()]
		return ok
	})
	pkt := makeTestIPv4UDPPacket("10.0.0.1", "10.0.0.2", []byte("hello under the look"))
	wires, err := l.Encode(pkt)
	if err != nil {
		t.Fatal(err)
	}
	shaper := mimic.NewDataShaper(psk, true)
	for _, w := range wires {
		if _, err := clientConn.Write(shaper.Wrap(w)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-handler.got:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("handler got %d bytes, want %d", len(got), len(pkt))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet under the look did not reach the handler")
	}
	if !srv.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("inner source was not bound to the session")
	}
}

// A stream connection under the TLS look opens with the look's handshake, and
// a data packet of the session reaches the handler.
func TestServerLookTLSStreamHandshake(t *testing.T) {
	psk := DerivePSKCached("tls look stream test pre-shared key, long enough")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := &captureServerHandler{got: make(chan []byte, 4)}
	srv, err := NewServer(ServerOptions{
		Context: ctx,
		Logger:  logger.NOP(),
		Config:  Config{PSK: psk, Look: "tls", Streams: true, Logger: logger.NOP()},
		Handler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeStreamConn(ctx, c)
		}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		t.Fatal(err)
	}
	tc, sess, err := mimic.TLSClientHandshake(raw, tmpl, psk, "www.example.org")
	if err != nil {
		t.Fatalf("client TLS look handshake: %v", err)
	}
	if !sess.Upgraded() {
		t.Fatal("session is not secured")
	}
	sc := NewStreamConn(tc, maxDatagram)
	defer sc.Close()
	ccfg := Config{PSK: psk, Look: "tls", Streams: true}
	l, err := ccfg.linkConfig().newLink(sess, false)
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "server stream connection", func() bool {
		srv.tcpMu.Lock()
		defer srv.tcpMu.Unlock()
		return len(srv.tcpConns) == 1
	})
	pkt := makeTestIPv4UDPPacket("10.0.0.3", "10.0.0.4", []byte("hello over the tls look"))
	wires, err := l.Encode(pkt)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := sc.WriteMsg(w); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-handler.got:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("handler got %d bytes, want %d", len(got), len(pkt))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet under the TLS look did not reach the handler")
	}
}

// The TLS look is for the stream transport and for fake-TCP: a datagram server
// asked for it refuses to run.
func TestServerLookTLSRejectsDatagramWires(t *testing.T) {
	psk := DerivePSKCached("tls look datagram refusal pre-shared key, long enough")
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  Config{PSK: psk, Look: "tls", Logger: logger.NOP()},
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	if err := srv.ServePacketConn(context.Background(), srvConn); !errors.Is(err, errLookNeedsStream) {
		t.Fatalf("ServePacketConn under the TLS look returned %v, want errLookNeedsStream", err)
	}
}

// Serving a packet connection returns when its context is cancelled, and closes
// no listener it was given.
func TestServerServePacketConnReturnsOnCancel(t *testing.T) {
	psk := DerivePSKCached("serve packet conn cancel pre-shared key, long enough")
	srv, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Config:  Config{PSK: psk, Logger: logger.NOP()},
		Handler: noopServerHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServePacketConn(ctx, srvConn) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServePacketConn returned %v on cancel", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServePacketConn did not return after cancel")
	}
	// The listener it was given is still open.
	if _, err := srvConn.WriteTo([]byte{0}, srvConn.LocalAddr()); err != nil {
		t.Fatalf("ServePacketConn closed its listener: %v", err)
	}
}
