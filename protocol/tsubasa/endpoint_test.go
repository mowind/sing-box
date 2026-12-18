package tsubasa

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func newTestRStreamPair(t *testing.T) (cli, srv *rstream.Conn) {
	t.Helper()
	var mu sync.Mutex
	var cRef, sRef *rstream.Conn
	sendTo := func(target **rstream.Conn) func([]byte) error {
		return func(p []byte) error {
			cp := append([]byte(nil), p...)
			go func() {
				mu.Lock()
				tConn := *target
				mu.Unlock()
				if tConn != nil {
					tConn.Receive(cp)
				}
			}()
			return nil
		}
	}
	cli = rstream.New(rstream.Config{
		Client:     true,
		Send:       sendTo(&sRef),
		MaxPacket:  func() int { return 1200 },
		InitialRTT: 10 * time.Millisecond,
	})
	srv = rstream.New(rstream.Config{
		Client:     false,
		Send:       sendTo(&cRef),
		MaxPacket:  func() int { return 1200 },
		InitialRTT: 10 * time.Millisecond,
	})
	mu.Lock()
	cRef = cli
	sRef = srv
	mu.Unlock()
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
		cli.Wait()
		srv.Wait()
	})
	return cli, srv
}

func TestDatagramWrappersDropOversized(t *testing.T) {
	cli, srv := newTestRStreamPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. datagramConn & serverDatagramPacketConn
	srvDone := make(chan error, 1)
	go func() {
		st, err := srv.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer st.Close()
		spc := newServerDatagramPacketConn(st, M.ParseSocksaddrHostPort("8.8.8.8", 53))
		// Oversized packet via WritePacket must be dropped without error.
		oversized := buf.NewSize(4096)
		_, _ = oversized.Write(make([]byte, 4096))
		if err := spc.WritePacket(oversized, M.Socksaddr{}); err != nil {
			srvDone <- err
			return
		}
		rx := buf.NewSize(2048)
		defer rx.Release()
		if _, err := spc.ReadPacket(rx); err != nil {
			srvDone <- err
			return
		}
		reply := buf.NewSize(64)
		_, _ = reply.Write(append([]byte("ok:"), rx.Bytes()...))
		srvDone <- spc.WritePacket(reply, M.Socksaddr{})
	}()

	st, err := cli.Open("udp:8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	dc := newDatagramConn(st, M.ParseSocksaddrHostPort("8.8.8.8", 53))
	defer dc.Close()

	// Oversized packet via datagramConn.Write must not fail.
	if n, err := dc.Write(make([]byte, 4096)); err != nil || n != 4096 {
		t.Fatalf("datagramConn oversized Write got (%d, %v)", n, err)
	}
	if _, err := dc.Write([]byte("ping")); err != nil {
		t.Fatalf("datagramConn normal Write failed: %v", err)
	}
	resp := make([]byte, 64)
	n, err := dc.Read(resp)
	if err != nil || string(resp[:n]) != "ok:ping" {
		t.Fatalf("datagramConn Read got (%q, %v)", string(resp[:n]), err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server datagram error: %v", err)
	}

	// 2. datagramPacketConn
	srvDone2 := make(chan error, 1)
	go func() {
		st2, err := srv.Accept(ctx)
		if err != nil {
			srvDone2 <- err
			return
		}
		defer st2.Close()
		d, err := st2.ReadDatagram()
		if err != nil {
			srvDone2 <- err
			return
		}
		srvDone2 <- st2.SendDatagram(append([]byte("echo:"), d...))
	}()

	pc := newDatagramPacketConn(func(addr string) (*rstream.Stream, error) {
		return cli.Open("udp:" + addr)
	})
	defer pc.Close()

	target := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
	if n, err := pc.WriteTo(make([]byte, 4096), target); err != nil || n != 4096 {
		t.Fatalf("datagramPacketConn oversized WriteTo got (%d, %v)", n, err)
	}
	if _, err := pc.WriteTo([]byte("hello"), target); err != nil {
		t.Fatalf("datagramPacketConn normal WriteTo failed: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = pc.ReadFrom(resp)
	if err != nil || string(resp[:n]) != "echo:hello" {
		t.Fatalf("datagramPacketConn ReadFrom got (%q, %v)", string(resp[:n]), err)
	}
	if err := <-srvDone2; err != nil {
		t.Fatalf("server datagram 2 error: %v", err)
	}
}

func TestTunnelDNSQueryOptionsAndAddressFamily(t *testing.T) {
	v4Only := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")}
	v6Only := []netip.Prefix{netip.MustParsePrefix("fd00::2/64")}
	dual := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24"), netip.MustParsePrefix("fd00::2/64")}

	if got := tunnelDNSQueryOptions(v4Only).Strategy; got != C.DomainStrategyIPv4Only {
		t.Fatalf("v4Only strategy got %v, want %v", got, C.DomainStrategyIPv4Only)
	}
	if got := tunnelDNSQueryOptions(v6Only).Strategy; got != C.DomainStrategyIPv6Only {
		t.Fatalf("v6Only strategy got %v, want %v", got, C.DomainStrategyIPv6Only)
	}
	if got := tunnelDNSQueryOptions(dual).Strategy; got != C.DomainStrategyAsIS {
		t.Fatalf("dual strategy got %v, want %v", got, C.DomainStrategyAsIS)
	}

	v4Addr := netip.MustParseAddr("1.1.1.1")
	v6Addr := netip.MustParseAddr("2606:4700:4700::1111")
	v4Mapped := netip.MustParseAddr("::ffff:1.1.1.1")

	if !supportsAddressFamily(v4Only, v4Addr) || !supportsAddressFamily(v4Only, v4Mapped) {
		t.Fatal("v4Only should accept IPv4 and IPv4-mapped IPv6")
	}
	if supportsAddressFamily(v4Only, v6Addr) {
		t.Fatal("v4Only should reject IPv6")
	}
	if !supportsAddressFamily(v6Only, v6Addr) || supportsAddressFamily(v6Only, v4Addr) || supportsAddressFamily(v6Only, v4Mapped) {
		t.Fatal("v6Only family check mismatch")
	}
	if !supportsAddressFamily(dual, v4Addr) || !supportsAddressFamily(dual, v6Addr) {
		t.Fatal("dual stack should accept both IPv4 and IPv6")
	}
	if supportsAddressFamily(dual, netip.Addr{}) {
		t.Fatal("invalid addr should be rejected")
	}
}

func TestResolvePSK(t *testing.T) {
	pwKey, err := resolvePSK("endpoint-resolve-test", "")
	if err != nil {
		t.Fatalf("resolvePSK password failed: %v", err)
	}
	pskKey, err := resolvePSK("", tsubasa.FormatPSK(pwKey))
	if err != nil {
		t.Fatalf("resolvePSK psk failed: %v", err)
	}
	if !bytes.Equal(pwKey, pskKey) {
		t.Fatal("password and formatted PSK resolved to different keys")
	}
	if _, err := resolvePSK("a", tsubasa.FormatPSK(pwKey)); err == nil {
		t.Fatal("expected error when both password and psk are set")
	}
	empty, err := resolvePSK("", "")
	if err != nil || empty != nil {
		t.Fatalf("expected (nil, nil) for empty credentials, got (%v, %v)", empty, err)
	}
}

func TestStreamResetReceived(t *testing.T) {
	cli, srv := newTestRStreamPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resetDone := make(chan struct{})
	go func() {
		defer close(resetDone)
		st, err := srv.Accept(ctx)
		if err != nil {
			return
		}
		st.Reset(3)
	}()

	st, err := cli.Open("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	buf := make([]byte, 16)
	_, err = st.Read(buf)
	if err == nil {
		t.Fatal("expected reset error on Read")
	}
	<-resetDone
	if !st.ResetReceived() {
		t.Fatal("expected ResetReceived() == true after peer Reset")
	}
}
