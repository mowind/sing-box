package tsubasa

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/faketcp"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const fakeTCPWireOverhead = 12

func calibratedMaxWire(calMaxW int, calFakeTCP, curFakeTCP bool) int {
	w := calMaxW
	if calFakeTCP {
		w += fakeTCPWireOverhead
	}
	if curFakeTCP {
		w -= fakeTCPWireOverhead
	}
	return w
}

func fakeTCPRandU32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint32(b[:])
}

func fakeTCPEphemeralPort() uint16 {
	return 0x8000 | uint16(fakeTCPRandU32()&0x7fff)
}

type fakeTCPNetConn struct {
	wc     faketcp.WireConn
	local  net.Addr
	remote net.Addr
}

func (c *fakeTCPNetConn) Read(b []byte) (int, error)         { return c.wc.Read(b) }
func (c *fakeTCPNetConn) Write(b []byte) (int, error)        { return c.wc.Write(b) }
func (c *fakeTCPNetConn) Close() error                       { return c.wc.Close() }
func (c *fakeTCPNetConn) LocalAddr() net.Addr                { return c.local }
func (c *fakeTCPNetConn) RemoteAddr() net.Addr               { return c.remote }
func (c *fakeTCPNetConn) SetReadDeadline(t time.Time) error  { return c.wc.SetReadDeadline(t) }
func (c *fakeTCPNetConn) SetWriteDeadline(_ time.Time) error { return nil }
func (c *fakeTCPNetConn) SetDeadline(t time.Time) error      { return c.wc.SetReadDeadline(t) }

type fakeTCPMarker interface {
	isFakeTCPPacketConn() bool
}

type fakeTCPPacketConn struct {
	l     faketcp.WirePacketConn
	local *net.UDPAddr
}

func (f *fakeTCPPacketConn) isFakeTCPPacketConn() bool { return true }

func (f *fakeTCPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := f.l.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	return n, &net.UDPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port())}, nil
}

func (f *fakeTCPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return 0, err
		}
		return f.l.WriteTo(p, ap)
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return 0, fmt.Errorf("faketcp: invalid peer ip %v", ua.IP)
	}
	return f.l.WriteTo(p, netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)))
}

func (f *fakeTCPPacketConn) Close() error                       { return f.l.Close() }
func (f *fakeTCPPacketConn) LocalAddr() net.Addr                { return f.local }
func (f *fakeTCPPacketConn) SetDeadline(t time.Time) error      { return f.l.SetReadDeadline(t) }
func (f *fakeTCPPacketConn) SetReadDeadline(t time.Time) error  { return f.l.SetReadDeadline(t) }
func (f *fakeTCPPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func ListenFakeTCP(addr netip.AddrPort) (net.PacketConn, error) {
	ip := addr.Addr().Unmap()
	if !ip.Is4() {
		return nil, fmt.Errorf("faketcp: listen addr %s must be IPv4", addr)
	}
	if addr.Port() == 0 {
		return nil, fmt.Errorf("faketcp: listen port 0 is not supported")
	}
	l, err := faketcp.Listen(addr.Port(), fakeTCPRandU32())
	if err != nil {
		return nil, err
	}
	return &fakeTCPPacketConn{
		l:     l,
		local: &net.UDPAddr{IP: ip.AsSlice(), Port: int(addr.Port())},
	}, nil
}

func dialFakeTCP(ctx context.Context, d N.Dialer, server M.Socksaddr, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = handshakeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probe, err := d.DialContext(probeCtx, "udp4", server)
	if err != nil {
		return nil, fmt.Errorf("faketcp: route to %s: %w", server, err)
	}
	localUA, okL := probe.LocalAddr().(*net.UDPAddr)
	remoteUA, okR := probe.RemoteAddr().(*net.UDPAddr)
	_ = probe.Close()
	if !okL || !okR {
		return nil, fmt.Errorf("faketcp: unexpected address types for %s", server)
	}
	lip, ok := netip.AddrFromSlice(localUA.IP)
	if !ok {
		return nil, fmt.Errorf("faketcp: invalid local ip %v", localUA.IP)
	}
	rip, ok := netip.AddrFromSlice(remoteUA.IP)
	if !ok {
		return nil, fmt.Errorf("faketcp: invalid remote ip %v", remoteUA.IP)
	}
	lip = lip.Unmap()
	rip = rip.Unmap()
	if !lip.Is4() || !rip.Is4() {
		return nil, fmt.Errorf("faketcp: IPv4 only (%s -> %s)", lip, rip)
	}
	localPort := fakeTCPEphemeralPort()
	remoteAP := netip.AddrPortFrom(rip, uint16(remoteUA.Port))
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	wc, err := faketcp.Dial(lip, localPort, remoteAP, fakeTCPRandU32(), timeout)
	if err != nil {
		return nil, err
	}
	return &fakeTCPNetConn{
		wc:     wc,
		local:  &net.UDPAddr{IP: lip.AsSlice(), Port: int(localPort)},
		remote: &net.UDPAddr{IP: rip.AsSlice(), Port: int(remoteAP.Port())},
	}, nil
}
