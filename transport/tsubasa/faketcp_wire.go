package tsubasa

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/faketcp"
	"github.com/sagernet/sing-box/transport/tsubasa/sitestack"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// This file plugs the fake-TCP wire (transport/tsubasa/faketcp) into the
// UDP-style datagram path: a client dials it as a wireConn, a server adapts
// its per-peer listener to the packetWire the Server reads/writes.

// fakeTCPWireOverhead is how many more bytes fake-TCP's IP+TCP framing (40)
// costs over IP+UDP (28).
const fakeTCPWireOverhead = 12

// calibratedMaxWire adjusts a calibration result (measured on calFakeTCP's
// wire) for the wire the fresh session actually uses, so the datagram stays
// within the path MTU after a transport switch.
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

// fakeTCPRandU32 is the random source of fake-TCP sequence numbers and ports.
// It is a variable so that tests can make it fail.
var fakeTCPRandU32 = func() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("tsubasa: faketcp random bytes: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

// fakeTCPEphemeralPort picks a high source port for the client's fake-TCP flow.
func fakeTCPEphemeralPort() uint16 { return 0x8000 | uint16(fakeTCPRandU32()&0x7fff) }

func toAddrPort(a *net.UDPAddr) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))
}

func toUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port())}
}

// dialFakeTCPWire is a variable so that a test can give a wire of its own where
// raw sockets are not to be had. It uses the default dialer; the sing-box
// client dials through its own dialer (dialFakeTCPWireTo).
var dialFakeTCPWire = func(server *net.UDPAddr, timeout time.Duration, isn uint32) (wireConn, error) {
	probe, err := net.Dial("udp", server.String()) // no packet sent; just resolves the source IP
	if err != nil {
		return nil, fmt.Errorf("faketcp: route to %v: %w", server, err)
	}
	local := probe.LocalAddr().(*net.UDPAddr)
	_ = probe.Close()
	lip, ok := netip.AddrFromSlice(local.IP)
	if !ok {
		return nil, fmt.Errorf("faketcp: bad local ip %v", local.IP)
	}
	return faketcp.Dial(lip.Unmap(), fakeTCPEphemeralPort(), toAddrPort(server), isn, timeout)
}

// dialFakeTCPWireTo brings up a client fake-TCP wire to server through d,
// taking the source IP and port from the route to server; isn is from
// Config.synISN.
func dialFakeTCPWireTo(ctx context.Context, d N.Dialer, server M.Socksaddr, timeout time.Duration, isn uint32) (wireConn, error) {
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
	remoteAP := netip.AddrPortFrom(rip, uint16(remoteUA.Port))
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	wc, err := faketcp.Dial(lip, fakeTCPEphemeralPort(), remoteAP, isn, timeout)
	if err != nil {
		return nil, err
	}
	return &fakeTCPNetConn{
		wc:     wc,
		local:  &net.UDPAddr{IP: lip.AsSlice(), Port: int(localUA.Port)},
		remote: &net.UDPAddr{IP: rip.AsSlice(), Port: int(remoteAP.Port())},
	}, nil
}

// dialFakeTCP keeps the older sing-box helper signature, returning a net.Conn
// with a random ISN.
func dialFakeTCP(ctx context.Context, d N.Dialer, server M.Socksaddr, timeout time.Duration) (net.Conn, error) {
	wc, err := dialFakeTCPWireTo(ctx, d, server, timeout, fakeTCPRandU32())
	if err != nil {
		return nil, err
	}
	return wc.(net.Conn), nil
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

// faketcpServerConn adapts a faketcp.WirePacketConn (netip.AddrPort-addressed)
// to the packetWire the Server uses (*net.UDPAddr-addressed).
type faketcpServerConn struct {
	l           faketcp.WirePacketConn
	first, last int // the ports it listens on
}

// ports is the ports the listener takes flows on, as a server tells a client.
func (f *faketcpServerConn) ports() []uint16 {
	out := make([]uint16, 0, f.last-f.first+1)
	for p := f.first; p <= f.last; p++ {
		out = append(out, uint16(p))
	}
	return out
}

func (f *faketcpServerConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := f.l.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	return n, toUDPAddr(ap), nil
}

func (f *faketcpServerConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return f.l.WriteTo(b, toAddrPort(a))
}

func (f *faketcpServerConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *faketcpServerConn) LocalAddr() net.Addr               { return &net.UDPAddr{Port: f.first} }
func (f *faketcpServerConn) Close() error                      { return f.l.Close() }

// toSite hands a stranger's fake-TCP packets, under a look, to a stack made at
// the first of them that answers as the site would and carries the flow there
// (sitestack), its packets marked as a Linux server's (faketcp.LinuxLook).
func (s *Server) toSite(ft *faketcpServerConn) func([]byte) {
	return func(raw []byte) {
		s.siteMu.Lock()
		if s.site == nil && !s.siteDone {
			face := faketcp.NewLinuxLook()
			st, err := sitestack.New(s.cfg.LookTarget, func(p []byte) error { return ft.sendRaw(face.Out(p)) })
			if err != nil {
				s.siteDone = true // said once; strangers then find the port closed
				s.siteMu.Unlock()
				s.logf("server: strangers' fake-TCP flows cannot be carried to %s: %v", s.cfg.LookTarget, err)
				return
			}
			s.site = st
			s.logf("server: strangers' fake-TCP flows are carried to %s", s.cfg.LookTarget)
		}
		st := s.site
		s.siteMu.Unlock()
		if st != nil {
			st.Inject(raw)
		}
	}
}

// closeSite ends the strangers' stack, and stops another being made.
func (s *Server) closeSite() {
	s.siteMu.Lock()
	st := s.site
	s.site, s.siteDone = nil, true
	s.siteMu.Unlock()
	if st != nil {
		st.Close()
	}
}

// sendRaw puts a whole IPv4 packet on the listener's wire.
func (f *faketcpServerConn) sendRaw(pkt []byte) error {
	if a, ok := f.l.(admitter); ok {
		return a.SendRaw(pkt)
	}
	return faketcp.ErrUnsupported
}

// admitter is a fake-TCP listener that can be told whose SYNs it answers, and
// send what answers a stranger (faketcp.Listener on Linux).
type admitter interface {
	Admit(admit func(isn uint32, from netip.AddrPort) bool, stranger func(raw []byte))
	SendRaw(pkt []byte) error
}

// admit has the listener, where it can be told, answer as its own only the
// SYNs gate admits; the rest go to stranger.
func (f *faketcpServerConn) admit(gate *synGate, stranger func(raw []byte)) {
	if a, ok := f.l.(admitter); ok {
		a.Admit(func(isn uint32, from netip.AddrPort) bool { return gate.admit(isn, from, time.Now()) }, stranger)
	}
}

// ListenFakeTCP opens a fake-TCP server wire on addr (host:port, or
// host:first-last for a range of ports, as ListenPorts takes).
func ListenFakeTCP(addr string) (packetWire, error) {
	host, first, last, ranged, err := listenRange(normalizeListen(addr))
	if err != nil {
		return nil, fmt.Errorf("faketcp: %w", err)
	}
	if ranged {
		addr = net.JoinHostPort(host, strconv.Itoa(first))
	}
	ap, err := parseFakeTCPListenAddr(addr)
	if err != nil {
		return nil, err
	}
	if !ranged {
		first, last = int(ap.Port()), int(ap.Port())
	}
	l, err := faketcp.ListenPorts(uint16(first), uint16(last), fakeTCPRandU32())
	if err != nil {
		return nil, err
	}
	return &faketcpServerConn{l: l, first: first, last: last}, nil
}

func parseFakeTCPListenAddr(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(normalizeListen(addr))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: %w", addr, err)
	}
	if !ap.Addr().Is4() {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: IPv4 only", addr)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: port 0 is not supported", addr)
	}
	return ap, nil
}

// ListenWire opens the server wire for the given transport: a UDP socket
// ("" / "udp") or a fake-TCP listener ("faketcp").
func ListenWire(addr, transport string, reusePort bool) (packetWire, error) {
	if transport == "faketcp" {
		return ListenFakeTCP(addr)
	}
	return ListenPorts(addr, reusePort)
}

// normalizeListen turns a ":port" or "host:port" listen string into a parseable
// AddrPort (":443" -> "0.0.0.0:443").
func normalizeListen(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "0.0.0.0" + addr
	}
	return addr
}

// fakeTCPPacketConn adapts the fake-TCP listener to net.PacketConn for the
// compatibility ListenFakeTCPAddr entry point.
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

func (f *fakeTCPPacketConn) Close() error                      { return f.l.Close() }
func (f *fakeTCPPacketConn) LocalAddr() net.Addr               { return f.local }
func (f *fakeTCPPacketConn) SetDeadline(t time.Time) error     { return f.l.SetReadDeadline(t) }
func (f *fakeTCPPacketConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *fakeTCPPacketConn) SetWriteDeadline(_ time.Time) error {
	return nil
}

// ListenFakeTCPAddr opens a fake-TCP listener for the older net.PacketConn API.
func ListenFakeTCPAddr(addr netip.AddrPort) (net.PacketConn, error) {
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
	return &fakeTCPPacketConn{l: l, local: &net.UDPAddr{IP: ip.AsSlice(), Port: int(addr.Port())}}, nil
}
