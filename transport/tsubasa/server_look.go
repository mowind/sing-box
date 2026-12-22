package tsubasa

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
)

const (
	lookSiteWait    = 700 * time.Millisecond
	lookSiteRecheck = 6 * time.Hour
	lookSiteAsks    = 4
	lookSpliceDial  = 10 * time.Second
	lookSpliceIdle  = 60 * time.Second
	lookSpliceMax   = 256
)

// serverLook is a server's side of the QUIC look: the front that gathers and
// answers handshake flights, and the relay that carries the flights of
// strangers to the real site, if there is one.
type serverLook struct {
	acc   *mimic.Acceptor
	probe *mimic.ProbeRelay // nil: what is not ours gets no answer
}

func unmappedAddr(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// startLook sets the look up on a server about to run. It resolves the site's
// name once: a relay sends nowhere else.
func (s *Server) startLook(ctx context.Context) error {
	lk := &serverLook{acc: mimic.NewAcceptor(s.keys.look, nil)}
	lk.acc.Refuse = func(key int) bool { return s.keys.list()[key].refuse != "" }
	if s.cfg.LookTarget != "" {
		ua, err := net.ResolveUDPAddr("udp", s.cfg.LookTarget)
		if err != nil {
			return fmt.Errorf("tsubasa: the look's target %q: %w", s.cfg.LookTarget, err)
		}
		target := unmappedAddr(ua.AddrPort())
		probe, err := mimic.NewProbeRelay(mimic.ProbeRelayConfig{
			Target: target,
			Send: func(to netip.AddrPort, b []byte) error {
				wire := s.controlWire()
				if wire == nil {
					return net.ErrClosed
				}
				_, err := wire.WriteToUDP(b, net.UDPAddrFromAddrPort(to))
				return err
			},
		})
		if err != nil {
			return err
		}
		lk.probe = probe
		go probe.Run(ctx)
		go func() {
			<-ctx.Done()
			probe.Close()
		}()
		s.logf("server: flights that are not handshakes of this build are carried to %v (%s)", target, s.cfg.LookTarget)
		// Asked at the address strangers are carried to: a name may stand for
		// several hosts that answer differently, and the server's answers should
		// be those of the one a stranger meets.
		go s.watchSiteQUIC(ctx, target.String())
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				lk.acc.Sweep()
			}
		}
	}()
	s.look = lk
	return nil
}

func (s *Server) controlWire() packetWire {
	if sink := s.udpSink.Load(); sink != nil {
		return sink.wire
	}
	return nil
}

// lookLong takes a datagram that begins with a long header: part of a
// handshake flight, or something from a stranger.
func (s *Server) lookLong(ctx context.Context, pkt []byte, addr net.Addr, sink *serverUDPSink) {
	from := addrPortOf(addr)
	o := s.look.acc.Offer(from, pkt)
	switch o.Verdict {
	case mimic.FlightRefused:
		s.keys.noteRefused(s.logger, s.keys.list()[o.Key], addr)
	case mimic.FlightAnswered:
		key := s.keys.list()[o.Key]
		if o.Path != nil {
			// The handshake a further path of a session opens with. Nothing comes
			// of it here: the path is the session's when a packet of the session
			// authenticates from this address, as on any wire.
			s.noteKey(from, o.Key)
			_ = s.sendRaw(sink, o.Out, addr)
			return
		}
		if o.Session == nil {
			// It authenticated and cannot be served: the answer says why.
			if n, due := s.keys.failed.count(time.Now()); due {
				s.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, o.Err)
			}
			_ = s.sendRaw(sink, o.Out, addr)
			return
		}
		s.noteKey(from, o.Key)
		s.adopt(ctx, o.Session, key, addr, sink, func(*serverSession) error { return s.sendRaw(sink, o.Out, addr) })
	case mimic.FlightRepeat:
		_ = s.sendRaw(sink, o.Out, addr)
	case mimic.FlightNotOurs:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.logf("%d flight(s) were not handshakes of this build, the latest from %v: %v", n, addr, o.Err)
		}
		s.look.toSite(from, o.Held...)
	case mimic.FlightNotInitial:
		// Some other long-header packet. From an address already talking to the
		// site it is part of that; from anyone else, the first datagram of a
		// connection is at least 1200 bytes, and less is nobody's.
		if s.look.isProber(from) || len(pkt) >= 1200 {
			s.look.toSite(from, pkt)
		}
	}
}

// lookStray takes a datagram that is no long-header packet and no data packet of
// a session here: if its sender is talking to the site, it goes there.
func (s *Server) lookStray(pkt []byte, addr net.Addr, sink *serverUDPSink) {
	if from := addrPortOf(addr); s.look.isProber(from) {
		s.look.toSite(from, pkt)
	}
}

func (lk *serverLook) isProber(from netip.AddrPort) bool {
	return lk.probe != nil && lk.probe.Has(from)
}

func (lk *serverLook) toSite(from netip.AddrPort, ds ...[]byte) {
	if lk.probe == nil {
		return
	}
	for _, d := range ds {
		if lk.probe.Forward(from, d) != nil {
			return
		}
	}
}

// sendRaw sends datagrams as they are: a handshake flight is not a session's
// packet, and nothing wraps it.
func (s *Server) sendRaw(sink *serverUDPSink, ds [][]byte, addr net.Addr) error {
	if sink == nil {
		sink = s.udpSink.Load()
	}
	if sink == nil {
		return net.ErrClosed
	}
	ua := asUDPAddr(addr)
	if ua == nil {
		return errors.New("tsubasa: peer address is not UDP")
	}
	for _, d := range ds {
		if _, err := sink.wire.WriteToUDP(d, ua); err != nil {
			return err
		}
	}
	return nil
}

// noteKey remembers which key an address last authenticated under, so that its
// packets are tried under that one first.
func (s *Server) noteKey(from netip.AddrPort, key int) {
	if len(s.keys.list()) < 2 {
		return
	}
	s.mu.Lock()
	s.hints[from] = key
	s.mu.Unlock()
}

// watchSiteQUIC asks the look's site, now and from time to time, what its first
// QUIC flight is, has the server's own answers follow it, and says so; and warns
// about a site the server cannot stand for.
func (s *Server) watchSiteQUIC(ctx context.Context, addr string) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.logf("server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		var sites []mimic.SiteQUIC
		var st mimic.SiteQUIC
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSiteQUIC(ctx, addr, host); err != nil || !st.Hybrid || st.Retry || st.ConnID < 8 {
				break
			}
			sites = append(sites, st)
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("server: the look's site %s did not answer a QUIC handshake (%v): whoever probes this server over UDP finds no site there. Choose a site that serves HTTP/3", s.cfg.LookTarget, err)
		case st.Retry:
			now = fmt.Sprintf("server: the look's site %s asks a client to come again with a token before it answers, which this server never does. Choose another site", s.cfg.LookTarget)
		case !st.Hybrid && st.Group == 0:
			now = fmt.Sprintf("server: the look's site %s acknowledged a QUIC handshake and did not go on with it: it does not serve HTTP/3 for that name. Choose a site that does", s.cfg.LookTarget)
		case !st.Hybrid:
			now = fmt.Sprintf("server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's. Choose a site that does", s.cfg.LookTarget, st.Group)
		case st.ConnID < 8:
			now = fmt.Sprintf("server: the look's site %s uses connection IDs of %d bytes; with fewer than 8 a stranger's address cannot be told for real, and a download through this server stops after its first kilobytes. Choose another site", s.cfg.LookTarget, st.ConnID)
		case !s.keys.look.SetQUICFlights(sites):
			now = fmt.Sprintf("server: the look's site %s answers QUIC, in a first flight this server cannot follow; its answers keep a shape of their own", s.cfg.LookTarget)
		default:
			first := sites[0].FirstFlight()
			sizes := make([]int, 0, len(first))
			for _, d := range first {
				sizes = append(sizes, d.Size)
			}
			now = fmt.Sprintf("server: the look's site %s answers a QUIC handshake with datagrams of %v bytes; this server's answers follow that", s.cfg.LookTarget, sizes)
		}
		if now != last {
			s.logf("%s", now)
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

func (s *Server) askSiteQUIC(ctx context.Context, addr, host string) (mimic.SiteQUIC, error) {
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return mimic.SiteQUIC{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "udp", addr)
	if err != nil {
		return mimic.SiteQUIC{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteQUIC(conn, tmpl, host, lookSiteWait)
}

// startSegLook sets up the look on a server whose wire is segments.
func (s *Server) startSegLook(ctx context.Context) {
	s.segLook = mimic.NewSegAcceptor(s.keys.look, nil)
	s.segLook.Refuse = func(key int) bool { return s.keys.list()[key].refuse != "" }
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.segLook.Sweep()
			}
		}
	}()
}

// lookSegment takes a segment that is no data packet of a session here: part
// of a hello, perhaps. A stranger's gets no answer: under TCP headers there is
// no TCP to carry it to a site with.
func (s *Server) lookSegment(ctx context.Context, pkt []byte, addr net.Addr, sink *serverUDPSink) {
	from := addrPortOf(addr)
	o := s.segLook.Offer(from, pkt)
	switch o.Verdict {
	case mimic.SegRefused:
		s.keys.noteRefused(s.logger, s.keys.list()[o.Key], addr)
	case mimic.SegAnswered:
		key := s.keys.list()[o.Key]
		if o.Session == nil {
			if n, due := s.keys.failed.count(time.Now()); due {
				s.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, o.Err)
			}
			_ = s.sendRaw(sink, o.Out, addr)
			return
		}
		s.noteKey(from, o.Key)
		s.adopt(ctx, o.Session, key, addr, sink, func(*serverSession) error { return s.sendRaw(sink, o.Out, addr) })
	case mimic.SegRepeat:
		_ = s.sendRaw(sink, o.Out, addr)
	}
}

// acceptLook answers a stream connection that opens with a handshake of the
// look under one of the server's keys. ok is false for any other: it has then
// been carried to the real site until it ended, if the server has one, or left
// unanswered.
func (s *Server) acceptLook(conn net.Conn) (tc *mimic.TLSConn, sess *Session, key *serverKey, ok bool) {
	tc, sess, k, seen, err := s.keys.look.AcceptTLS(conn, func(key int) bool { return s.keys.list()[key].refuse != "" }, streamJunk)
	switch {
	case err == nil:
		return tc, sess, s.keys.list()[k], true
	case errors.Is(err, mimic.ErrRefusedKey):
		s.keys.noteRefused(s.logger, s.keys.list()[k], conn.RemoteAddr())
	case errors.Is(err, mimic.ErrNotOurs):
		if n, due := s.keys.failed.count(time.Now()); due {
			s.logf("%d connection(s) did not open with a handshake of this build, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
	default:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		return nil, nil, nil, false
	}
	s.toSiteTCP(conn, seen)
	return nil, nil, nil, false
}

// toSiteTCP carries a stranger's stream connection to the look's site, with what
// was read of it first, and returns when it has ended.
func (s *Server) toSiteTCP(conn net.Conn, seen []byte) {
	if s.cfg.LookTarget == "" {
		return
	}
	select {
	case s.splices <- struct{}{}:
		defer func() { <-s.splices }()
	default:
		return
	}
	site, err := net.DialTimeout("tcp", s.siteAddress(), lookSpliceDial)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	mimic.SpliceTCP(conn, seen, site, lookSpliceIdle)
}

// streamJunk is n bytes of stream that its reader discards: messages in the
// stream's framing whose contents are random, which open as no packet. It is
// what fills the records of a server's answer that come after its reply. nil
// for an n no message fits.
func streamJunk(n int) []byte {
	if n < 2 {
		return nil
	}
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		return nil
	}
	for at := 0; at < n; {
		m := min(n-at-2, 1200)
		if n-at-2-m == 1 {
			m--
		}
		out[at], out[at+1] = byte(m>>8), byte(m)
		at += 2 + m
	}
	return out
}

// watchSite asks the look's site, now and from time to time, what it answers a
// browser's hello, gives the server's own answers that shape, and says so; and
// warns about a site whose answer the server's cannot resemble.
func (s *Server) watchSite(ctx context.Context) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.logf("stream server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		var shapes []mimic.TLSFlight
		var st mimic.SiteTLS
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSite(ctx, host); err != nil || !st.Hybrid {
				break
			}
			shapes = append(shapes, mimic.TLSFlight{Suite: st.Suite, Records: st.Flight})
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("stream server: the look's site %s did not answer a hello: %v. A stranger's connection will find nothing there", s.cfg.LookTarget, err)
		case !st.Hybrid:
			now = fmt.Sprintf("stream server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's, which anyone comparing the two can see. Choose a site that does", s.cfg.LookTarget, st.Group)
		default:
			s.keys.look.SetTLSFlights(shapes)
			now = fmt.Sprintf("stream server: the look's site %s answers with cipher suite %#04x and records of about %v bytes; this server's answers take that shape", s.cfg.LookTarget, st.Suite, st.Flight)
		}
		if now != last {
			s.logf("%s", now)
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

func (s *Server) askSite(ctx context.Context, host string) (mimic.SiteTLS, error) {
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "tcp", s.siteAddress())
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteTLS(conn, tmpl, host, lookSiteWait)
}

// siteAddress is the look's site as an address: its name looked up once, so that
// the host whose answers the server takes the shape of is the host strangers
// are carried to. A name may stand for several that answer differently. Until
// the lookup succeeds it is the name.
func (s *Server) siteAddress() string {
	if a := s.siteAddr.Load(); a != nil {
		return *a
	}
	ua, err := net.ResolveTCPAddr("tcp", s.cfg.LookTarget)
	if err != nil {
		return s.cfg.LookTarget
	}
	addr := ua.String()
	s.siteAddr.Store(&addr)
	return addr
}
