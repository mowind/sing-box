package tsubasa

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/crypto"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	handshakeTimeout = 5 * time.Second
	handshakeRetry   = 250 * time.Millisecond
)

func countNil(errs []error) int {
	n := 0
	for _, err := range errs {
		if err == nil {
			n++
		}
	}
	return n
}

// handshakeOver runs the plain handshake over tun: the first handshake is sent
// straight away and sent again at handshakeRetry, doubling, until an answer is
// heard or handshakeTimeout passes.
func handshakeOver(ctx context.Context, tun wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	type attempt struct {
		init *crypto.Initiator
		sent time.Time
	}
	var tries []attempt
	now := time.Now()
	end := now.Add(handshakeTimeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(end) {
		end = deadline
	}
	wait := handshakeRetry
	buf := make([]byte, 2048)
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		init, err := cfg.newInitiator()
		if err != nil {
			return nil, 0, err
		}
		hello, err := init.Hello()
		if err != nil {
			return nil, 0, err
		}
		now = time.Now()
		if _, err := tun.Write(hello); err != nil {
			return nil, 0, err
		}
		tries = append(tries, attempt{init: init, sent: now})
		next := now.Add(wait)
		wait *= 2
		if next.After(end) {
			next = end
		}
		for {
			if err := tun.SetReadDeadline(next); err != nil {
				return nil, 0, err
			}
			n, err := tun.Read(buf)
			if err != nil {
				if isTimeoutErr(err) && now.Before(end) {
					if cerr := ctx.Err(); cerr != nil {
						return nil, 0, cerr
					}
					break
				}
				if cerr := ctx.Err(); cerr != nil {
					return nil, 0, cerr
				}
				return nil, 0, err
			}
			for k := len(tries) - 1; k >= 0; k-- {
				sess, err := tries[k].init.Finish(buf[:n])
				if err == nil {
					return sess, time.Since(tries[k].sent), nil
				}
				var versionErr *crypto.VersionError
				if errors.As(err, &versionErr) {
					return nil, 0, err
				}
				if !errors.Is(err, crypto.ErrAuth) && !errors.Is(err, crypto.ErrShort) {
					return nil, 0, err
				}
			}
			now = time.Now()
			if !now.Before(end) {
				return nil, 0, errors.New("tsubasa: handshake timeout")
			}
		}
		now = time.Now()
		if !now.Before(end) {
			return nil, 0, errors.New("tsubasa: handshake timeout")
		}
	}
}

// dialWire opens the raw wire to server for cfg: the carried channel, the
// FakeTCP connection or a UDP socket.
func dialWire(ctx context.Context, d N.Dialer, server M.Socksaddr, cfg Config, timeout time.Duration) (wireConn, error) {
	if cfg.carry != nil {
		cc, err := cfg.carry.dial()
		if err != nil {
			return nil, err
		}
		return cc, nil
	}
	if d == nil {
		d = &N.DefaultDialer{}
	}
	if cfg.Transport == "faketcp" {
		return dialFakeTCPWireTo(ctx, d, server, timeout, cfg.synISN(time.Now()))
	}
	conn, err := d.DialContext(ctx, N.NetworkUDP, server)
	if err != nil {
		return nil, err
	}
	if rcvBuf := setUDPSocketBuffers(conn); rcvBuf > 0 && rcvBuf < 1<<20 && cfg.Logger != nil {
		cfg.Logger.Warn("tsubasa: UDP receive buffer capped at ", rcvBuf, " bytes; consider raising net.core.rmem_max or granting CAP_NET_ADMIN")
	}
	return wireNetConn{w: conn}, nil
}

// dialHandshakeWith opens a session to server: it dials the wire, runs the look
// or plain handshake, upgrades the post-quantum keys and opens every further path.
func dialHandshakeWith(ctx context.Context, d N.Dialer, server M.Socksaddr, cfg Config, obf *Obfuscator) (wireConn, *Link, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	wire, err := dialWire(ctx, d, server, cfg, handshakeTimeout)
	if err != nil {
		return nil, nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = wire.SetReadDeadline(time.Now())
	})
	fail := func(ferr error) (wireConn, *Link, error) {
		stopCancel()
		_ = wire.Close()
		return nil, nil, ferr
	}
	var tun wireConn
	var sess *crypto.Session
	var rtt time.Duration
	if cfg.lookSegments() {
		sess, rtt, err = handshakeSegments(wire, cfg)
		tun = wrapWire(wire, cfg, obf)
	} else if cfg.lookQUIC() {
		sess, rtt, err = lookHandshake(wire, cfg, nil, handshakeTimeout)
		tun = wrapWire(wire, cfg, obf)
	} else {
		tun = wrapWire(wire, cfg, obf)
		sess, rtt, err = handshakeOver(ctx, tun, cfg)
	}
	if err != nil {
		return fail(err)
	}
	l, err := cfg.newLink(sess, false)
	if err != nil {
		return fail(err)
	}
	var pqRTT time.Duration
	if l.PQPending() {
		answered := time.Now()
		if err := runPQWire(ctx, tun, l); err != nil {
			return fail(err)
		}
		if l.sess.Upgraded() {
			pqRTT = time.Since(answered)
			if rtt == 0 || pqRTT < rtt {
				rtt = pqRTT
			}
		}
	}
	l.SetHandshakeRTT(rtt)
	l.WantReports(cfg.ackEvery())
	if !stopCancel() {
		return fail(ctx.Err())
	}
	_ = tun.SetReadDeadline(time.Time{})
	if n := cfg.paths(); n > 1 {
		if d == nil {
			d = &N.DefaultDialer{}
		}
		var raws []wireConn
		for i := 1; i < n; i++ {
			w, derr := d.DialContext(ctx, N.NetworkUDP, server)
			if derr != nil {
				for _, x := range raws {
					_ = x.Close()
				}
				return fail(derr)
			}
			if rcvBuf := setUDPSocketBuffers(w); rcvBuf > 0 && rcvBuf < 1<<20 && cfg.Logger != nil {
				cfg.Logger.Warn("tsubasa: UDP receive buffer capped at ", rcvBuf, " bytes; consider raising net.core.rmem_max or granting CAP_NET_ADMIN")
			}
			raws = append(raws, wireNetConn{w: w})
		}
		if cfg.lookQUIC() {
			within := 2*rtt + lookResend
			failed := make([]error, len(raws))
			var wg sync.WaitGroup
			for i, w := range raws {
				wg.Add(1)
				go func(i int, w wireConn) {
					defer wg.Done()
					_, _, failed[i] = lookHandshake(w, cfg, &crypto.PathJoin{SID: l.ID(), Path: uint8(i + 1)}, within)
					_ = w.SetReadDeadline(time.Time{})
				}(i, w)
			}
			wg.Wait()
			if failedN := len(raws) - countNil(failed); failedN > 0 && cfg.Logger != nil {
				cfg.Logger.Info("tsubasa: session ", l.ID(), ": ", failedN, " of its ", len(raws), " further paths began without their handshake being answered in ", within)
			}
		}
		more := make([]wireConn, 0, len(raws))
		for _, w := range raws {
			more = append(more, wrapWire(w, cfg, obf))
		}
		tun = newMultiWire(tun, more)
		l.OpenPaths(n)
	} else if cfg.Transport != "faketcp" && !cfg.lookSegments() && cfg.carry == nil {
		tun = newMultiWire(tun, nil)
	}
	if cfg.Logger != nil {
		wireName := "UDP"
		if cfg.Transport == "faketcp" {
			wireName = "FakeTCP"
		}
		if cfg.carry != nil {
			wireName = "carried"
		}
		cfg.Logger.Info("tsubasa: ", wireName, " session ", l.ID(), " -> ", server, " up (rtt=", rtt.Round(time.Millisecond), ", pq=", l.sess.Upgraded(), " ", pqRTT.Round(time.Millisecond), ", streams=", l.Has(CapStream), ", datagrams=", l.Has(CapDatagram), ")")
	}
	return tun, l, nil
}

// dialHandshake opens a session straight to addr with cfg, for tests and callers
// that hold a server address.
func dialHandshake(addr *net.UDPAddr, cfg Config, obf *Obfuscator) (wireConn, *Link, error) {
	return dialHandshakeWith(context.Background(), &N.DefaultDialer{}, M.SocksaddrFromNet(addr), cfg, obf)
}

// runPQWire carries out the post-quantum key exchange over tun.
func runPQWire(ctx context.Context, tun wireConn, l *Link) error {
	first, err := l.PQInitiate()
	if err != nil {
		return err
	}
	for _, w := range first {
		if _, err := tun.Write(w); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(pqHandshakeTimeout)
	nextTick := time.Now().Add(pqTickInterval)
	buf := make([]byte, maxDatagram)
	for l.PQPending() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := l.PQErr(); err != nil {
			return err
		}
		now := time.Now()
		if !now.Before(deadline) {
			return errors.New("tsubasa: post-quantum exchange timed out")
		}
		if !now.Before(nextTick) {
			for _, w := range l.PQTick() {
				_, _ = tun.Write(w)
			}
			nextTick = now.Add(pqTickInterval)
		}
		rd := nextTick
		if deadline.Before(rd) {
			rd = deadline
		}
		_ = tun.SetReadDeadline(rd)
		n, err := tun.Read(buf)
		if err != nil {
			if isTimeoutErr(err) {
				continue
			}
			return err
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		for _, ev := range evs {
			if ev.Type == EventReply {
				for _, w := range ev.Reply {
					_, _ = tun.Write(w)
				}
			}
		}
	}
	_ = tun.SetReadDeadline(time.Time{})
	return nil
}

// wireNetConn shows a wireConn as a net.Conn, for fields that keep the shape of
// a plain socket.
type wireNetConn struct {
	w wireConn
}

func (c wireNetConn) Read(p []byte) (int, error)  { return c.w.Read(p) }
func (c wireNetConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c wireNetConn) Close() error                { return c.w.Close() }
func (c wireNetConn) LocalAddr() net.Addr         { return &net.UDPAddr{} }
func (c wireNetConn) RemoteAddr() net.Addr        { return &net.UDPAddr{} }
func (c wireNetConn) SetDeadline(t time.Time) error {
	return c.w.SetReadDeadline(t)
}
func (c wireNetConn) SetReadDeadline(t time.Time) error { return c.w.SetReadDeadline(t) }
func (c wireNetConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// currentWireFakeTCP says whether the next handshake goes over FakeTCP.
func (c *Client) currentWireFakeTCP() bool {
	return c.transport == "faketcp" || c.useFakeTCP.Load()
}

// wireConfig is cfg with the transport of the wire it is dialled over:
// FakeTCP or plain UDP, so the link budget is trimmed once by newLink.
func (c *Client) wireConfig(fakeTCP bool) Config {
	cfg := c.cfg
	if fakeTCP {
		cfg.Transport = "faketcp"
	} else if cfg.Transport == "auto" || cfg.Transport == "faketcp" {
		cfg.Transport = "udp"
	}
	return cfg
}

// serverWayOut is the local address the way to server leaves from.
func (c *Client) serverWayOut(server M.Socksaddr) (net.IP, error) {
	if c.cfg.wayOutOf != nil {
		if !server.IsIP() {
			return nil, errors.New("tsubasa: no way out for a named server")
		}
		return c.cfg.wayOutOf(server.UDPAddr())
	}
	d := c.dialer
	if d == nil {
		d = &N.DefaultDialer{}
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := d.DialContext(ctx, N.NetworkUDP, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP, nil
	}
	return nil, errors.New("tsubasa: no local address")
}

// arrival is what is sent on the new session so the server moves the old one's
// state to it: an in-place keepalive when the old session was with the same
// server, and a plain keepalive otherwise.
func (c *Client) arrival(l, old *Link, sameServer bool) []byte {
	if old == nil || !sameServer {
		return l.Keepalive()
	}
	return l.KeepaliveInPlaceOf(old)
}

// dialed is one session dialed to a server, ready to be installed.
type dialed struct {
	idx       int
	server    M.Socksaddr
	fakeTCP   bool
	tun       wireConn
	link      *Link
	took      time.Duration
	triedPort uint16
	err       error
}

// dialServer dials a session to the server at idx without touching the active
// session; install puts it in place.
func (c *Client) dialServer(idx int) dialed {
	if idx < 0 || idx >= len(c.servers) {
		return dialed{idx: idx, err: errors.New("tsubasa: no such server")}
	}
	server := c.servers[idx]
	curFakeTCP := c.currentWireFakeTCP()
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	tun, l, triedPort, err := c.dialDatagramHandshakeWith(ctx, server, curFakeTCP)
	if err != nil && c.logger != nil {
		c.logger.Debug("tsubasa: handshake with server ", server, ": ", err)
	}
	return dialed{
		idx:       idx,
		server:    server,
		fakeTCP:   curFakeTCP,
		tun:       tun,
		link:      l,
		took:      time.Since(start),
		triedPort: triedPort,
		err:       err,
	}
}

// install makes d the active UDP session, carrying over what the old one had
// learned and draining it until its traffic goes quiet.
func (c *Client) install(d dialed) {
	server := d.server
	curFakeTCP := d.fakeTCP
	tun, l := d.tun, d.link
	target := server
	target.Port = d.triedPort
	now := time.Now()
	if c.diag != nil {
		c.diag.NewSession()
	}
	c.mu.Lock()
	c.udpMu.Lock()
	old, oldLink := c.tun, c.udpLink
	sameServer := c.sessionOf == server.String()
	haveCalib, calWin, calMaxW, calFakeTCP := c.haveCalib, c.calWin, c.calMaxWire, c.calFakeTCP
	c.serverIdx.Store(int32(d.idx))
	if c.madeIn == nil {
		c.madeIn = make(map[int]time.Duration)
	}
	c.madeIn[d.idx] = d.took
	if server.IsIP() || c.cfg.ServerPortRange.IsSet() {
		c.began = d.triedPort
	}
	c.sessionOf = server.String()
	c.tun = tun
	c.udpWire = tun
	c.udpLink = l
	c.udpConns = []net.Conn{wireNetConn{w: tun}}
	c.udpWriters = nil
	c.udpFakeTCP = curFakeTCP
	c.udpReorder = nil
	c.lastHS = now
	c.udpMu.Unlock()
	c.mu.Unlock()
	c.udpLastRX.Store(now.UnixNano())
	c.udpHandshakeRTT.Store(int64(l.HandshakeRTT()))
	if old != nil && oldLink != nil && sameServer {
		l.InheritFEC(oldLink)
		l.InheritRate(oldLink)
	}
	if len(c.cfg.Inner) > 0 {
		l.SayAddrs(c.cfg.Inner)
	}
	if old == nil {
		for _, w := range l.Tell() {
			_, _ = tun.Write(w)
		}
	} else if oldLink != nil {
		_, _ = tun.Write(c.arrival(l, oldLink, sameServer))
	}
	if haveCalib {
		calW := calibratedMaxWire(calMaxW, calFakeTCP, curFakeTCP)
		if err := l.SetWindow(calWin, calW); err != nil {
			c.logf("replay shape: %v", err)
		} else {
			tellTo(tun, l.EncodeShapeCfg(calWin, calW))
		}
	}
	if old != nil && oldLink != nil {
		_ = old.SetReadDeadline(time.Now())
		go c.drainOld(old, oldLink)
	}
	if c.logger != nil {
		c.logger.Info("tsubasa: tunnel up, session ", l.ID(), " -> ", target)
	}
	if ip, err := c.serverWayOut(server); err == nil {
		c.mu.Lock()
		c.wayOut = ip
		c.mu.Unlock()
	}
	c.streamsAfterHandshake()
}

// handshake replaces the active UDP session with a fresh one. It is called with
// hsMu held by reconnect, or straight by a test.
func (c *Client) handshake() error {
	idx := int(c.serverIdx.Load()) % len(c.servers)
	if idx < 0 {
		idx = 0
	}
	d := c.dialServer(idx)
	if d.err != nil {
		return d.err
	}
	c.install(d)
	return nil
}

// failoverLoop watches for a silent session and asks for a new one; while
// nothing is wrong it keeps retelling what the link has to declare.
func (c *Client) failoverLoop(ctx context.Context) {
	if len(c.servers) == 0 {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if tun, l := c.currentTun(); tun != nil && l != nil {
				for _, w := range l.Tell() {
					_, _ = tun.Write(w)
				}
			}
		case l := <-c.silence:
			_, cur := c.currentTun()
			if l == nil || l != cur || !l.Silent() {
				continue
			}
			c.mu.Lock()
			tx := c.lastTX
			c.mu.Unlock()
			asked, active := 0, false
			for _, st := range l.Paths() {
				asked = max(asked, st.Asked)
				active = active || !tx.IsZero() && time.Since(tx) < st.Unanswered
			}
			idx := int(c.serverIdx.Load()) % len(c.servers)
			if idx < 0 {
				idx = 0
			}
			next := -1
			if len(c.servers) > 1 && active {
				next = (idx + 1) % len(c.servers)
			}
			if c.logger != nil {
				c.logger.Info("tsubasa: path ", c.servers[idx], " silent: ", asked, " questions unanswered on every path, reconnecting")
			}
			c.answerSilence(l, next)
		}
	}
}

// answerSilence dials the same server, and the next one too while the
// application is sending into the silence, and installs whichever answers.
func (c *Client) answerSilence(l *Link, next int) {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	fresh := time.Since(c.lastHS) < 1500*time.Millisecond
	c.udpMu.Lock()
	cur := c.udpLink
	tun := c.tun
	c.udpMu.Unlock()
	idx := int(c.serverIdx.Load()) % len(c.servers)
	if idx < 0 {
		idx = 0
	}
	took := c.madeIn[idx]
	c.mu.Unlock()
	if fresh || cur != l || tun == nil || len(c.servers) == 0 {
		return
	}
	by := time.Now().Add(took + l.AnswerTime())
	got := make(chan dialed, 2)
	pending := 1
	go func() { got <- c.dialServer(idx) }()
	if next >= 0 && next < len(c.servers) && next != idx {
		pending++
		go func() { got <- c.dialServer(next) }()
	}
	var mine, theirs *dialed
	var grace <-chan time.Time
	var take *dialed
	for take == nil && pending > 0 {
		select {
		case d := <-got:
			pending--
			dd := d
			if d.idx == idx {
				mine = &dd
			} else {
				theirs = &dd
			}
		case <-grace:
			take = theirs
			continue
		}
		switch {
		case mine != nil && mine.err == nil:
			take = mine
		case theirs != nil && theirs.err == nil && mine != nil:
			take = theirs
		case theirs != nil && theirs.err == nil && grace == nil:
			grace = time.After(time.Until(by))
		}
	}
	if left := pending; left > 0 {
		go func() {
			for i := 0; i < left; i++ {
				if d := <-got; d.err == nil && d.tun != nil {
					_ = d.tun.Close()
				}
			}
		}()
	}
	for _, d := range []*dialed{mine, theirs} {
		if d != nil && d != take && d.err == nil && d.tun != nil {
			_ = d.tun.Close()
		}
	}
	if take == nil || take.err != nil || take.tun == nil {
		return
	}
	if c.answeredAgain(l, tun) {
		_ = take.tun.Close()
		if c.logger != nil {
			c.logger.Info("tsubasa: path answered again: the session goes on")
		}
		return
	}
	if take.idx != idx && c.logger != nil {
		c.logger.Info("tsubasa: failing over to ", c.servers[take.idx], ": it answered and ", c.servers[idx], " did not")
	}
	c.install(*take)
}

// answeredAgain asks the old link whether it still answers, and says so if it
// does: a path that came back before the new session was installed keeps the
// session going.
func (c *Client) answeredAgain(l *Link, tun wireConn) bool {
	if !l.Silent() {
		return true
	}
	for _, q := range l.Ask() {
		_, _ = tun.Write(q)
	}
	end := time.Now().Add(l.AnswerTime())
	for time.Now().Before(end) {
		if !l.Silent() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return !l.Silent()
}

// drainOld carries what is still in flight on a replaced session until it goes
// quiet: it answers probes, nacks and stream data for a short grace period.
func (c *Client) drainOld(w wireConn, l *Link) {
	const grace = 2 * time.Second
	for {
		c.mu.Lock()
		busy := c.reading == l
		c.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(200 * time.Microsecond)
	}
	for _, r := range l.Flush() {
		_, _ = w.Write(r)
	}
	deadline := time.Now().Add(grace)
	buf := make([]byte, maxDatagram)
	var said time.Time
	again := []time.Time{time.Now().Add(150 * time.Millisecond), time.Now().Add(600 * time.Millisecond)}
	arrived := func() {
		said = time.Now()
		c.mu.Lock()
		c.udpMu.Lock()
		tun, cur := c.tun, c.udpLink
		c.udpMu.Unlock()
		c.mu.Unlock()
		if tun != nil && cur != nil && cur != l {
			_, _ = tun.Write(c.arrival(cur, l, true))
		}
	}
	for time.Now().Before(deadline) {
		if len(again) > 0 && time.Now().After(again[0]) {
			again = again[1:]
			arrived()
		}
		_ = w.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := w.Read(buf)
		if err != nil {
			if isTimeoutErr(err) {
				continue
			}
			break
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		for _, ev := range evs {
			switch ev.Type {
			case EventData:
				c.deliverUDPInbound(nil, ev)
				if time.Since(said) > 100*time.Millisecond {
					arrived()
				}
			case EventNack:
				for _, r := range l.AnswerNack(ev.Nacks) {
					_, _ = w.Write(r)
				}
			case EventStream:
				c.onStream(ev)
			}
		}
	}
	_ = w.Close()
}

// reconnect makes a new session, optionally failing over to the next server.
func (c *Client) reconnect(rotate bool) {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	haveUDP := c.tun != nil
	fresh := time.Since(c.lastHS) < 1500*time.Millisecond
	previous := c.serverIdx.Load()
	c.mu.Unlock()
	if !haveUDP {
		c.RestartSession()
		return
	}
	if fresh {
		return
	}
	if rotate {
		c.advanceServer()
	}
	if err := c.handshake(); err != nil {
		if rotate {
			c.serverIdx.Store(previous)
		}
		c.logf("reconnect: %v", err)
	}
}

// keepaliveLoop sends a keepalive at jittered intervals.
func (c *Client) keepaliveLoop(ctx context.Context) {
	if c.keepalive <= 0 {
		return
	}
	t := time.NewTimer(jittered(c.keepalive))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			t.Reset(jittered(c.keepalive))
			c.udpMu.Lock()
			tun, l := c.udpWire, c.udpLink
			c.udpMu.Unlock()
			if tun != nil && l != nil {
				_ = c.writeUDPWire(tun, l.Keepalive())
			}
		}
	}
}

// hopLoop moves a session that carried traffic to fresh local ports every Hop.
func (c *Client) hopLoop(ctx context.Context) {
	if c.cfg.Hop <= 0 {
		return
	}
	t := time.NewTimer(jittered(c.cfg.Hop))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			t.Reset(jittered(c.cfg.Hop))
			c.mu.Lock()
			lastHS := c.lastHS
			lastTX := c.lastTX
			c.mu.Unlock()
			if lastTX.After(lastHS) {
				c.reconnect(false)
			}
		}
	}
}

// watchWayOut starts a new session when the local address to the server moves.
func (c *Client) watchWayOut(ctx context.Context) {
	if len(c.servers) == 0 {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			was := c.wayOut
			c.mu.Unlock()
			server := c.currentServer()
			now, err := c.serverWayOut(server)
			if err != nil || was == nil || now.Equal(was) {
				continue
			}
			if c.logger != nil {
				c.logger.Info("tsubasa: the way to ", server, " left from ", was, " and leaves from ", now, " now: a new session")
			}
			c.reconnect(false)
		}
	}
}

// respondProbeReq answers the server's probe requests in order.
func respondProbeReq(l *Link, gen uint32, specs []ProbeSpec, write func([]byte) error) {
	for _, size := range probeSizes(specs) {
		wire, err := l.EncodeProbe(gen, size)
		if err != nil {
			continue
		}
		if err := write(wire); err != nil {
			return
		}
	}
}

// Hops returns the link to each relay hop, the carried chain's hops first.
func (c *Client) Hops() []HopStatus {
	if c.chain != nil {
		return c.chain.Hops()
	}
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	if l == nil {
		c.tcpMu.Lock()
		l = c.tcpLink
		c.tcpMu.Unlock()
	}
	if l != nil && l.PeerAnnounced(crypto.CapHops) && l.AskHops() {
		c.askedOnce.Do(func() { close(c.asked) })
	}
	var out []HopStatus
	if l != nil && l.MinRTT() > 0 {
		own := l.SegmentStatus()
		own.Hop = 0
		out = append(out, own)
	}
	for _, hs := range c.snapshotHops() {
		if hs.Hop >= 1 {
			out = append(out, hs)
		}
	}
	return out
}

// Wait waits for the client to stop, and for its carried chain when it has one.
func (c *Client) Wait() {
	if c.loopDone != nil {
		<-c.loopDone
	}
	if c.chain != nil {
		c.chain.Wait()
	}
}
