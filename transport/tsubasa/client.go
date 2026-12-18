package tsubasa

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	handshakeTimeout       = 5 * time.Second
	handshakeRetry         = 250 * time.Millisecond
	pqTickInterval         = 250 * time.Millisecond
	pqHandshakeTimeout     = 10 * time.Second
	autoUDPTimeout         = 8 * time.Second
	pathTick               = 10 * time.Millisecond
	pathAckInterval        = 250 * time.Millisecond
	streamHandshakeTimeout = 10 * time.Second
	streamReconnectMin     = 200 * time.Millisecond
	streamReconnectMax     = 5 * time.Second
	streamIdle             = 2 * time.Minute
	streamKeepalive        = 20 * time.Second
	harqScanInterval       = 15 * time.Millisecond
	autoUDPProbeMin        = 30 * time.Second
	autoUDPProbeMax        = 5 * time.Minute
	autoUDPRetryCooldown   = 30 * time.Second
	residualSampleInterval = 3 * time.Second
	defaultDrainQuiet      = time.Minute
	defaultDrainMaxLinger  = 10 * time.Minute
	defaultDrainCheck      = 5 * time.Second
)

type ClientHandler interface {
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
}

type ClientOptions struct {
	Context        context.Context
	Logger         logger.ContextLogger
	Dialer         N.Dialer
	Server         M.Socksaddr
	TLSConfig      tls.Config
	Transport      string // "udp" (default), "tcp", "auto"
	Config         Config
	Calibrate      bool
	DiscoverMTU    bool
	Keepalive      time.Duration
	ReportInterval time.Duration
	Handler        ClientHandler
}

type Client struct {
	ctx                  context.Context
	cancel               context.CancelFunc
	logger               logger.ContextLogger
	dialer               N.Dialer
	server               M.Socksaddr
	tlsConfig            tls.Config
	transport            string
	cfg                  Config
	obf                  *Obfuscator
	calibrate            bool
	discoverMTU          bool
	keepalive            time.Duration
	reportInterval       time.Duration
	autoUDPTimeout       time.Duration
	autoUDPProbeMin      time.Duration
	autoUDPProbeMax      time.Duration
	autoUDPRetryCooldown  time.Duration
	autoWireLossTrigger   float64
	autoWireSilentTrigger time.Duration
	autoWireProbeWait     time.Duration
	drainQuiet            time.Duration
	drainMaxLinger       time.Duration
	drainCheckInterval   time.Duration
	handler              ClientHandler
	resWin               *residualWindow
	diag                 *LossDiag
	pacer                *Pacer
	pacerMu              sync.Mutex
	autoFecMin           atomic.Int64
	autotuneSettle       time.Duration
	autotuneMeasure      time.Duration
	autotuneWatch        time.Duration
	autotuneWatchSample  time.Duration
	lastScore            atomic.Int32
	lastVerdict          atomic.Value

	mu               sync.Mutex
	suspended        bool
	draining         bool
	drainCancel      context.CancelFunc
	restarting       bool
	ready            bool
	activeTransport  string
	lastError        error
	stateUpdated     chan struct{}
	loopDone         chan struct{}
	lastDataActivity atomic.Int64

	// Active UDP session state
	udpMu       sync.Mutex
	udpLink     *Link
	udpConns    []net.Conn
	udpWriters  []*udpBatchWriter
	udpReorder  *ReorderBuffer
	udpReorderM sync.Mutex
	udpCalib        *Calibrator
	udpLastTX       atomic.Int64
	udpLastRX       atomic.Int64
	udpHandshakeRTT atomic.Int64
	haveCalib       bool
	calWin          Window
	calMaxWire      int
	udpSesDone      chan struct{}

	// Active TCP/TLS session state
	tcpMu   sync.Mutex
	tcpLink *Link
	tcpConn *StreamConn

	// Reliable stream mux over UDP
	streamMu   sync.Mutex
	streams    *rstream.Conn
	streamTk   uint32
	streamRef  atomic.Pointer[clientStreamRef]
	lastResume *rstream.Resume

	txBufPool  sync.Pool
	txSlabPool sync.Pool
}

type clientStreamRef struct {
	conn  *rstream.Conn
	token uint32
}

func NewClient(options ClientOptions) (*Client, error) {
	if err := options.Config.Validate(); err != nil {
		return nil, err
	}
	tp := options.Transport
	if tp == "" {
		tp = "udp"
	}
	switch tp {
	case "udp", "tcp", "auto":
	default:
		return nil, E.New("tsubasa: invalid transport: ", tp)
	}
	if options.Keepalive <= 0 {
		options.Keepalive = 15 * time.Second
	}
	if options.ReportInterval < 0 {
		return nil, E.New("tsubasa: report_interval must not be negative")
	}
	ctx, cancel := context.WithCancel(options.Context)
	c := &Client{
		ctx:                  ctx,
		cancel:               cancel,
		logger:               options.Logger,
		dialer:               options.Dialer,
		server:               options.Server,
		tlsConfig:            options.TLSConfig,
		transport:            tp,
		cfg:                  options.Config,
		obf:                  options.Config.newObfuscator(),
		calibrate:            options.Calibrate,
		discoverMTU:          options.DiscoverMTU,
		keepalive:            options.Keepalive,
		reportInterval:       options.ReportInterval,
		autoUDPTimeout:       autoUDPTimeout,
		autoUDPProbeMin:      autoUDPProbeMin,
		autoUDPProbeMax:      autoUDPProbeMax,
		autoUDPRetryCooldown:  autoUDPRetryCooldown,
		autoWireLossTrigger:   defaultAutoWireLossTrigger,
		autoWireSilentTrigger: defaultAutoWireSilentTrigger,
		autoWireProbeWait:     defaultAutoWireProbeWait,
		drainQuiet:            defaultDrainQuiet,
		drainMaxLinger:       defaultDrainMaxLinger,
		drainCheckInterval:   defaultDrainCheck,
		handler:              options.Handler,
		resWin:               newResidualWindow(60 * time.Second),
		diag:                 NewLossDiag(),
		pacer:                NewPacer(0),
		stateUpdated:         make(chan struct{}),
		txBufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 2048)
				return &b
			},
		},
		txSlabPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 64*1600)
				return &b
			},
		},
	}
	c.lastScore.Store(-1)
	return c, nil
}

func (c *Client) Start() {
	c.loopDone = make(chan struct{})
	go c.run()
}

func (c *Client) Close() error {
	c.mu.Lock()
	c.cancelDrainLocked()
	c.mu.Unlock()
	c.cancel()
	if c.loopDone != nil {
		<-c.loopDone
	}
	c.closeStreams()
	return nil
}

func (c *Client) Ready() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ready
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.mu.Lock()
		if c.ready {
			c.mu.Unlock()
			return nil
		}
		if c.lastError != nil && c.suspended {
			err := c.lastError
			c.mu.Unlock()
			return err
		}
		ch := c.stateUpdated
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	}
}

func (c *Client) touchDataActivity() {
	c.lastDataActivity.Store(time.Now().UnixNano())
}

// StreamsOpen returns the number of active reliable streams on this client.
func (c *Client) StreamsOpen() int {
	if ref := c.streamRef.Load(); ref != nil && ref.conn != nil {
		return ref.conn.StreamsOpen()
	}
	return 0
}

func (c *Client) cancelDrainLocked() {
	if c.drainCancel != nil {
		c.drainCancel()
		c.drainCancel = nil
	}
	c.draining = false
}

func (c *Client) isDataQuiet(now time.Time) bool {
	last := c.lastDataActivity.Load()
	return last == 0 || now.Sub(time.Unix(0, last)) >= c.drainQuiet
}

func (c *Client) Suspend() {
	c.mu.Lock()
	c.cancelDrainLocked()
	if !c.suspended {
		c.suspended = true
		c.ready = false
		c.activeTransport = ""
		c.notifyStateLocked()
	}
	c.mu.Unlock()
	c.closeCurrentTransport()
}

// Drain gracefully suspends the session once active streams finish and user
// data goes quiet (or after drainMaxLinger). Repeated calls are idempotent.
func (c *Client) Drain() {
	now := time.Now()
	c.mu.Lock()
	if c.suspended || c.draining {
		c.mu.Unlock()
		return
	}
	if !c.ready || (c.StreamsOpen() == 0 && c.isDataQuiet(now)) {
		c.mu.Unlock()
		c.Suspend()
		return
	}
	c.draining = true
	drainCtx, drainCancel := context.WithCancel(c.ctx)
	c.drainCancel = drainCancel
	c.mu.Unlock()
	if c.logger != nil {
		c.logger.Debug("tsubasa: draining active session before suspend")
	}
	go c.drainLoop(drainCtx)
}

func (c *Client) drainLoop(ctx context.Context) {
	interval := c.drainCheckInterval
	if interval <= 0 {
		interval = defaultDrainCheck
	}
	deadline := time.Now().Add(c.drainMaxLinger)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return
		case now = <-tick.C:
		}
		if !(c.StreamsOpen() == 0 && c.isDataQuiet(now)) && !now.After(deadline) {
			continue
		}
		c.mu.Lock()
		if !c.draining || ctx.Err() != nil {
			c.mu.Unlock()
			return
		}
		c.draining = false
		c.drainCancel = nil
		c.suspended = true
		c.ready = false
		c.activeTransport = ""
		c.notifyStateLocked()
		c.mu.Unlock()
		c.closeCurrentTransport()
		if c.logger != nil {
			c.logger.Debug("tsubasa: drained session suspended")
		}
		return
	}
}

func (c *Client) Resume() {
	c.mu.Lock()
	c.cancelDrainLocked()
	if c.suspended {
		c.suspended = false
		c.notifyStateLocked()
	}
	c.mu.Unlock()
}

func (c *Client) RestartSession() {
	c.mu.Lock()
	c.cancelDrainLocked()
	c.restarting = true
	c.ready = false
	c.activeTransport = ""
	c.notifyStateLocked()
	c.mu.Unlock()
	c.closeCurrentTransport()
}

// RetryUDP restarts an active transport="auto" session so UDP is retried immediately.
func (c *Client) ScoreSummary() (int, string, bool) {
	sc := int(c.lastScore.Load())
	if sc < 0 {
		return 0, "", false
	}
	v, _ := c.lastVerdict.Load().(string)
	return sc, v, true
}

func (c *Client) Diag() LossDiagSnapshot {
	if c.diag == nil {
		return LossDiagSnapshot{}
	}
	return c.diag.Snapshot()
}

func (c *Client) StreamDump() string {
	if ref := c.streamRef.Load(); ref != nil && ref.conn != nil {
		return ref.conn.Dump()
	}
	return ""
}

func (c *Client) RetryUDP() {
	if c.transport == "auto" {
		c.RestartSession()
	}
}

// ActiveTransport returns the currently established transport ("", "udp", "tcp", or "tcp-fallback").
func (c *Client) ActiveTransport() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeTransport
}

// Status returns a snapshot of the active session's transport, RTT, loss, FEC, and path metrics.
func (c *Client) Status() ClientStatus {
	c.mu.Lock()
	ready := c.ready
	draining := c.draining
	tp := c.activeTransport
	c.mu.Unlock()

	st := ClientStatus{
		Ready:     ready,
		Draining:  draining,
		Transport: tp,
	}

	c.udpMu.Lock()
	ul := c.udpLink
	c.udpMu.Unlock()

	c.tcpMu.Lock()
	tl := c.tcpLink
	c.tcpMu.Unlock()

	activeLink := ul
	if activeLink == nil {
		activeLink = tl
	} else {
		st.StreamsAvailable = activeLink.Has(CapStream)
		st.DatagramsAvailable = activeLink.Has(CapStream) && activeLink.Has(CapDatagram)
	}
	if activeLink != nil {
		st.SessionID = activeLink.ID()
		st.PQ = activeLink.sess.Upgraded()
		st.Link = activeLink.Stats()
		if st.Link.Delivered > 0 {
			st.RecoveredRatio = float64(st.Link.Recovered) / float64(st.Link.Delivered)
		}
		if ul != nil {
			st.ResidualLoss, st.ResidualLossValid = c.resWin.Evaluate(
				time.Now(),
				st.Link.Delivered,
				st.Link.Recovered,
				st.Link.InboundLoss,
				st.Link.InboundSamples > 0,
			)
		} else {
			c.resWin.Reset()
		}
		bestUp := -1.0
		for _, p := range st.Link.Paths {
			if p.Dead || !p.Known || p.Recv == 0 {
				continue
			}
			if bestUp < 0 || p.Loss < bestUp {
				bestUp = p.Loss
			}
		}
		if bestUp >= 0 {
			st.UplinkLoss = bestUp
			st.UplinkLossValid = true
		}
	} else {
		c.resWin.Reset()
	}

	if ref := c.streamRef.Load(); ref != nil && ref.conn != nil {
		ss := ref.conn.Stats()
		st.Stream = &ss
	}

	rtt := st.Link.MinRTT
	if rtt == 0 {
		for _, p := range st.Link.Paths {
			if !p.Dead && p.Active && p.MinRTT > 0 && (rtt == 0 || p.MinRTT < rtt) {
				rtt = p.MinRTT
			}
		}
	}
	if rtt == 0 && st.Stream != nil {
		rtt = st.Stream.MinRTT
	}
	if rtt == 0 && ul != nil {
		rtt = time.Duration(c.udpHandshakeRTT.Load())
	}
	st.RTT = rtt
	return st
}

func (c *Client) notifyStateLocked() {
	close(c.stateUpdated)
	c.stateUpdated = make(chan struct{})
}

func (c *Client) setReady(ready bool, transport string, err error) {
	c.mu.Lock()
	c.ready = ready
	if ready {
		c.activeTransport = transport
		c.lastError = nil
	} else {
		c.activeTransport = ""
		if err != nil {
			c.lastError = err
		}
	}
	c.notifyStateLocked()
	c.mu.Unlock()
}

func (c *Client) closeCurrentTransport() {
	c.udpMu.Lock()
	conns := c.udpConns
	c.udpConns = nil
	c.udpWriters = nil
	c.udpLink = nil
	c.udpMu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	c.tcpMu.Lock()
	tc := c.tcpConn
	c.tcpConn = nil
	c.tcpLink = nil
	c.tcpMu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
}

func (c *Client) run() {
	defer close(c.loopDone)
	useTCP := c.transport == "tcp"
	var tcpFallbackAt time.Time
	var promotedConn net.Conn
	var promotedLink *Link
	var fallbackSC *StreamConn
	var fallbackLink *Link
	defer func() {
		if promotedConn != nil {
			_ = promotedConn.Close()
		}
		if fallbackSC != nil {
			_ = fallbackSC.Close()
		}
	}()
	backoff := streamReconnectMin
	for {
		c.mu.Lock()
		suspended := c.suspended
		restarting := c.restarting
		stateUpdated := c.stateUpdated
		c.restarting = false
		c.mu.Unlock()
		if suspended {
			if promotedConn != nil {
				_ = promotedConn.Close()
				promotedConn = nil
				promotedLink = nil
			}
			if fallbackSC != nil {
				_ = fallbackSC.Close()
				fallbackSC = nil
				fallbackLink = nil
			}
			if c.transport == "auto" {
				useTCP = false
				tcpFallbackAt = time.Time{}
			}
			backoff = streamReconnectMin
			select {
			case <-stateUpdated:
				continue
			case <-c.ctx.Done():
				return
			}
		}
		if restarting {
			if promotedConn != nil {
				_ = promotedConn.Close()
				promotedConn = nil
				promotedLink = nil
			}
			if fallbackSC != nil {
				_ = fallbackSC.Close()
				fallbackSC = nil
				fallbackLink = nil
			}
			if c.transport == "auto" {
				useTCP = false
				tcpFallbackAt = time.Time{}
			}
			backoff = streamReconnectMin
		}
		if useTCP {
			fbSC, fbLink := fallbackSC, fallbackLink
			fallbackSC, fallbackLink = nil, nil
			established, pConn, pLink, err := c.runTCPSessionWith(fbSC, fbLink)
			if c.ctx.Err() != nil {
				if pConn != nil {
					_ = pConn.Close()
				}
				return
			}
			if pConn != nil && pLink != nil {
				c.setReady(false, "", nil)
				promotedConn = pConn
				promotedLink = pLink
				useTCP = false
				tcpFallbackAt = time.Time{}
				backoff = streamReconnectMin
				continue
			}
			c.setReady(false, "", err)
			if err != nil {
				c.logger.Error(E.Cause(err, "stream connection"))
			}
			if c.transport == "auto" && (!established || (!tcpFallbackAt.IsZero() && time.Since(tcpFallbackAt) >= c.autoUDPRetryCooldown)) {
				useTCP = false
				tcpFallbackAt = time.Time{}
			}
			if established {
				backoff = streamReconnectMin
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-stateUpdated:
				timer.Stop()
			case <-c.ctx.Done():
				timer.Stop()
				return
			}
			backoff = min(backoff*2, streamReconnectMax)
			continue
		}

		var established bool
		var fbSC *StreamConn
		var fbLink *Link
		var err error
		if promotedConn != nil && promotedLink != nil {
			conn0, l := promotedConn, promotedLink
			promotedConn, promotedLink = nil, nil
			established, fbSC, fbLink, err = c.runUDPSessionWith(conn0, l)
		} else {
			var timeout time.Duration
			if c.transport == "auto" {
				timeout = c.autoUDPTimeout
			}
			established, fbSC, fbLink, err = c.runUDPSession(timeout)
		}
		if c.ctx.Err() != nil {
			if fbSC != nil {
				_ = fbSC.Close()
			}
			return
		}
		if fbSC != nil && fbLink != nil {
			c.setReady(false, "", nil)
			c.closeStreams()
			fallbackSC = fbSC
			fallbackLink = fbLink
			useTCP = true
			tcpFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		if !established && c.transport == "auto" {
			c.logger.Info("UDP handshake timed out or failed, falling back to TCP/TLS transport")
			c.closeStreams()
			useTCP = true
			tcpFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		c.setReady(false, "", err)
		if err != nil {
			c.logger.Error(E.Cause(err, "UDP session"))
		}
		if established {
			backoff = streamReconnectMin
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-stateUpdated:
			timer.Stop()
		case <-c.ctx.Done():
			timer.Stop()
			return
		}
		backoff = min(backoff*2, streamReconnectMax)
	}
}

func (c *Client) wrapUDP(pkt []byte) []byte {
	if c.obf != nil {
		return c.obf.Wrap(pkt)
	}
	return pkt
}

func (c *Client) unwrapUDP(pkt []byte) ([]byte, error) {
	if c.obf != nil {
		return c.obf.UnwrapInPlace(pkt)
	}
	return pkt, nil
}

func (c *Client) dialUDPHandsake(ctx context.Context) (net.Conn, *Link, error) {
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	conn, err := c.dialer.DialContext(dialCtx, N.NetworkUDP, c.server)
	if err != nil {
		return nil, nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	fail := func(ferr error) (net.Conn, *Link, error) {
		stopCancel()
		_ = conn.Close()
		return nil, nil, ferr
	}
	if rcvBuf := setUDPSocketBuffers(conn); rcvBuf > 0 && rcvBuf < 1<<20 && c.logger != nil {
		c.logger.Warn("tsubasa: UDP receive buffer capped at ", rcvBuf, " bytes; consider raising net.core.rmem_max or granting CAP_NET_ADMIN")
	}

	type attempt struct {
		init *Initiator
		sent time.Time
	}
	var tries []attempt
	end := time.Now().Add(handshakeTimeout)
	wait := handshakeRetry
	buf := make([]byte, 2048)

	var sess *Session
	var hsRTT time.Duration
	for {
		init, err := c.cfg.newInitiator()
		if err != nil {
			return fail(err)
		}
		hello, err := init.Hello()
		if err != nil {
			return fail(err)
		}
		now := time.Now()
		if _, err := conn.Write(c.wrapUDP(hello)); err != nil {
			return fail(err)
		}
		tries = append(tries, attempt{init: init, sent: now})
		stepEnd := now.Add(wait)
		if stepEnd.After(end) {
			stepEnd = end
		}
		for time.Now().Before(stepEnd) {
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			_ = conn.SetReadDeadline(stepEnd)
			n, err := conn.Read(buf)
			if err != nil {
				if isTimeoutErr(err) {
					break
				}
				return fail(err)
			}
			pkt, err := c.unwrapUDP(buf[:n])
			if err != nil {
				continue
			}
			for j := len(tries) - 1; j >= 0; j-- {
				s, err := tries[j].init.Finish(pkt)
				if err == nil {
					sess = s
					hsRTT = time.Since(tries[j].sent)
					break
				}
				var ve *VersionError
				if errors.As(err, &ve) {
					return fail(ve)
				}
			}
			if sess != nil {
				break
			}
		}
		if sess != nil {
			break
		}
		if !time.Now().Before(end) {
			return fail(errors.New("tsubasa: handshake timeout"))
		}
		wait *= 2
	}
	_ = conn.SetReadDeadline(time.Time{})
	l, err := c.cfg.newLink(sess)
	if err != nil {
		return fail(err)
	}

	var pqRTT time.Duration
	if l.PQPending() {
		pqStart := time.Now()
		if err := c.runUDPPQ(ctx, conn, l); err != nil {
			return fail(err)
		}
		pqRTT = time.Since(pqStart)
	}
	if !stopCancel() {
		return fail(ctx.Err())
	}
	_ = conn.SetReadDeadline(time.Time{})
	c.udpHandshakeRTT.Store(int64(hsRTT))
	c.logger.Info("tsubasa: UDP session ", l.ID(), " -> ", c.server, " up (rtt=", hsRTT.Round(time.Millisecond), ", pq=", l.sess.Upgraded(), " ", pqRTT.Round(time.Millisecond), ", streams=", l.Has(CapStream), ", datagrams=", l.Has(CapDatagram), ")")
	return conn, l, nil
}

func (c *Client) runUDPPQ(ctx context.Context, conn net.Conn, l *Link) error {
	first, err := l.PQInitiate()
	if err != nil {
		return err
	}
	for _, w := range first {
		if _, err := conn.Write(c.wrapUDP(w)); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(pqHandshakeTimeout)
	nextTick := time.Now().Add(pqTickInterval)
	buf := make([]byte, maxDatagram)
	for l.PQPending() {
		if ctx.Err() != nil {
			return ctx.Err()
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
				_, _ = conn.Write(c.wrapUDP(w))
			}
			nextTick = now.Add(pqTickInterval)
		}
		rd := nextTick
		if deadline.Before(rd) {
			rd = deadline
		}
		_ = conn.SetReadDeadline(rd)
		n, err := conn.Read(buf)
		if err != nil {
			if isTimeoutErr(err) {
				continue
			}
			return err
		}
		pkt, err := c.unwrapUDP(buf[:n])
		if err != nil {
			continue
		}
		evs, err := l.Decode(pkt)
		if err != nil {
			continue
		}
		for _, ev := range evs {
			if ev.Type == EventReply {
				for _, w := range ev.Reply {
					_, _ = conn.Write(c.wrapUDP(w))
				}
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return nil
}

func (c *Client) runUDPSession(connectTimeout time.Duration) (bool, *StreamConn, *Link, error) {
	dialCtx := c.ctx
	var cancelDial context.CancelFunc
	if connectTimeout > 0 {
		dialCtx, cancelDial = context.WithTimeout(c.ctx, connectTimeout)
	}
	conn0, l, err := c.dialUDPHandsake(dialCtx)
	if cancelDial != nil {
		cancelDial()
	}
	if err != nil {
		return false, nil, nil, err
	}
	return c.runUDPSessionWith(conn0, l)
}

func (c *Client) runUDPSessionWith(conn0 net.Conn, l *Link) (bool, *StreamConn, *Link, error) {
	c.resWin.Reset()
	c.autoFecMin.Store(0)
	if c.diag != nil {
		c.diag.NewSession()
		l.SetDiag(c.diag)
	}
	conns := []net.Conn{conn0}
	if nPaths := c.cfg.paths(); nPaths > 1 {
		target := c.server
		if ua, ok := conn0.RemoteAddr().(*net.UDPAddr); ok {
			target = M.SocksaddrFromNet(ua)
		}
		for i := 1; i < nPaths; i++ {
			pc, perr := c.dialer.DialContext(c.ctx, N.NetworkUDP, target)
			if perr != nil {
				break
			}
			setUDPSocketBuffers(pc)
			conns = append(conns, pc)
		}
		if len(conns) > 1 {
			l.OpenPaths(len(conns))
		}
	}

	sesCtx, sesCancel := context.WithCancel(c.ctx)
	defer sesCancel()

	var rb *ReorderBuffer
	if c.cfg.Reorder {
		rb = NewReorderBuffer(0, c.cfg.reorderDepth(), c.cfg.reorderHold())
		rb.AcceptLate(time.Second)
	}

	var cal *Calibrator
	if c.calibrate {
		cal = NewCalibrator(CalibSettings{
			MaxWire:     c.cfg.maxWire(),
			DiscoverMTU: c.discoverMTU,
			Logger:      c.logger,
		}, func(gen uint32, specs []ProbeSpec) error {
			pl, err := l.EncodeProbeReq(gen, specs)
			if err != nil {
				return err
			}
			return c.udpWriteLink(conns, l, pl)
		}, func(win Window, maxWire int) {
			if err := l.SetWindow(win, maxWire); err != nil {
				c.logger.Warn("tsubasa: ignore invalid calibrated window: ", err)
				return
			}
			c.udpMu.Lock()
			c.haveCalib = true
			c.calWin = win
			c.calMaxWire = maxWire
			c.udpMu.Unlock()
			if err := c.udpWriteLink(conns, l, l.EncodeShapeCfg(win, maxWire)); err != nil {
				c.logger.Debug("tsubasa: send shapecfg: ", err)
			}
			c.logger.Info("tsubasa: calibrated window [", win.Lo, ",", win.Hi, "] wire_mtu ", maxWire)
		})
	}

	writers := make([]*udpBatchWriter, len(conns))
	for i, pc := range conns {
		writers[i] = newUDPBatchWriter(pc)
	}

	now := time.Now().UnixNano()
	c.udpMu.Lock()
	c.udpLink = l
	c.udpConns = conns
	c.udpWriters = writers
	c.udpReorder = rb
	c.udpCalib = cal
	haveCalib, calWin, calMaxWire := c.haveCalib, c.calWin, c.calMaxWire
	c.udpMu.Unlock()
	c.udpLastTX.Store(now)
	c.udpLastRX.Store(now)

	if haveCalib {
		if err := l.SetWindow(calWin, calMaxWire); err != nil {
			c.logger.Warn("tsubasa: replay calibrated window: ", err)
		} else if err := c.udpWriteLink(conns, l, l.EncodeShapeCfg(calWin, calMaxWire)); err != nil {
			c.logger.Debug("tsubasa: replay shapecfg: ", err)
		}
	}

	c.setReady(true, "udp", nil)
	c.streamsAfterHandshake()

	// Send an initial keepalive / FEC config so the server knows our presence.
	_ = c.udpWriteLink(conns, l, l.Keepalive())
	if c.cfg.FEC.Enabled {
		_ = c.udpWriteLink(conns, l, l.EncodeFecCfg(c.cfg.FEC.minR(), 0))
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(conns)+1)
	for pathID, pc := range conns {
		wg.Add(1)
		go func(pid int, conn net.Conn) {
			defer wg.Done()
			for {
				err := c.pumpUDPWire(sesCtx, conn, conns, l, rb, cal)
				if err == nil || sesCtx.Err() != nil {
					return
				}
				if pid == 0 {
					select {
					case errs <- err:
					default:
					}
					return
				}
				backoff := time.NewTimer(200 * time.Millisecond)
				select {
				case <-backoff.C:
				case <-sesCtx.Done():
					backoff.Stop()
					return
				}
			}
		}(pathID, pc)
	}

	if cal != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cal.Run(sesCtx)
		}()
	}

	if c.cfg.FEC.Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.fecLoops(sesCtx, conns, l)
		}()
	}

	if rb != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.reorderLoop(sesCtx, rb)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.ackAndPathLoop(sesCtx, conns, l)
	}()

	if c.cfg.Autotune > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.autotuneLoop(sesCtx)
		}()
	}

	var fbMu sync.Mutex
	var fbSC *StreamConn
	var fbLink *Link

	wg.Add(1)
	go func() {
		defer wg.Done()
		sc, link, err := c.keepaliveAndFailoverLoop(sesCtx, conns, l)
		if sc != nil && link != nil {
			fbMu.Lock()
			fbSC = sc
			fbLink = link
			fbMu.Unlock()
			select {
			case errs <- nil:
			default:
			}
			return
		}
		if err != nil && sesCtx.Err() == nil {
			select {
			case errs <- err:
			default:
			}
		}
	}()

	if c.reportInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.statusReportLoop(sesCtx)
		}()
	}

	var sessionErr error
	select {
	case <-c.ctx.Done():
	case sessionErr = <-errs:
	}
	sesCancel()
	for _, conn := range conns {
		_ = conn.Close()
	}
	wg.Wait()

	c.udpMu.Lock()
	c.udpLink = nil
	c.udpConns = nil
	c.udpWriters = nil
	c.udpReorder = nil
	c.udpCalib = nil
	c.udpMu.Unlock()

	fbMu.Lock()
	outSC, outLink := fbSC, fbLink
	fbMu.Unlock()
	if c.ctx.Err() != nil && outSC != nil {
		_ = outSC.Close()
		outSC = nil
		outLink = nil
	}
	return true, outSC, outLink, sessionErr
}

func (c *Client) udpWrite(conn net.Conn, sealed []byte) (int, error) {
	c.udpLastTX.Store(time.Now().UnixNano())
	return conn.Write(c.wrapUDP(sealed))
}

func (c *Client) udpWriteLink(conns []net.Conn, l *Link, sealed []byte) error {
	if len(conns) == 0 {
		return net.ErrClosed
	}
	var idx int
	if len(conns) > 1 && len(sealed) >= 12 {
		meta := ParseCounter(binary.BigEndian.Uint64(sealed[4:12]))
		if int(meta.Path) < len(conns) {
			idx = int(meta.Path)
		}
	}
	_, err := c.udpWrite(conns[idx], sealed)
	return err
}

func (c *Client) pumpUDPWire(ctx context.Context, conn net.Conn, conns []net.Conn, l *Link, rb *ReorderBuffer, cal *Calibrator) error {
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stopCancel()

	rxBuf := make([]byte, 0, maxDatagram)
	if br := newUDPBatchReader(conn); br != nil {
		for {
			n, err := br.readBatch()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			now := time.Now()
			decoded := false
			for i := 0; i < n; i++ {
				if c.handleUDPDatagram(&rxBuf, br.packet(i), now, conns, l, rb, cal) {
					decoded = true
				}
			}
			if decoded {
				c.udpLastRX.Store(now.UnixNano())
			}
		}
	}

	buf := make([]byte, maxDatagram)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		now := time.Now()
		if c.handleUDPDatagram(&rxBuf, buf[:n], now, conns, l, rb, cal) {
			c.udpLastRX.Store(now.UnixNano())
		}
	}
}

func (c *Client) handleUDPDatagram(rxBuf *[]byte, raw []byte, now time.Time, conns []net.Conn, l *Link, rb *ReorderBuffer, cal *Calibrator) bool {
	pkt, err := c.unwrapUDP(raw)
	if err != nil {
		return false
	}
	evs, _, nextBuf, err := l.DecodeOnInto(*rxBuf, pkt, now, c.onStreamRaw)
	*rxBuf = nextBuf
	if err != nil {
		return false
	}
	for _, ev := range evs {
		switch ev.Type {
		case EventData:
			c.deliverUDPInbound(rb, ev)
		case EventProbe:
			if cal != nil {
				cal.OnProbe(ev.Gen, ev.ProbeSize)
			}
		case EventProbeReq:
			for _, spec := range ev.Specs {
				for i := 0; i < int(spec.Count); i++ {
					if p, perr := l.EncodeProbe(ev.Gen, int(spec.Size)); perr == nil {
						_ = c.udpWriteLink(conns, l, p)
					}
				}
			}
		case EventShapeCfg:
			if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
				c.logger.Debug("tsubasa: ignore shapecfg: ", err)
			}
		case EventFecCfg:
			l.SetRedundancy(ev.Redundancy)
			l.SetEgressLoss(ev.LossPPM)
		case EventNack:
			for _, w := range l.AnswerNack(ev.Nacks) {
				_ = c.udpWriteLink(conns, l, w)
			}
		case EventStream:
			c.onStream(ev)
		}
	}
	return true
}

func (c *Client) deliverUDPInbound(rb *ReorderBuffer, ev Event) {
	c.udpReorderM.Lock()
	var pkts [][]byte
	if rb != nil && ev.Ordered {
		now := time.Now()
		pkts = rb.Push(ev.Seq, ev.Data, now)
		pkts = append(pkts, rb.Flush(now)...)
	} else {
		pkts = [][]byte{ev.Data}
	}
	c.udpReorderM.Unlock()

	if len(pkts) > 0 {
		c.emitInboundPackets(pkts)
	}
}

func (c *Client) reorderLoop(ctx context.Context, rb *ReorderBuffer) {
	t := time.NewTicker(c.cfg.reorderHold() / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.udpReorderM.Lock()
			pkts := rb.Flush(time.Now())
			c.udpReorderM.Unlock()
			if len(pkts) > 0 {
				c.emitInboundPackets(pkts)
			}
		}
	}
}

func (c *Client) emitInboundPackets(pkts [][]byte) {
	if len(pkts) > 0 {
		c.touchDataActivity()
	}
	headroom := c.handler.FrontHeadroom()
	buffers := make([]*buf.Buffer, len(pkts))
	for i, pkt := range pkts {
		buffers[i] = makeInboundBuffer(pkt, headroom)
	}
	_ = c.handler.WriteInboundBuffers(buffers)
}

func (c *Client) fecLoops(ctx context.Context, conns []net.Conn, l *Link) {
	flushT := time.NewTicker(c.cfg.FEC.flushInterval())
	adaptT := time.NewTicker(c.cfg.FEC.adaptInterval())
	defer flushT.Stop()
	defer adaptT.Stop()

	var harqT *time.Ticker
	var harqC <-chan time.Time
	if c.cfg.FEC.HARQ {
		harqT = time.NewTicker(harqScanInterval)
		harqC = harqT.C
		defer harqT.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-flushT.C:
			for _, w := range l.Flush() {
				_ = c.udpWriteLink(conns, l, w)
			}
		case <-adaptT.C:
			loss, symbols := l.InboundLossSample()
			k := int(l.PeerGenerationSize() + 0.5)
			minR := c.cfg.FEC.minR()
			if am := int(c.autoFecMin.Load()); am > 0 {
				minR = am
			}
			r := c.cfg.FEC.redundancyFor(loss, symbols, k, minR)
			ppm := int(loss * 1_000_000)
			_ = c.udpWriteLink(conns, l, l.EncodeFecCfg(r, ppm))
		case <-harqC:
			for _, w := range l.NackScan() {
				_ = c.udpWriteLink(conns, l, w)
			}
		}
	}
}

func (c *Client) ackAndPathLoop(ctx context.Context, conns []net.Conn, l *Link) {
	ticks := 0
	every := max(int(pathAckInterval/pathTick), 1)
	t := time.NewTicker(pathTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ticks++
			for _, w := range l.PathProbes() {
				_ = c.udpWriteLink(conns, l, w)
			}
			if ticks >= every && l.Received() {
				ticks = 0
				for _, w := range l.EncodeAcks() {
					_ = c.udpWriteLink(conns, l, w)
				}
			}
		}
	}
}

func (c *Client) keepaliveAndFailoverLoop(ctx context.Context, conns []net.Conn, l *Link) (*StreamConn, *Link, error) {
	checkEvery := min(c.keepalive, time.Second)
	var aw *autoWire
	if c.transport == "auto" {
		aw = newAutoWire(c.autoWireLossTrigger, c.autoWireSilentTrigger, c.autoWireProbeWait)
		if c.autoWireSilentTrigger > 0 {
			checkEvery = min(checkEvery, max(c.autoWireSilentTrigger/2, 25*time.Millisecond))
		}
		if c.autoWireProbeWait > 0 {
			checkEvery = min(checkEvery, max(c.autoWireProbeWait/2, 25*time.Millisecond))
		}
	}
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	lastKA := time.Now()
	lastSample := time.Now()
	failover := c.cfg.failover()

	var probeMu sync.Mutex
	var probeCancel context.CancelFunc
	var probeSC *StreamConn
	var probeLink *Link
	var probeWg sync.WaitGroup
	stopProbe := func() {
		probeMu.Lock()
		cancel := probeCancel
		sc := probeSC
		probeCancel = nil
		probeSC = nil
		probeLink = nil
		probeMu.Unlock()
		if cancel != nil {
			cancel()
		}
		if sc != nil {
			_ = sc.Close()
		}
		probeWg.Wait()
	}
	defer stopProbe()

	for {
		select {
		case <-ctx.Done():
			return nil, nil, nil
		case now := <-t.C:
			lastTX := time.Unix(0, c.udpLastTX.Load())
			lastRX := time.Unix(0, c.udpLastRX.Load())
			if now.Sub(lastKA) >= c.keepalive {
				lastKA = now
				_ = c.udpWriteLink(conns, l, l.Keepalive())
			}
			loss, symbols := l.InboundLossSample()
			if now.Sub(lastSample) >= residualSampleInterval {
				lastSample = now
				c.resWin.Record(now, l.nDelivered.Load(), l.nRecovered.Load(), loss, symbols > 0)
			}
			if aw != nil {
				effLoss := loss
				effLossValid := symbols >= 50
				if c.cfg.FEC.Enabled {
					effLoss, effLossValid = c.resWin.Evaluate(now, l.nDelivered.Load(), l.nRecovered.Load(), loss, symbols > 0)
				}
				probeMu.Lock()
				probeUp := probeSC != nil
				probeMu.Unlock()
				switch aw.step(now, effLoss, effLossValid, now.Sub(lastRX), now.Sub(lastTX), probeUp) {
				case wireActStartProbe:
					stopProbe()
					probeCtx, cancel := context.WithTimeout(ctx, aw.probeWait)
					probeMu.Lock()
					probeCancel = cancel
					probeMu.Unlock()
					probeWg.Add(1)
					go func(pctx context.Context, pcancel context.CancelFunc) {
						defer probeWg.Done()
						defer pcancel()
						sc, link, err := c.dialTCPHandshake(pctx)
						if err != nil {
							return
						}
						probeMu.Lock()
						if pctx.Err() == nil && probeCancel != nil && probeSC == nil {
							probeSC = sc
							probeLink = link
							sc = nil
						}
						probeMu.Unlock()
						if sc != nil {
							_ = sc.Close()
						}
					}(probeCtx, cancel)
				case wireActSwitchFallback:
					probeMu.Lock()
					sc, link := probeSC, probeLink
					cancel := probeCancel
					probeSC = nil
					probeLink = nil
					probeCancel = nil
					probeMu.Unlock()
					if cancel != nil {
						cancel()
					}
					probeWg.Wait()
					if sc != nil && link != nil {
						if c.logger != nil {
							c.logger.Info("tsubasa: UDP degraded in auto mode, switching to TCP/TLS fallback")
						}
						return sc, link, nil
					}
				case wireActStopProbe:
					stopProbe()
				}
			}
			if (aw == nil || aw.st != wireProbing) && lastTX.After(lastRX) && now.Sub(lastRX) >= failover && now.Sub(lastTX) < failover {
				return nil, nil, errors.New("tsubasa: inbound silence timeout, reconnecting")
			}
		}
	}
}

func (c *Client) statusReportLoop(ctx context.Context) {
	if c.reportInterval <= 0 || c.logger == nil {
		return
	}
	t := time.NewTicker(c.reportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.logger.Info(c.Status().Format())
		}
	}
}

func (c *Client) dialTCPHandshake(ctx context.Context) (*StreamConn, *Link, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, streamHandshakeTimeout)
	defer cancelDial()
	rawConn, err := c.dialer.DialContext(dialCtx, N.NetworkTCP, c.server)
	if err != nil {
		return nil, nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	fail := func(ferr error) (*StreamConn, *Link, error) {
		stopCancel()
		_ = rawConn.Close()
		return nil, nil, ferr
	}
	if c.tlsConfig != nil {
		tlsConn, tlsErr := tls.ClientHandshake(dialCtx, rawConn, c.tlsConfig)
		if tlsErr != nil {
			return fail(tlsErr)
		}
		rawConn = tlsConn
	}
	sc := NewStreamConn(rawConn, maxDatagram)
	if deadline, ok := dialCtx.Deadline(); ok {
		if err := rawConn.SetDeadline(deadline); err != nil {
			return fail(err)
		}
	}

	init, err := c.cfg.newInitiator()
	if err != nil {
		return fail(err)
	}
	hello, err := init.Hello()
	if err != nil {
		return fail(err)
	}
	if err := sc.WriteMsg(hello); err != nil {
		return fail(err)
	}
	hsBuf := make([]byte, maxDatagram)
	n, err := sc.ReadMsg(hsBuf)
	if err != nil {
		return fail(err)
	}
	sess, err := init.Finish(hsBuf[:n])
	if err != nil {
		return fail(err)
	}
	l, err := NewLink(sess, Window{}, MaxUDPPayload, PolicyAuto)
	if err != nil {
		return fail(err)
	}
	l.SetLossless()

	if l.PQPending() {
		first, pqErr := l.PQInitiate()
		if pqErr != nil {
			return fail(pqErr)
		}
		for _, w := range first {
			if err := sc.WriteMsg(w); err != nil {
				return fail(err)
			}
		}
		for l.PQPending() {
			if err := l.PQErr(); err != nil {
				return fail(err)
			}
			pn, err := sc.ReadMsg(hsBuf)
			if err != nil {
				return fail(err)
			}
			evs, err := l.Decode(hsBuf[:pn])
			if err != nil {
				continue
			}
			for _, ev := range evs {
				if ev.Type == EventReply {
					for _, w := range ev.Reply {
						if err := sc.WriteMsg(w); err != nil {
							return fail(err)
						}
					}
				}
			}
		}
	}
	if !stopCancel() {
		_ = rawConn.Close()
		return nil, nil, ctx.Err()
	}
	if err := rawConn.SetDeadline(time.Time{}); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	return sc, l, nil
}

func (c *Client) runTCPSession() (bool, net.Conn, *Link, error) {
	return c.runTCPSessionWith(nil, nil)
}

func (c *Client) runTCPSessionWith(sc *StreamConn, l *Link) (bool, net.Conn, *Link, error) {
	if sc == nil || l == nil {
		var err error
		sc, l, err = c.dialTCPHandshake(c.ctx)
		if err != nil {
			return false, nil, nil, err
		}
	}

	c.tcpMu.Lock()
	c.tcpConn = sc
	c.tcpLink = l
	c.tcpMu.Unlock()
	transportName := "tcp"
	if c.transport == "auto" {
		transportName = "tcp-fallback"
	}
	c.setReady(true, transportName, nil)
	c.logger.Info("tsubasa: TCP/TLS session ", l.ID(), " -> ", c.server, " up (transport=", transportName, ", pq=", l.sess.Upgraded(), ")")

	sesCtx, sesCancel := context.WithCancel(c.ctx)
	stopCancel := context.AfterFunc(sesCtx, func() { _ = sc.Close() })
	pulse := startStreamPulse(0, sesCtx.Done(), l, sc, func(silent time.Duration) {
		_ = sc.Close()
	})
	var bgWg sync.WaitGroup
	var promoMu sync.Mutex
	var promoConn net.Conn
	var promoLink *Link

	if c.reportInterval > 0 {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			c.statusReportLoop(sesCtx)
		}()
	}
	if c.transport == "auto" && c.autoUDPProbeMin > 0 {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			delay := c.autoUDPProbeMin
			for {
				t := time.NewTimer(delay)
				select {
				case <-t.C:
				case <-sesCtx.Done():
					t.Stop()
					return
				}
				probeCtx, probeCancel := context.WithTimeout(sesCtx, c.autoUDPTimeout)
				conn0, udpLink, perr := c.dialUDPHandsake(probeCtx)
				probeCancel()
				if perr != nil {
					if sesCtx.Err() != nil {
						return
					}
					delay = min(delay*2, max(c.autoUDPProbeMax, c.autoUDPProbeMin))
					continue
				}
				if sesCtx.Err() != nil {
					_ = conn0.Close()
					return
				}
				promoMu.Lock()
				if promoConn == nil {
					promoConn = conn0
					promoLink = udpLink
				} else {
					_ = conn0.Close()
				}
				promoMu.Unlock()
				c.logger.Info("tsubasa: UDP recovered during TCP fallback, switching back to UDP")
				sesCancel()
				_ = sc.Close()
				return
			}
		}()
	}

	cleanup := func() {
		sesCancel()
		stopCancel()
		_ = sc.Close()
		pulse.wait()
		bgWg.Wait()
		c.tcpMu.Lock()
		c.tcpConn = nil
		c.tcpLink = nil
		c.tcpMu.Unlock()
	}

	readBuf := make([]byte, maxDatagram)
	var readErr error
	for {
		rn, err := sc.ReadMsg(readBuf)
		if err != nil {
			readErr = err
			break
		}
		evs, err := l.Decode(readBuf[:rn])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		var pkts [][]byte
		for _, ev := range evs {
			if ev.Type == EventData {
				pkts = append(pkts, ev.Data)
			}
		}
		if len(pkts) > 0 {
			c.emitInboundPackets(pkts)
		}
	}

	cleanup()
	promoMu.Lock()
	pConn, pLink := promoConn, promoLink
	promoMu.Unlock()
	if pConn != nil {
		if c.ctx.Err() != nil {
			_ = pConn.Close()
			return true, nil, nil, nil
		}
		return true, pConn, pLink, nil
	}
	return true, nil, nil, readErr
}

func (c *Client) WritePacketBuffers(packetBuffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(packetBuffers)
	if len(packetBuffers) > 0 {
		c.touchDataActivity()
	}

	c.udpMu.Lock()
	ul := c.udpLink
	conns := c.udpConns
	writers := c.udpWriters
	c.udpMu.Unlock()
	if ul != nil && len(conns) > 0 {
		if !c.cfg.CC && len(packetBuffers) > 1 && len(writers) > 0 && writers[0] != nil {
			var wires [][]byte
			var paths []int
			for _, pb := range packetBuffers {
				ws, err := ul.Encode(pb.Bytes())
				if err != nil {
					continue
				}
				for _, w := range ws {
					idx := 0
					if len(conns) > 1 && len(w) >= 12 {
						meta := ParseCounter(binary.BigEndian.Uint64(w[4:12]))
						if int(meta.Path) < len(conns) {
							idx = int(meta.Path)
						}
					}
					wires = append(wires, c.wrapUDP(w))
					paths = append(paths, idx)
				}
			}
			if len(wires) > 0 {
				c.udpLastTX.Store(time.Now().UnixNano())
				start := 0
				for start < len(wires) {
					pIdx := paths[start]
					end := start + 1
					for end < len(wires) && paths[end] == pIdx {
						end++
					}
					batch := wires[start:end]
					if pIdx < len(writers) && writers[pIdx] != nil {
						if err := writers[pIdx].writeBatch(batch, nil, false); err != nil {
							return err
						}
					} else {
						conn := conns[pIdx]
						for _, w := range batch {
							if _, err := conn.Write(w); err != nil {
								return err
							}
						}
					}
					start = end
				}
			}
			return nil
		}
		for _, pb := range packetBuffers {
			wires, err := ul.Encode(pb.Bytes())
			if err != nil {
				continue
			}
			for _, w := range wires {
				if c.cfg.CC && c.pacer != nil {
					rate := ul.PacingRate()
					c.pacerMu.Lock()
					drop := c.pacer.Pace(rate, len(w), maxPaceWait)
					c.pacerMu.Unlock()
					if drop {
						continue
					}
				}
				if err := c.udpWriteLink(conns, ul, w); err != nil {
					return err
				}
			}
		}
		return nil
	}

	c.tcpMu.Lock()
	tl := c.tcpLink
	tc := c.tcpConn
	c.tcpMu.Unlock()
	if tl != nil && tc != nil {
		for _, pb := range packetBuffers {
			wires, err := tl.Encode(pb.Bytes())
			if err != nil {
				continue
			}
			for _, w := range wires {
				if err := tc.WriteMsg(w); err != nil {
					return err
				}
			}
		}
		return nil
	}

	return E.New("tsubasa: endpoint is not ready")
}

// StreamsAvailable reports whether the active UDP session supports reliable streams.
func (c *Client) StreamsAvailable() bool {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	return l != nil && l.Has(CapStream)
}

// DatagramsAvailable reports whether the active UDP session supports datagrams on streams.
func (c *Client) DatagramsAvailable() bool {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	return l != nil && l.Has(CapStream) && l.Has(CapDatagram)
}

const udpStreamPrefix = "udp:"

var ErrNoStreams = errors.New("tsubasa: server does not support streams")

func (c *Client) OpenStream(addr string) (net.Conn, error) {
	if !c.StreamsAvailable() {
		return nil, ErrNoStreams
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	st, err := cs.Open(addr)
	if err == nil {
		c.touchDataActivity()
	}
	return st, err
}

func (c *Client) OpenUDP(addr string) (*rstream.Stream, error) {
	if !c.DatagramsAvailable() {
		return nil, ErrNoStreams
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	st, err := cs.Open(udpStreamPrefix + addr)
	if err == nil {
		c.touchDataActivity()
	}
	return st, err
}

func (c *Client) streamConn() *rstream.Conn {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if c.streams != nil {
		select {
		case <-c.streams.Done():
			c.streams.Wait()
			c.saveStreamResumeLocked(c.streams)
			c.streams = nil
			c.streamRef.Store(nil)
		default:
			return c.streams
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	token := binary.BigEndian.Uint32(tb[:])
	var initRTT time.Duration
	var linkLoss float64
	c.udpMu.Lock()
	if c.udpLink != nil {
		initRTT = c.udpLink.MinRTT()
		linkLoss = c.udpLink.Loss()
	}
	c.udpMu.Unlock()
	if initRTT == 0 {
		initRTT = time.Duration(c.udpHandshakeRTT.Load())
	}
	var resumeCopy *rstream.Resume
	if c.lastResume != nil {
		r := *c.lastResume
		if linkLoss > r.Seen {
			r.Seen = linkLoss
		}
		resumeCopy = &r
	} else if linkLoss > 0 {
		resumeCopy = &rstream.Resume{Seen: linkLoss}
	}
	conn := rstream.New(rstream.Config{
		Client:      true,
		Send:        func(p []byte) error { return c.sendStream(token, p) },
		SendBatch:   func(pkts [][]byte) error { return c.sendStreamBatch(token, pkts) },
		MaxPacket:   c.maxStreamPacket,
		InitialRTT:  initRTT,
		Resume:      resumeCopy,
		IdleTimeout: streamIdle,
		Keepalive:   streamKeepalive,
		TailRepair:  !c.cfg.NoTailRepair,
		Logf:        c.logf,
	})
	c.streams = conn
	c.streamTk = token
	c.streamRef.Store(&clientStreamRef{conn: conn, token: token})
	traceStream(c.logger, "client "+c.server.String(), conn)
	return conn
}

func (c *Client) saveStreamResumeLocked(cs *rstream.Conn) {
	st := cs.Stats()
	r := &rstream.Resume{
		Bandwidth: st.Bandwidth,
		MinRTT:    st.MinRTT,
		Seen:      st.PacketLoss,
	}
	if st.Loss >= 0 {
		r.Loss = st.Loss
	}
	if r.Bandwidth > 0 || r.MinRTT > 0 || r.Loss > 0 || r.Seen > 0 {
		c.lastResume = r
	}
}

func (c *Client) logf(format string, args ...any) {
	if c.logger != nil {
		c.logger.Debug(fmt.Sprintf(format, args...))
	}
}

func (c *Client) maxStreamPacket() int {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	if l == nil {
		return 0
	}
	return l.MaxStreamPayload()
}

func (c *Client) sendStream(token uint32, p []byte) error {
	c.udpMu.Lock()
	l := c.udpLink
	conns := c.udpConns
	c.udpMu.Unlock()
	if l == nil || len(conns) == 0 {
		return ErrNoStreams
	}
	headroom := 0
	if c.obf != nil {
		headroom = ObfsOverhead
	}
	bp := c.txBufPool.Get().(*[]byte)
	wire, path, err := l.EncodeStreamInto(*bp, headroom, token, p)
	if err != nil {
		c.txBufPool.Put(bp)
		return err
	}
	*bp = wire[:0]
	if c.obf != nil {
		wire = c.obf.WrapInPlace(wire)
	}
	idx := 0
	if int(path) < len(conns) {
		idx = int(path)
	}
	c.udpLastTX.Store(time.Now().UnixNano())
	_, err = conns[idx].Write(wire)
	c.txBufPool.Put(bp)
	return err
}

func (c *Client) sendStreamBatch(token uint32, pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	c.udpMu.Lock()
	l := c.udpLink
	conns := c.udpConns
	writers := c.udpWriters
	c.udpMu.Unlock()
	if l == nil || len(conns) == 0 {
		return ErrNoStreams
	}
	headroom := 0
	if c.obf != nil {
		headroom = ObfsOverhead
	}
	sp := c.txSlabPool.Get().(*[]byte)
	slab := *sp
	est := len(pkts) * 1600
	if cap(slab) < est {
		slab = make([]byte, est)
	} else {
		slab = slab[:cap(slab)]
	}
	wires := make([][]byte, 0, len(pkts))
	paths := make([]int, 0, len(pkts))
	off := 0
	var firstErr error
	for _, p := range pkts {
		var dst []byte
		rem := len(slab) - off
		usedSlab := rem >= headroom+len(p)+128
		if usedSlab {
			dst = slab[off:off]
		}
		w, path, err := l.EncodeStreamInto(dst, headroom, token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if usedSlab && len(w) > 0 && &w[0] == &slab[off] {
			off += len(w)
		}
		if c.obf != nil {
			w = c.obf.WrapInPlace(w)
		}
		idx := 0
		if int(path) < len(conns) {
			idx = int(path)
		}
		wires = append(wires, w)
		paths = append(paths, idx)
	}
	if len(wires) == 0 {
		*sp = slab[:0]
		c.txSlabPool.Put(sp)
		return firstErr
	}
	c.udpLastTX.Store(time.Now().UnixNano())
	start := 0
	for start < len(wires) {
		pIdx := paths[start]
		end := start + 1
		for end < len(wires) && paths[end] == pIdx {
			end++
		}
		batch := wires[start:end]
		if pIdx < len(writers) && writers[pIdx] != nil {
			segment := true
			if ref := c.streamRef.Load(); ref != nil && ref.conn != nil {
				segment = ref.conn.PacketLoss() < segmentMaxLoss
			}
			err := writers[pIdx].writeBatch(batch, nil, segment)
			if rerr := writers[pIdx].takeRefusal(); rerr != nil && c.logger != nil {
				c.logger.Debug("tsubasa: UDP GSO refused (", rerr, "), falling back to sendmmsg")
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		} else {
			conn := conns[pIdx]
			for _, w := range batch {
				if _, err := conn.Write(w); err != nil && firstErr == nil {
					firstErr = err
					break
				}
			}
		}
		start = end
	}
	*sp = slab[:0]
	c.txSlabPool.Put(sp)
	return firstErr
}

func (c *Client) onStream(ev Event) {
	c.onStreamRaw(ev.Token, ev.Data)
}

func (c *Client) onStreamRaw(token uint32, data []byte) {
	if ref := c.streamRef.Load(); ref != nil && ref.token == token {
		ref.conn.Receive(data)
	}
}

func (c *Client) streamsAfterHandshake() {
	ok := c.StreamsAvailable()
	c.streamMu.Lock()
	cs := c.streams
	if cs != nil && !ok {
		c.streams = nil
		c.streamRef.Store(nil)
	}
	c.streamMu.Unlock()
	if cs == nil {
		return
	}
	if !ok {
		cs.Close()
		cs.Wait()
		c.streamMu.Lock()
		c.saveStreamResumeLocked(cs)
		c.streamMu.Unlock()
		return
	}
	cs.Ping()
}

func (c *Client) closeStreams() {
	c.streamMu.Lock()
	cs := c.streams
	c.streams = nil
	c.streamRef.Store(nil)
	c.streamMu.Unlock()
	if cs != nil {
		cs.Close()
		cs.Wait()
		c.streamMu.Lock()
		c.saveStreamResumeLocked(cs)
		c.streamMu.Unlock()
	}
}

var _ atomic.Bool
