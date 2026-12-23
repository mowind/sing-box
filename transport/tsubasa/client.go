package tsubasa

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/transport/tsubasa/cc"
	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	pqTickInterval         = 250 * time.Millisecond
	pqHandshakeTimeout     = 10 * time.Second
	autoUDPTimeout         = 8 * time.Second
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
	Servers        []M.Socksaddr
	TLSConfig      tls.Config
	Transport      string // "udp" (default), "tcp", "auto"
	Config         Config
	ViaPSK         []byte // when set, the client is carried over another relay with this pre-shared key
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
	servers              []M.Socksaddr
	serverIdx            atomic.Int32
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
	autoUDPRetryCooldown time.Duration
	drainQuiet           time.Duration
	drainMaxLinger       time.Duration
	drainCheckInterval   time.Duration
	handler              ClientHandler
	resWin               *residualWindow
	diag                 *LossDiag
	pacer                *cc.Pacer
	pacerMu              sync.Mutex
	autotuneSettle       time.Duration
	autotuneMeasure      time.Duration
	autotuneWatch        time.Duration
	recent               RecentScore // how the session has been in the last two minutes
	useFakeTCP           atomic.Bool
	probeOK              atomic.Bool
	autoWireState        *autoWire
	upBytes              atomic.Uint64
	downBytes            atomic.Uint64
	silence              chan *Link
	asked                chan struct{}
	askedOnce            sync.Once
	madeIn               map[int]time.Duration
	chain                *Client
	hsMu                 sync.Mutex
	exp                  explorer
	rateOnce             sync.Once
	rateLine             *rateLine

	mu               sync.Mutex
	dial             map[string]*dialPlan
	dialPick         func(int) int // tests: choose a port in a static range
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
	began            uint16
	wayOut           net.IP
	sessionOf        string
	lastHS           time.Time
	lastTX           time.Time
	reading          *Link
	tun              wireConn

	// Active UDP session state
	udpMu           sync.Mutex
	udpLink         *Link
	udpWire         wireConn
	udpFakeTCP      bool
	udpConns        []net.Conn
	udpWriters      []*udpBatchWriter
	udpReorder      *ReorderBuffer
	udpReorderM     sync.Mutex
	udpCalib        *Calibrator
	udpLastTX       atomic.Int64
	udpLastRX       atomic.Int64
	udpHandshakeRTT atomic.Int64
	haveCalib       bool
	calWin          Window
	calMaxWire      int
	calFakeTCP      bool
	udpSesDone      <-chan struct{}

	// Active TCP/TLS session state
	tcpMu   sync.Mutex
	tcpLink *Link
	tcpConn *StreamConn

	hopsMu sync.Mutex
	hops   map[int]HopStatus

	// Reliable stream mux over UDP
	streamMu     sync.Mutex
	streams      *rstream.Conn
	streamTk     uint32
	streamRef    atomic.Pointer[clientStreamRef]
	streamServer string
	lastResume   *cc.Resume

	txBufPool  sync.Pool
	txSlabPool sync.Pool
}

type clientStreamRef struct {
	conn  *rstream.Conn
	token uint32
}

func NewClient(options ClientOptions) (*Client, error) {
	tp := options.Transport
	if tp == "" {
		tp = "udp"
	}
	switch tp {
	case "udp", "tcp", "auto", "faketcp", "faketcp-auto":
	default:
		return nil, E.New("tsubasa: invalid transport: ", tp)
	}
	cfg := options.Config
	switch {
	case tp == "faketcp":
		if cfg.Transport == "" || cfg.Transport == "udp" {
			cfg.Transport = "faketcp"
		}
	case tp == "faketcp-auto":
		if cfg.Transport == "" || cfg.Transport == "udp" {
			cfg.Transport = "auto"
		}
	case tp == "udp":
		if cfg.Transport == "faketcp" {
			tp = "faketcp"
		}
	case tp == "tcp" || tp == "auto":
		if cfg.Transport == "faketcp" {
			cfg.Transport = "udp"
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Look != "" && cfg.LookName == "" {
		return nil, E.New("tsubasa: a look needs the server name to ask for (LookName)")
	}
	if cfg.Look == "tls" && tp != "tcp" && tp != "faketcp" {
		return nil, errLookNeedsStream
	}
	if options.Keepalive <= 0 {
		options.Keepalive = 15 * time.Second
	}
	if options.ReportInterval < 0 {
		return nil, E.New("tsubasa: report_interval must not be negative")
	}
	ctx, cancel := context.WithCancel(options.Context)
	servers := make([]M.Socksaddr, 0, len(options.Servers)+1)
	for _, s := range options.Servers {
		if s.IsValid() {
			servers = append(servers, s)
		}
	}
	if len(servers) == 0 && options.Server.IsValid() {
		servers = append(servers, options.Server)
	}
	if len(servers) == 0 {
		cancel()
		return nil, E.New("tsubasa: missing server address")
	}
	var chain *Client
	if options.ViaPSK != nil {
		port := NewCarryPort()
		hopCfg := cfg
		hopCfg.PSK = options.ViaPSK
		hopCfg.Peers = nil
		hopCfg.carry = nil
		hopCfg.bare = true
		hopCfg.noBare = false
		var chainErr error
		chain, chainErr = NewClient(ClientOptions{
			Context:        options.Context,
			Logger:         options.Logger,
			Dialer:         options.Dialer,
			Server:         options.Server,
			Servers:        options.Servers,
			TLSConfig:      options.TLSConfig,
			Transport:      options.Transport,
			Config:         hopCfg,
			Keepalive:      options.Keepalive,
			ReportInterval: options.ReportInterval,
			Handler:        carryApp{port: port},
		})
		if chainErr != nil {
			_ = port.Close()
			cancel()
			return nil, chainErr
		}
		inner := carriedConfig(cfg)
		inner.MaxWire, _ = CarriedSizes(cfg.maxWire())
		inner.carry = port
		inner.wayOutOf = func(*net.UDPAddr) (net.IP, error) {
			return carriedFar.IP, nil
		}
		cfg = inner
	}
	c := &Client{
		ctx:                  ctx,
		cancel:               cancel,
		logger:               options.Logger,
		dialer:               options.Dialer,
		server:               servers[0],
		servers:              servers,
		tlsConfig:            options.TLSConfig,
		transport:            tp,
		cfg:                  cfg,
		obf:                  cfg.newObfuscator(),
		calibrate:            options.Calibrate,
		discoverMTU:          options.DiscoverMTU,
		keepalive:            options.Keepalive,
		reportInterval:       options.ReportInterval,
		autoUDPTimeout:       autoUDPTimeout,
		autoUDPProbeMin:      autoUDPProbeMin,
		autoUDPProbeMax:      autoUDPProbeMax,
		autoUDPRetryCooldown: autoUDPRetryCooldown,
		drainQuiet:           defaultDrainQuiet,
		drainMaxLinger:       defaultDrainMaxLinger,
		drainCheckInterval:   defaultDrainCheck,
		handler:              options.Handler,
		resWin:               newResidualWindow(60 * time.Second),
		diag:                 NewLossDiag(),
		pacer:                cc.NewPacer(0),
		autoWireState:        newAutoWire(),
		madeIn:               make(map[int]time.Duration),
		silence:              make(chan *Link, 1),
		asked:                make(chan struct{}),
		stateUpdated:         make(chan struct{}),
		chain:                chain,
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
	if chain != nil {
		c.server = M.SocksaddrFromNet(carriedFar)
		c.servers = []M.Socksaddr{c.server}
	}
	return c, nil
}

func (c *Client) currentServer() M.Socksaddr {
	if len(c.servers) == 0 {
		return c.server
	}
	idx := int(c.serverIdx.Load()) % len(c.servers)
	if idx < 0 {
		idx = 0
	}
	return c.servers[idx]
}

func (c *Client) advanceServer() M.Socksaddr {
	if len(c.servers) <= 1 {
		return c.currentServer()
	}
	next := int(c.serverIdx.Add(1)) % len(c.servers)
	srv := c.servers[next]
	if c.logger != nil {
		c.logger.Info("tsubasa: failing over to server ", srv)
	}
	return srv
}

func (c *Client) clearHops() {
	c.hopsMu.Lock()
	c.hops = nil
	c.hopsMu.Unlock()
}

// setHops takes what the relay this client is of said of the hops beyond it.
// Its own hop onward, which it calls hop 0, is one past this client's own.
func (c *Client) setHops(hops []HopStatus) {
	tbl := make(map[int]HopStatus, len(hops))
	for _, hs := range hops {
		hs.Hop++
		tbl[hs.Hop] = hs
	}
	c.hopsMu.Lock()
	c.hops = tbl
	c.hopsMu.Unlock()
}

func (c *Client) snapshotHops() []HopStatus {
	c.hopsMu.Lock()
	defer c.hopsMu.Unlock()
	if len(c.hops) == 0 {
		return nil
	}
	out := make([]HopStatus, 0, len(c.hops))
	for _, hs := range c.hops {
		out = append(out, hs)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hop < out[j].Hop
	})
	return out
}

func (c *Client) Start() {
	if c.chain != nil {
		c.chain.Start()
		if c.cfg.carry != nil {
			startCarryPump(c.ctx, c.cfg.carry, c.chain)
		}
	}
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
	if c.cfg.carry != nil {
		_ = c.cfg.carry.Close()
	}
	if c.chain != nil {
		_ = c.chain.Close()
	}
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

// Score is how good a line the session has had in the last two minutes, out of
// a hundred; ok is false while nothing has been measured.
func (c *Client) Score() (points int, ok bool) { return c.recent.Score() }

// ScoreSummary returns the rolling 2-minute score and its verdict.
func (c *Client) ScoreSummary() (int, string, bool) {
	sc, ok := c.recent.Score()
	if !ok {
		return 0, "", false
	}
	return sc, ScoreVerdict(sc), true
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
	if c.transport == "auto" || c.transport == "faketcp-auto" {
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
		Server:    c.currentServer().String(),
		Transport: tp,
		Hops:      c.snapshotHops(),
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
	c.mu.Lock()
	c.udpMu.Lock()
	wire := c.udpWire
	conns := c.udpConns
	c.tun = nil
	c.reading = nil
	c.udpConns = nil
	c.udpWriters = nil
	c.udpLink = nil
	c.udpWire = nil
	c.udpReorder = nil
	c.udpCalib = nil
	c.udpSesDone = nil
	c.udpMu.Unlock()
	c.mu.Unlock()
	if wire != nil {
		_ = wire.Close()
	}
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

type autoProbeResult struct {
	sc         *StreamConn
	conn       wireConn
	link       *Link
	promoteUDP bool
}

func (c *Client) run() {
	defer close(c.loopDone)
	useTCP := c.transport == "tcp"
	useFakeTCP := c.transport == "faketcp"
	var tcpFallbackAt time.Time
	var fakeFallbackAt time.Time
	var promotedConn wireConn
	var promotedLink *Link
	var fallbackSC *StreamConn
	var fallbackFakeConn wireConn
	var fallbackLink *Link
	defer func() {
		if promotedConn != nil {
			_ = promotedConn.Close()
		}
		if fallbackSC != nil {
			_ = fallbackSC.Close()
		}
		if fallbackFakeConn != nil {
			_ = fallbackFakeConn.Close()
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
		c.useFakeTCP.Store(useFakeTCP)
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
			if fallbackFakeConn != nil {
				_ = fallbackFakeConn.Close()
				fallbackFakeConn = nil
				fallbackLink = nil
			}
			if c.transport == "auto" {
				useTCP = false
				tcpFallbackAt = time.Time{}
			}
			if c.transport == "faketcp-auto" {
				useFakeTCP = false
				fakeFallbackAt = time.Time{}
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
			if fallbackFakeConn != nil {
				_ = fallbackFakeConn.Close()
				fallbackFakeConn = nil
				fallbackLink = nil
			}
			if c.transport == "auto" {
				useTCP = false
				tcpFallbackAt = time.Time{}
			}
			if c.transport == "faketcp-auto" {
				useFakeTCP = false
				fakeFallbackAt = time.Time{}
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
			if len(c.servers) > 1 {
				c.advanceServer()
				if c.transport == "auto" {
					useTCP = false
					tcpFallbackAt = time.Time{}
				}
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
		var fb *autoProbeResult
		var err error
		if useFakeTCP && fallbackFakeConn != nil && fallbackLink != nil {
			conn0, l := fallbackFakeConn, fallbackLink
			fallbackFakeConn, fallbackLink = nil, nil
			established, fb, err = c.runDatagramSessionWith(conn0, l, true)
		} else if !useFakeTCP && promotedConn != nil && promotedLink != nil {
			conn0, l := promotedConn, promotedLink
			promotedConn, promotedLink = nil, nil
			established, fb, err = c.runDatagramSessionWith(conn0, l, false)
		} else {
			var timeout time.Duration
			if !useFakeTCP && (c.transport == "auto" || c.transport == "faketcp-auto") {
				timeout = c.autoUDPTimeout
			}
			established, fb, err = c.runDatagramSession(timeout, useFakeTCP)
		}
		if c.ctx.Err() != nil {
			if fb != nil {
				if fb.sc != nil {
					_ = fb.sc.Close()
				}
				if fb.conn != nil {
					_ = fb.conn.Close()
				}
			}
			return
		}
		if fb != nil && fb.promoteUDP && fb.conn != nil && fb.link != nil {
			c.setReady(false, "", nil)
			c.closeStreams()
			promotedConn = fb.conn
			promotedLink = fb.link
			useFakeTCP = false
			fakeFallbackAt = time.Time{}
			backoff = streamReconnectMin
			continue
		}
		if fb != nil && fb.sc != nil && fb.link != nil {
			c.setReady(false, "", nil)
			c.closeStreams()
			fallbackSC = fb.sc
			fallbackLink = fb.link
			useTCP = true
			tcpFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		if fb != nil && fb.conn != nil && fb.link != nil {
			c.setReady(false, "", nil)
			c.closeStreams()
			fallbackFakeConn = fb.conn
			fallbackLink = fb.link
			useFakeTCP = true
			fakeFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		if !established && !useFakeTCP && c.transport == "auto" {
			c.logger.Info("UDP handshake timed out or failed, falling back to TCP/TLS transport")
			c.closeStreams()
			useTCP = true
			tcpFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		if !established && !useFakeTCP && c.transport == "faketcp-auto" {
			c.logger.Info("UDP handshake timed out or failed, falling back to FakeTCP transport")
			c.closeStreams()
			useFakeTCP = true
			fakeFallbackAt = time.Now()
			backoff = streamReconnectMin
			continue
		}
		if c.transport == "faketcp-auto" && useFakeTCP && (!established || (!fakeFallbackAt.IsZero() && time.Since(fakeFallbackAt) >= c.autoUDPRetryCooldown)) {
			useFakeTCP = false
			fakeFallbackAt = time.Time{}
		}
		if len(c.servers) > 1 {
			c.advanceServer()
			if c.transport == "faketcp-auto" {
				useFakeTCP = false
				fakeFallbackAt = time.Time{}
			}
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

func (c *Client) dialUDPHandsake(ctx context.Context) (wireConn, *Link, error) {
	return c.dialDatagramHandshake(ctx, false)
}

func (c *Client) dialDatagramHandshake(ctx context.Context, fakeTCP bool) (wireConn, *Link, error) {
	tun, l, _, err := c.dialDatagramHandshakeWith(ctx, c.currentServer(), fakeTCP)
	if err != nil {
		return nil, nil, err
	}
	c.udpHandshakeRTT.Store(int64(l.HandshakeRTT()))
	return tun, l, nil
}

// dialDatagramHandshakeWith dials a datagram session to server over UDP or
// FakeTCP, choosing the next port and rotating it on failure. It returns the
// port tried.
func (c *Client) dialDatagramHandshakeWith(ctx context.Context, server M.Socksaddr, fakeTCP bool) (wireConn, *Link, uint16, error) {
	key := server.String()
	target := server
	useRange := !fakeTCP
	if port := c.dialStart(key, useRange); port != 0 {
		target.Port = port
	}
	triedPort := target.Port
	cfg := c.wireConfig(fakeTCP)
	tun, l, err := dialHandshakeWith(ctx, c.dialer, target, cfg, c.obf)
	if err != nil {
		if next := c.dialFailedKey(key, triedPort, useRange); next != 0 && c.logger != nil {
			c.logger.Info("tsubasa: no answer on port ", triedPort, ": the next handshake goes to port ", next)
		}
		return nil, nil, triedPort, err
	}
	return tun, l, triedPort, nil
}

// currentTun returns the active UDP wire and its link.
func (c *Client) currentTun() (wireConn, *Link) {
	c.mu.Lock()
	c.udpMu.Lock()
	tun, l := c.udpWire, c.udpLink
	c.udpMu.Unlock()
	c.mu.Unlock()
	return tun, l
}

// writeUDPWire sends one sealed datagram over tun, noting the send time.
func (c *Client) writeUDPWire(tun wireConn, sealed []byte) error {
	c.udpLastTX.Store(time.Now().UnixNano())
	_, err := tun.Write(sealed)
	return err
}

// writeCurrentUDP sends one sealed datagram over whichever wire is active now.
func (c *Client) writeCurrentUDP(sealed []byte) error {
	tun, _ := c.currentTun()
	if tun == nil {
		return errors.New("tsubasa: no active session")
	}
	return c.writeUDPWire(tun, sealed)
}

// currentWireIs says whether tun is still the active UDP wire.
func (c *Client) currentWireIs(tun wireConn) bool {
	c.mu.Lock()
	c.udpMu.Lock()
	same := c.udpWire == tun
	c.udpMu.Unlock()
	c.mu.Unlock()
	return same
}

func (c *Client) runDatagramSession(connectTimeout time.Duration, fakeTCP bool) (bool, *autoProbeResult, error) {
	dialCtx := c.ctx
	var cancelDial context.CancelFunc
	if connectTimeout > 0 {
		dialCtx, cancelDial = context.WithTimeout(c.ctx, connectTimeout)
	}
	start := time.Now()
	conn0, l, err := c.dialDatagramHandshake(dialCtx, fakeTCP)
	if cancelDial != nil {
		cancelDial()
	}
	if err != nil {
		return false, nil, err
	}
	idx := int(c.serverIdx.Load()) % len(c.servers)
	if idx < 0 {
		idx = 0
	}
	c.mu.Lock()
	if c.madeIn == nil {
		c.madeIn = make(map[int]time.Duration)
	}
	c.madeIn[idx] = time.Since(start)
	c.mu.Unlock()
	return c.runDatagramSessionWith(conn0, l, fakeTCP)
}

func (c *Client) runDatagramSessionWith(conn0 wireConn, l *Link, fakeTCP bool) (bool, *autoProbeResult, error) {
	c.resWin.Reset()
	c.clearHops()
	if c.diag != nil {
		c.diag.NewSession()
	}

	sesCtx, sesCancel := context.WithCancel(c.ctx)
	defer sesCancel()

	now := time.Now()
	srv := c.currentServer()
	srvStr := srv.String()

	var rb *ReorderBuffer
	if c.cfg.Reorder {
		rb = NewReorderBuffer(0, c.cfg.reorderDepth(), c.cfg.reorderHold())
		rb.AcceptLate(time.Second)
	}

	var cal *Calibrator
	if c.calibrate {
		calibMaxWire := c.cfg.maxWire()
		if fakeTCP {
			calibMaxWire = max(calibMaxWire-fakeTCPWireOverhead, 256)
		}
		cal = NewCalibrator(CalibSettings{
			MaxWire:     calibMaxWire,
			DiscoverMTU: c.discoverMTU,
			Logger:      c.logger,
		}, func(gen uint32, specs []ProbeSpec) error {
			pl, err := l.EncodeProbeReq(gen, specs)
			if err != nil {
				return err
			}
			return c.writeUDPWire(conn0, pl)
		}, func(win Window, maxWire int) {
			if err := l.SetWindow(win, maxWire); err != nil {
				c.logger.Warn("tsubasa: ignore invalid calibrated window: ", err)
				return
			}
			c.udpMu.Lock()
			c.haveCalib = true
			c.calWin = win
			c.calMaxWire = maxWire
			c.calFakeTCP = fakeTCP
			c.udpMu.Unlock()
			if err := c.writeUDPWire(conn0, l.EncodeShapeCfg(win, maxWire)); err != nil {
				c.logger.Debug("tsubasa: send shapecfg: ", err)
			}
			c.logger.Info("tsubasa: calibrated window [", win.Lo, ",", win.Hi, "] wire_mtu ", maxWire)
		})
	}

	beganPort := uint16(0)
	if srv.IsIP() || c.cfg.ServerPortRange.IsSet() {
		beganPort = srv.Port
		if port := c.dialPortFor(srv.String(), !fakeTCP); port != 0 {
			beganPort = port
		}
	}
	c.mu.Lock()
	c.udpMu.Lock()
	c.began = beganPort
	c.tun = conn0
	c.udpWire = conn0
	c.udpLink = l
	c.udpConns = []net.Conn{wireNetConn{w: conn0}}
	c.udpWriters = nil
	c.udpReorder = rb
	c.udpCalib = cal
	c.udpFakeTCP = fakeTCP
	c.udpSesDone = sesCtx.Done()
	c.reading = nil
	c.sessionOf = srvStr
	c.lastHS = now
	haveCalib, calWin, calMaxWire, calFakeTCP := c.haveCalib, c.calWin, c.calMaxWire, c.calFakeTCP
	c.udpMu.Unlock()
	c.mu.Unlock()
	if ip, err := c.serverWayOut(srv); err == nil {
		c.mu.Lock()
		c.wayOut = ip
		c.mu.Unlock()
	}
	c.udpLastTX.Store(now.UnixNano())

	if haveCalib {
		adjMaxWire := calibratedMaxWire(calMaxWire, calFakeTCP, fakeTCP)
		if err := l.SetWindow(calWin, adjMaxWire); err != nil {
			c.logger.Warn("tsubasa: replay calibrated window: ", err)
		} else if err := c.writeUDPWire(conn0, l.EncodeShapeCfg(calWin, adjMaxWire)); err != nil {
			c.logger.Debug("tsubasa: replay shapecfg: ", err)
		}
	}

	transportName := "udp"
	if fakeTCP {
		transportName = "faketcp"
		if c.transport == "faketcp-auto" {
			transportName = "faketcp-fallback"
		}
	}
	c.setReady(true, transportName, nil)
	c.streamsAfterHandshake()

	if len(c.cfg.Inner) > 0 {
		l.SayAddrs(c.cfg.Inner)
	}
	for _, w := range l.Tell() {
		_ = c.writeUDPWire(conn0, w)
	}

	// Send an initial keepalive / FEC config so the server knows our presence.
	_ = c.writeUDPWire(conn0, l.Keepalive())
	if c.cfg.FEC.Enabled {
		_ = c.writeUDPWire(conn0, l.EncodeFecCfg(c.cfg.FEC.minR(), 0))
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.pumpUDPWire(sesCtx, rb, cal); err != nil && sesCtx.Err() == nil {
			select {
			case errs <- err:
			default:
			}
		}
	}()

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
			c.fecLoops(sesCtx)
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
		c.ackAndPathLoop(sesCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.failoverLoop(sesCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.exploreLoop(sesCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.keepaliveLoop(sesCtx)
	}()

	if c.transport != "tcp" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.watchWayOut(sesCtx)
		}()
	}

	if c.cfg.Hop > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.hopLoop(sesCtx)
		}()
	}

	if c.cfg.Autotune > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.autotuneLoop(sesCtx)
		}()
	}

	var fbMu sync.Mutex
	var fbRes *autoProbeResult

	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := c.keepaliveAndFailoverLoop(sesCtx, fakeTCP)
		if res != nil {
			fbMu.Lock()
			fbRes = res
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

	if c.transport == "faketcp-auto" && fakeTCP && c.autoUDPProbeMin > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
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
				uConn, uLink, perr := c.dialDatagramHandshake(probeCtx, false)
				probeCancel()
				if perr != nil {
					if sesCtx.Err() != nil {
						return
					}
					delay = min(delay*2, max(c.autoUDPProbeMax, c.autoUDPProbeMin))
					continue
				}
				if sesCtx.Err() != nil {
					_ = uConn.Close()
					return
				}
				fbMu.Lock()
				if fbRes == nil {
					fbRes = &autoProbeResult{conn: uConn, link: uLink, promoteUDP: true}
					uConn = nil
				}
				fbMu.Unlock()
				if uConn != nil {
					_ = uConn.Close()
					return
				}
				c.logger.Info("tsubasa: UDP recovered during FakeTCP fallback, switching back to UDP")
				select {
				case errs <- nil:
				default:
				}
				return
			}
		}()
	}

	if c.reportInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.statusReportLoop(sesCtx)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.watchLoop(sesCtx)
	}()

	var sessionErr error
	select {
	case <-c.ctx.Done():
	case sessionErr = <-errs:
	}
	sesCancel()
	wg.Wait()

	c.mu.Lock()
	c.udpMu.Lock()
	curWire := c.tun
	c.tun = nil
	c.reading = nil
	c.udpLink = nil
	c.udpWire = nil
	c.udpConns = nil
	c.udpWriters = nil
	c.udpReorder = nil
	c.udpCalib = nil
	c.udpSesDone = nil
	c.udpMu.Unlock()
	c.mu.Unlock()
	if curWire != nil {
		_ = curWire.Close()
	}
	_ = conn0.Close()

	fbMu.Lock()
	outFB := fbRes
	fbMu.Unlock()
	if c.ctx.Err() != nil && outFB != nil {
		if outFB.sc != nil {
			_ = outFB.sc.Close()
		}
		if outFB.conn != nil {
			_ = outFB.conn.Close()
		}
		outFB = nil
	}
	return true, outFB, sessionErr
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

func (c *Client) pumpUDPWire(ctx context.Context, rb *ReorderBuffer, cal *Calibrator) error {
	var rbLink uint32
	rxBuf := make([]byte, 0, maxDatagram)
	buf := make([]byte, maxDatagram)
	// The read looks up when the reorder buffer gives up the packet it waits
	// for, and once a second otherwise. Its deadline is set when that time
	// changes, on a wire it was not set on, and every 64th read: not for
	// every datagram, which was a clock read and a timer moved for each.
	var (
		armedOn wireConn
		armed   time.Time // the buffer's deadline the read's was set for; zero: a second from then
		left    int       // reads until it is set again
	)
	for {
		if ctx.Err() != nil {
			return nil
		}
		c.mu.Lock()
		c.udpMu.Lock()
		tun, l := c.udpWire, c.udpLink
		c.udpMu.Unlock()
		if tun == nil || l == nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(20 * time.Millisecond):
			}
			continue
		}
		c.reading = l
		c.mu.Unlock()
		done := func() {
			c.mu.Lock()
			if c.reading == l {
				c.reading = nil
			}
			c.mu.Unlock()
		}
		if rb != nil && l.ID() != rbLink {
			c.udpReorderM.Lock()
			rb.Reset()
			c.udpReorderM.Unlock()
			rbLink = l.ID()
		}
		var due time.Time
		if rb != nil {
			c.udpReorderM.Lock()
			due = rb.Deadline()
			c.udpReorderM.Unlock()
		}
		if left == 0 || tun != armedOn || !due.Equal(armed) {
			at := due
			if at.IsZero() {
				at = time.Now().Add(time.Second)
			}
			_ = tun.SetReadDeadline(at)
			armedOn, armed, left = tun, due, 64
		}
		left--
		c.mu.Lock()
		replaced := c.udpWire != tun
		c.mu.Unlock()
		if replaced {
			done()
			continue
		}
		n, err := tun.Read(buf)
		now := time.Now()
		done()
		if err != nil {
			left = 0 // the deadline has passed, or the wire is gone
			if ctx.Err() != nil {
				return nil
			}
			if !c.currentWireIs(tun) {
				c.mu.Lock()
				c.udpMu.Lock()
				current := c.udpWire
				c.udpMu.Unlock()
				c.mu.Unlock()
				if current != nil {
					continue
				}
				return err
			}
			if isTimeoutErr(err) {
				if rb != nil {
					c.udpReorderM.Lock()
					var pkts [][]byte
					rb.Release(now, func(p []byte) { pkts = append(pkts, p) })
					c.udpReorderM.Unlock()
					if len(pkts) > 0 {
						c.emitInboundPackets(pkts)
					}
				}
				continue
			}
			c.logf("tunnel read: %v", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(200 * time.Millisecond):
			}
			c.reconnect(false)
			if !c.currentWireIs(tun) {
				continue
			}
			return err
		}
		if c.handleUDPDatagram(&rxBuf, buf[:n], now, tun, l, rb, cal) {
			c.udpLastRX.Store(now.UnixNano())
		}
	}
}

func (c *Client) handleUDPDatagram(rxBuf *[]byte, raw []byte, now time.Time, tun wireConn, l *Link, rb *ReorderBuffer, cal *Calibrator) bool {
	evs, _, nextBuf, err := l.DecodeOnInto(*rxBuf, raw, now, c.onStreamRaw)
	*rxBuf = nextBuf
	if err != nil {
		return false
	}
	if l.Due() {
		c.askedOnce.Do(func() { close(c.asked) })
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
			respondProbeReq(l, ev.Gen, ev.Specs, func(w []byte) error {
				return c.writeUDPWire(tun, w)
			})
		case EventAnswer:
			if w := l.TellOn(ev.Path); len(w) > 0 {
				_ = c.writeUDPWire(tun, w)
			}
		case EventPorts:
			if l != nil && ev.Ports != nil {
				c.exp.heard(l, ev.Ports)
				if srv := c.currentServer(); srv.IsValid() {
					c.learnPortsKey(srv.String(), ev.Ports)
				}
			}
		case EventShapeCfg:
			if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
				c.logger.Debug("tsubasa: ignore shapecfg: ", err)
			}
		case EventFecCfg:
			l.SetRedundancy(ev.Redundancy)
			l.SetEgressLoss(ev.LossPPM)
		case EventHops:
			c.setHops(ev.Hops)
		case EventNack:
			for _, w := range l.AnswerNack(ev.Nacks) {
				_ = c.writeUDPWire(tun, w)
			}
		case EventStream:
			c.onStream(ev)
		}
	}
	return true
}

func (c *Client) deliverUDPInbound(rb *ReorderBuffer, ev Event) {
	var pkts [][]byte
	emit := func(p []byte) { pkts = append(pkts, p) }
	if rb != nil {
		c.udpReorderM.Lock()
		rb.Push(ev.Seq, ev.Data, time.Now(), emit)
		c.udpReorderM.Unlock()
	} else {
		emit(ev.Data)
	}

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
			var pkts [][]byte
			rb.Release(time.Now(), func(p []byte) { pkts = append(pkts, p) })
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
		for _, pkt := range pkts {
			c.downBytes.Add(uint64(len(pkt)))
		}
	}
	headroom := c.handler.FrontHeadroom()
	buffers := make([]*buf.Buffer, len(pkts))
	for i, pkt := range pkts {
		buffers[i] = makeInboundBuffer(pkt, headroom)
	}
	_ = c.handler.WriteInboundBuffers(buffers)
}

func (c *Client) fecLoops(ctx context.Context) {
	flushT := time.NewTicker(c.cfg.FEC.flushInterval())
	adaptT := time.NewTimer(jittered(c.cfg.FEC.adaptInterval()))
	defer flushT.Stop()
	defer adaptT.Stop()

	var reported fecReported
	var fecLog fecAdaptLog
	var rest calm
	var announced *Link
	var asked fecAsk

	ask := func(l *Link, tun wireConn) {
		w, r, loss, symbols, k := c.cfg.FEC.ask(l, &rest)
		if len(w) > 0 {
			_ = c.writeUDPWire(tun, w)
		}
		if r < 0 {
			return
		}
		asked = fecAsk{
			l:    l,
			of:   c.currentServer().String(),
			rest: r == 0,
			wide: rest.level == calmWide,
			r:    r,
			loss: loss,
		}
		fecLog.report(c.cfg, l, "client", loss, symbols, k, r)
	}
	greet := func(l *Link, tun wireConn) {
		if l == announced {
			return
		}
		announced = l
		if asked.l != nil && asked.of == c.currentServer().String() {
			tellTo(tun, asked.again(l, c.cfg.FEC.minR()))
			asked.l = l
			adaptT.Reset(jittered(c.cfg.FEC.adaptInterval()))
			return
		}
		rest = calm{}
		asked = fecAsk{}
		if c.cfg.FEC.HARQ {
			tellTo(tun, l.EncodeFecKeep(c.cfg.FEC.minR(), false))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-flushT.C:
			tun, l := c.currentTun()
			if tun == nil || l == nil {
				continue
			}
			for _, w := range l.Flush() {
				if err := c.writeUDPWire(tun, w); err != nil {
					break
				}
			}
			greet(l, tun)
			if c.cfg.FEC.stirred(l, &rest) {
				ask(l, tun)
			}
			for _, w := range l.NackScan() {
				if err := c.writeUDPWire(tun, w); err != nil {
					break
				}
			}
		case <-adaptT.C:
			adaptT.Reset(jittered(c.cfg.FEC.adaptInterval()))
			tun, l := c.currentTun()
			if tun == nil || l == nil {
				continue
			}
			greet(l, tun)
			if !reported.due(l) {
				continue
			}
			ask(l, tun)
		}
	}
}

func (c *Client) ackAndPathLoop(ctx context.Context) {
	cur := pathTick
	t := time.NewTicker(cur)
	defer t.Stop()
	measures := c.cfg.Measure || c.cfg.CC || c.cfg.Autotune > 0
	var lastPaths string
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tun, l := c.currentTun()
			if tun == nil || l == nil {
				continue
			}
			p := pathAckInterval
			if measures || l.Multipath() || wantsSoon(l) || l.Asking() {
				p = pathTick
			}
			if p != cur {
				cur = p
				t.Reset(cur)
			}
			for _, w := range l.PathProbes() {
				_ = c.writeUDPWire(tun, w)
			}
			for _, w := range l.Tell() {
				_ = c.writeUDPWire(tun, w)
			}
			if l.Silent() {
				select {
				case c.silence <- l:
				default:
				}
			}
			if l.Multipath() && n%pathLogTicks == pathLogTicks-1 {
				if line := describePaths(l.Paths()); line != lastPaths {
					lastPaths = line
					c.logf("paths (* carries traffic): %s", line)
				}
			}
		}
	}
}

func (c *Client) keepaliveAndFailoverLoop(ctx context.Context, fakeTCP bool) (*autoProbeResult, error) {
	checkEvery := min(c.keepalive, time.Second)
	isFakeAuto := c.transport == "faketcp-auto"
	var aw *autoWire
	if !fakeTCP && (c.transport == "auto" || isFakeAuto) {
		aw = c.autoWireState
		if aw == nil {
			aw = newAutoWire()
			c.autoWireState = aw
		}
	}
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	lastSample := time.Now()
	lastAuto := time.Now()

	var probeMu sync.Mutex
	var probeCancel context.CancelFunc
	var probeSC *StreamConn
	var probeConn wireConn
	var probeLink *Link
	var probeWg sync.WaitGroup
	stopProbe := func() {
		probeMu.Lock()
		cancel := probeCancel
		sc := probeSC
		pc := probeConn
		probeCancel = nil
		probeSC = nil
		probeConn = nil
		probeLink = nil
		probeMu.Unlock()
		if cancel != nil {
			cancel()
		}
		if sc != nil {
			_ = sc.Close()
		}
		if pc != nil {
			_ = pc.Close()
		}
		probeWg.Wait()
		c.probeOK.Store(false)
	}
	defer stopProbe()

	for {
		select {
		case <-ctx.Done():
			return nil, nil
		case now := <-t.C:
			tun, l := c.currentTun()
			if tun == nil || l == nil {
				continue
			}
			loss, symbols := l.InboundLossSample()
			if now.Sub(lastSample) >= residualSampleInterval {
				lastSample = now
				c.resWin.Record(now, l.nDelivered.Load(), l.nRecovered.Load(), loss, symbols > 0)
			}
			if aw != nil && now.Sub(lastAuto) >= autoEvery {
				took := now.Sub(lastAuto)
				lastAuto = now
				in := autoIn{bytes: c.upBytes.Load() + c.downBytes.Load(), took: took, probeUp: c.probeOK.Load(), silent: l.Silent()}
				for _, p := range l.Paths() {
					if p.Active {
						in.rtt = max(in.rtt, p.SRTT)
						in.lossy = in.lossy || (p.InKnown && p.LossIn > 0) || (p.Known && p.Loss > 0)
					}
				}
				was, phase := aw.fake, aw.phase
				act := aw.step(in)
				switch act {
				case actStartProbe:
					if c.logger != nil {
						c.logger.Info("tsubasa: transport auto: UDP loses, or answers nothing (", in.silent, "): seeing whether the other transport gets through")
					}
					c.probeOK.Store(false)
					stopProbe()
					probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					probeMu.Lock()
					probeCancel = cancel
					probeMu.Unlock()
					probeWg.Add(1)
					go func(pctx context.Context, pcancel context.CancelFunc) {
						defer probeWg.Done()
						defer pcancel()
						if isFakeAuto {
							fc, link, err := c.dialDatagramHandshake(pctx, true)
							if err != nil {
								return
							}
							probeMu.Lock()
							if pctx.Err() == nil && probeCancel != nil && probeConn == nil {
								probeConn = fc
								probeLink = link
								c.probeOK.Store(true)
								fc = nil
							}
							probeMu.Unlock()
							if fc != nil {
								_ = fc.Close()
							}
							return
						}
						sc, link, err := c.dialTCPHandshake(pctx)
						if err != nil {
							return
						}
						probeMu.Lock()
						if pctx.Err() == nil && probeCancel != nil && probeSC == nil {
							probeSC = sc
							probeLink = link
							c.probeOK.Store(true)
							sc = nil
						}
						probeMu.Unlock()
						if sc != nil {
							_ = sc.Close()
						}
					}(probeCtx, cancel)
				case actStopProbe:
					c.probeOK.Store(false)
					stopProbe()
				case actToFakeTCP, actToUDP:
					c.probeOK.Store(false)
					if c.logger != nil {
						name := map[bool]string{false: "UDP", true: "fake-TCP"}
						switch {
						case phase == autoTrial && aw.phase == autoConfirm:
							c.logger.Info("tsubasa: transport auto: ", name[was], " delivered more than ", name[!was], " had: back on ", name[!was], " for a moment, to see it deliver less again")
						case phase == autoTrial:
							c.logger.Info("tsubasa: transport auto: ", name[was], " delivered no more than ", name[!was], ": back on ", name[!was])
						case phase == autoConfirm:
							c.logger.Info("tsubasa: transport auto: ", name[!was], " delivers more than ", name[was], ": the session goes on it")
						case aw.phase == autoTrial:
							c.logger.Info("tsubasa: transport auto: on ", name[!was], " for a while, to see what it delivers")
						default:
							c.logger.Info("tsubasa: transport auto: ", name[was], " answers nothing: the session goes on ", name[!was])
						}
					}
					if act == actToFakeTCP {
						probeMu.Lock()
						sc, pc, link := probeSC, probeConn, probeLink
						cancel := probeCancel
						probeSC = nil
						probeConn = nil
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
							return &autoProbeResult{sc: sc, link: link}, nil
						}
						if pc != nil && link != nil {
							if c.logger != nil {
								c.logger.Info("tsubasa: UDP degraded in faketcp-auto mode, switching to FakeTCP fallback")
							}
							return &autoProbeResult{conn: pc, link: link}, nil
						}
						aw.switchFailed()
					} else {
						stopProbe()
					}
				}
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

// reportLink returns the link of the active session, datagram or stream.
func (c *Client) reportLink() *Link {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	if l != nil {
		return l
	}
	c.tcpMu.Lock()
	l = c.tcpLink
	c.tcpMu.Unlock()
	return l
}

// cardSample is the session as the scorecard reads it.
func (c *Client) cardSample() ScoreSample {
	l := c.reportLink()
	if l == nil {
		return ScoreSample{Silent: true}
	}
	delivered, recovered := l.Delivery()
	s := ScoreSample{
		Silent: l.Silent(), Sent: l.PeerSent(), Delivered: delivered, Recovered: recovered,
		Window: l.Params().Win,
	}
	for _, p := range l.Paths() {
		s.Paths = append(s.Paths, PathSample{
			ID: p.ID, Active: p.Active, CarriesIn: p.CarriesIn(), MinRTT: p.MinRTT, SRTT: p.SRTT, RTTVar: p.RTTVar, Queue: p.Queue,
			Rate: p.Rate, Pressed: p.Pressed, LossOut: p.Loss, OutKnown: p.Known, LossIn: p.LossIn, InKnown: p.InKnown,
			Came: p.Came, Went: p.Went,
		})
	}
	return s
}

// watchLoop looks at the session once a second, for its score, and emits a
// scorecard every Report interval (and once on shutdown).
func (c *Client) watchLoop(ctx context.Context) {
	look := time.NewTicker(time.Second)
	defer look.Stop()
	var card *Scorecard
	var emit <-chan time.Time
	emitCard := func() {
		if card == nil {
			return
		}
		s := card.Render()
		if c.cfg.OnReport != nil {
			c.cfg.OnReport(s)
		} else if c.logger != nil {
			c.logger.Info(s)
		}
		card = NewScorecard()
	}
	if c.cfg.Report > 0 {
		card = NewScorecard()
		t := time.NewTicker(c.cfg.Report)
		defer t.Stop()
		emit = t.C
	}
	for {
		select {
		case <-ctx.Done():
			emitCard()
			return
		case <-look.C:
			s := c.cardSample()
			c.recent.Observe(s)
			if card == nil {
				continue
			}
			card.Observe(s)
			if hops := c.Hops(); len(hops) > 1 {
				hs := make([]HopSample, len(hops))
				for i, h := range hops {
					hs[i] = HopSample{Hop: h.Hop, MinRTT: h.MinRTT, Loss: h.Loss, BtlBw: h.BtlBw, Win: h.Win}
				}
				card.ObserveHops(hs)
			}
		case <-emit:
			emitCard()
		}
	}
}

func (c *Client) dialTCPHandshake(ctx context.Context) (*StreamConn, *Link, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, streamHandshakeTimeout)
	defer cancelDial()
	srv := c.currentServer()
	rawConn, err := c.dialer.DialContext(dialCtx, N.NetworkTCP, srv)
	if err != nil {
		return nil, nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	fail := func(ferr error) (*StreamConn, *Link, error) {
		stopCancel()
		_ = rawConn.Close()
		return nil, nil, ferr
	}
	if c.cfg.lookTLS() {
		if c.cfg.LookName == "" {
			return fail(errors.New("tsubasa: the look needs a server name to ask for (LookName)"))
		}
		tmpl, tmplErr := mimic.ChromeTLS()
		if tmplErr != nil {
			return fail(tmplErr)
		}
		if deadline, ok := dialCtx.Deadline(); ok {
			_ = rawConn.SetDeadline(deadline)
		}
		tc, sess, hsErr := mimic.TLSClientHandshake(rawConn, tmpl, c.cfg.PSK, c.cfg.LookName)
		if hsErr != nil {
			return fail(hsErr)
		}
		rawConn = tc
		streamSC := NewStreamConn(rawConn, maxDatagram)
		streamLink, linkErr := NewLink(sess, Window{}, MaxUDPPayload, PolicyAuto)
		if linkErr != nil {
			return fail(linkErr)
		}
		streamLink.SetLossless(streamBeat)
		if !stopCancel() {
			_ = rawConn.Close()
			return nil, nil, ctx.Err()
		}
		if err := rawConn.SetDeadline(time.Time{}); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		return streamSC, streamLink, nil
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
	l.SetLossless(streamBeat)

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

func (c *Client) runTCPSession() (bool, wireConn, *Link, error) {
	return c.runTCPSessionWith(nil, nil)
}

func (c *Client) runTCPSessionWith(sc *StreamConn, l *Link) (bool, wireConn, *Link, error) {
	if sc == nil || l == nil {
		var err error
		sc, l, err = c.dialTCPHandshake(c.ctx)
		if err != nil {
			return false, nil, nil, err
		}
	}

	c.clearHops()
	now := time.Now()
	c.mu.Lock()
	c.lastHS = now
	c.mu.Unlock()
	srv := c.currentServer()
	if ip, err := c.serverWayOut(srv); err == nil {
		c.mu.Lock()
		c.wayOut = ip
		c.mu.Unlock()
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
	c.logger.Info("tsubasa: TCP/TLS session ", l.ID(), " -> ", c.currentServer(), " up (transport=", transportName, ", pq=", l.sess.Upgraded(), ")")

	sesCtx, sesCancel := context.WithCancel(c.ctx)
	stopCancel := context.AfterFunc(sesCtx, func() { _ = sc.Close() })
	pulse := startStreamPulse(streamBeat, true, sesCtx.Done(), l, sc, func() {
		_ = sc.Close()
	})
	if len(c.cfg.Inner) > 0 && l.SayAddrs(c.cfg.Inner) {
		pulse.tell()
	}
	var bgWg sync.WaitGroup
	var promoMu sync.Mutex
	var promoConn wireConn
	var promoLink *Link

	if c.reportInterval > 0 {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			c.statusReportLoop(sesCtx)
		}()
	}
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		c.watchLoop(sesCtx)
	}()
	if len(c.servers) > 0 {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			c.watchWayOut(sesCtx)
		}()
	}
	if c.cfg.Hop > 0 {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			c.hopLoop(sesCtx)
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
			switch ev.Type {
			case EventData:
				pkts = append(pkts, ev.Data)
			case EventHops:
				c.setHops(ev.Hops)
			case EventStream:
				c.onStream(ev)
			case EventNack:
				for _, w := range l.AnswerNack(ev.Nacks) {
					_ = sc.WriteMsg(w)
				}
			case EventShapeCfg:
				if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
					c.logger.Debug("tsubasa: ignore shapecfg: ", err)
				}
			case EventFecCfg:
				l.SetRedundancy(ev.Redundancy)
				l.SetEgressLoss(ev.LossPPM)
			case EventProbeReq:
				respondProbeReq(l, ev.Gen, ev.Specs, func(w []byte) error {
					return sc.WriteMsg(w)
				})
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
		for _, pb := range packetBuffers {
			c.upBytes.Add(uint64(len(pb.Bytes())))
		}
		c.mu.Lock()
		c.lastTX = time.Now()
		c.mu.Unlock()
	}

	c.mu.Lock()
	c.udpMu.Lock()
	ul := c.udpLink
	tun := c.udpWire
	c.udpMu.Unlock()
	c.mu.Unlock()
	if ul != nil && tun != nil {
		for _, pb := range packetBuffers {
			app := pb.Bytes()
			gated := 0
			if c.cfg.CC && c.pacer != nil {
				now := time.Now()
				ul.Offer(now)
				gated = len(app)
				c.pacerMu.Lock()
				drop := c.pacer.Pace(ul.PacingRate(), gated, maxPaceWait)
				if c.pacer.Held() {
					ul.Held(now)
				}
				c.pacerMu.Unlock()
				if drop {
					continue
				}
			}
			wires, err := ul.Encode(app)
			if err != nil {
				continue
			}
			if c.cfg.CC && c.pacer != nil {
				for _, w := range wires {
					gated -= len(w)
				}
				if gated < 0 {
					c.pacerMu.Lock()
					c.pacer.Spend(-gated)
					c.pacerMu.Unlock()
				}
			}
			for _, w := range wires {
				if err := c.writeUDPWire(tun, w); err != nil {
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
	server := c.currentServer().String()
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if c.streams != nil {
		select {
		case <-c.streams.Done():
			old := c.streams
			c.streams = nil
			c.streamRef.Store(nil)
			c.streamMu.Unlock()
			old.Wait()
			c.streamMu.Lock()
			c.saveStreamResumeLocked(old)
		default:
			if c.streamServer == server {
				return c.streams
			}
			old := c.streams
			c.streams = nil
			c.streamRef.Store(nil)
			c.streamMu.Unlock()
			old.Close()
			old.Wait()
			c.streamMu.Lock()
			c.saveStreamResumeLocked(old)
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	token := binary.BigEndian.Uint32(tb[:])
	var linkLoss float64
	var overhead int
	c.udpMu.Lock()
	if c.udpLink != nil {
		linkLoss = c.udpLink.Loss()
		overhead = c.udpLink.StreamOverhead()
	}
	c.udpMu.Unlock()
	var resumeCopy *cc.Resume
	if c.lastResume != nil {
		r := *c.lastResume
		if linkLoss > r.Seen {
			r.Seen = linkLoss
		}
		resumeCopy = &r
	} else if linkLoss > 0 {
		resumeCopy = &cc.Resume{Seen: linkLoss}
	}
	var sp streamPath
	conn := rstream.New(rstream.Config{
		Client:    true,
		Send:      func(p []byte, filler bool) error { return c.sendStream(token, p, filler) },
		SendBatch: func(pkts [][]byte, filler []bool) error { return c.sendStreamBatch(token, pkts, filler) },
		MaxPacket: c.maxStreamPacket,
		Overhead:  overhead,
		Path:      func() *cc.Estimator { return sp.of(c.currentStreamLink()) },
		Reporting: func(again bool) {
			if l := c.currentStreamLink(); l != nil {
				l.ReportNow(again)
			}
		},
		Resume:       resumeCopy,
		Reserve:      c.streamReserve(),
		IdleTimeout:  streamIdle,
		Keepalive:    streamKeepalive,
		TailRepair:   !c.cfg.NoTailRepair,
		StreamWindow: c.cfg.StreamWindow,
		ConnWindow:   c.cfg.ConnWindow,
		SendBuffer:   c.cfg.StreamSendBuffer,
		Logf:         c.logf,
	})
	sp.conn.Store(conn)
	c.streams = conn
	c.streamTk = token
	c.streamServer = server
	c.streamRef.Store(&clientStreamRef{conn: conn, token: token})
	traceStream(c.logger, "client "+c.currentServer().String(), conn)
	return conn
}

func (c *Client) saveStreamResumeLocked(cs *rstream.Conn) {
	st := cs.Stats()
	r := &cc.Resume{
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

// streamReserve paces stream packets under MaxRate, when set.
func (c *Client) streamReserve() func(n int) time.Time {
	rate := c.cfg.MaxRate
	if rate <= 0 {
		return nil
	}
	c.rateOnce.Do(func() {
		c.rateLine = &rateLine{rate: float64(rate) / 8}
	})
	line := c.rateLine
	return func(n int) time.Time {
		c.udpMu.Lock()
		l := c.udpLink
		c.udpMu.Unlock()
		if l != nil {
			n += l.StreamOverhead()
		}
		return line.take(n)
	}
}

// arrived is how much of what the peer sent has been counted on the tunnel.
func (c *Client) arrived() (uint64, uint64) {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	if l == nil {
		return 0, 0
	}
	return l.Arrived()
}

func (c *Client) currentStreamLink() *Link {
	c.udpMu.Lock()
	defer c.udpMu.Unlock()
	return c.udpLink
}

func (c *Client) sendStream(token uint32, p []byte, filler bool) error {
	now := time.Now()
	c.mu.Lock()
	c.udpMu.Lock()
	tun, l := c.udpWire, c.udpLink
	c.udpMu.Unlock()
	c.lastTX = now
	c.mu.Unlock()
	if l == nil || tun == nil {
		return ErrNoStreams
	}
	bp := c.txBufPool.Get().(*[]byte)
	defer func() {
		*bp = (*bp)[:0]
		c.txBufPool.Put(bp)
	}()
	wire, err := l.AppendStream((*bp)[:0], token, p, filler, now)
	if err != nil {
		return err
	}
	*bp = wire
	c.upBytes.Add(uint64(len(p)))
	c.udpLastTX.Store(now.UnixNano())
	if bw, ok := tun.(bareWire); ok {
		_, err = bw.writeBare(wire)
		return err
	}
	_, err = tun.Write(wire)
	return err
}

func (c *Client) sendStreamBatch(token uint32, pkts [][]byte, filler []bool) error {
	if len(pkts) == 0 {
		return nil
	}
	now := time.Now()
	c.mu.Lock()
	c.udpMu.Lock()
	tun, l := c.udpWire, c.udpLink
	c.udpMu.Unlock()
	c.lastTX = now
	c.mu.Unlock()
	if l == nil || tun == nil {
		return ErrNoStreams
	}
	bp := c.txBufPool.Get().(*[]byte)
	defer func() {
		*bp = (*bp)[:0]
		c.txBufPool.Put(bp)
	}()
	var firstErr error
	bw, hasBare := tun.(bareWire)
	for i, p := range pkts {
		wire, err := l.AppendStream((*bp)[:0], token, p, filler[i], now)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		*bp = wire
		c.upBytes.Add(uint64(len(p)))
		c.udpLastTX.Store(now.UnixNano())
		if hasBare {
			if _, err := bw.writeBare(wire); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
		} else if _, err := tun.Write(wire); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
	}
	return firstErr
}

func (c *Client) onStream(ev Event) {
	c.onStreamRaw(ev.Token, ev.Data)
}

func (c *Client) onStreamRaw(token uint32, data []byte) {
	c.downBytes.Add(uint64(len(data)))
	if bare, ok := c.handler.(barePort); ok {
		bare.bareIn(token, data)
		return
	}
	if ref := c.streamRef.Load(); ref != nil && ref.token == token {
		ref.conn.Receive(data)
	}
}

func (c *Client) streamsAfterHandshake() {
	server := c.currentServer().String()
	ok := c.StreamsAvailable()
	c.streamMu.Lock()
	cs := c.streams
	same := c.streamServer == server
	if cs != nil && (!ok || !same) {
		c.streams = nil
		c.streamRef.Store(nil)
	}
	c.streamMu.Unlock()
	if cs == nil {
		return
	}
	if !ok || !same {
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
	c.streamServer = ""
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
