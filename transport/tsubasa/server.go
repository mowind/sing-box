package tsubasa

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-box/transport/tsubasa/sitestack"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	maxClients    = 64
	maxPeers      = maxClients + 1
	maxInnerAddrs = 64
	trialBudget   = 100 * time.Millisecond
	replacedGrace = 2 * time.Second
	pathLogEvery  = 10 * time.Second
)

var pathLogTicks = int(pathLogEvery / pathTick)

type ServerHandler interface {
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
	NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue
	NewStreamConnection(ctx context.Context, user string, conn net.Conn, source M.Socksaddr, destination M.Socksaddr)
	NewDatagramFlow(ctx context.Context, user string, stream *rstream.Stream, source M.Socksaddr, destination M.Socksaddr)
}

type ServerOptions struct {
	Context  context.Context
	Logger   logger.ContextLogger
	Config   Config
	Handler  ServerHandler
	Upstream func(ctx context.Context, sid uint32) (serverUpstream, error)
	// ShareHub makes this server share client inner-address routing with
	// another server, as a carried server does with the server it is reached through.
	ShareHub *Server
}

// serverUpstream is the application side of a server session: what the
// server forwards decoded payloads to, and where it reads replies from.
type serverUpstream interface {
	WriteApp([]byte) error
	ReadApp() ([]byte, error)
	Close() error
}

// PacketWire is one packet transport the server can listen on: a UDP
// connection or socket set, a fake-TCP listener, or a bare carried wire.
// ServeWires takes any number of them in one call.
type PacketWire = packetWire

type serverKey struct {
	name    string
	allowed []netip.Prefix
	refuse  string
	obf     wireShaper
}

type eventLog struct {
	mu   sync.Mutex
	n    uint64
	last time.Time
}

func (e *eventLog) count(now time.Time) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	if now.Sub(e.last) < 10*time.Second {
		return 0, false
	}
	n := e.n
	e.n = 0
	e.last = now
	return n, true
}

func (sk *serverKey) who() string {
	if sk.name == "" {
		return "the shared key"
	}
	return fmt.Sprintf("peer %q", sk.name)
}

type trialGate struct {
	mu     sync.Mutex
	credit time.Duration
	at     time.Time
}

func (g *trialGate) open(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refill(now)
	return g.credit > 0
}

func (g *trialGate) spent(d time.Duration, now time.Time) {
	g.mu.Lock()
	g.refill(now)
	g.credit -= d
	g.mu.Unlock()
}

func (g *trialGate) refill(now time.Time) {
	if g.at.IsZero() {
		g.credit = trialBudget
	} else if dt := now.Sub(g.at); dt > 0 {
		g.credit += time.Duration(float64(dt) * float64(trialBudget) / float64(time.Second))
		if g.credit > trialBudget {
			g.credit = trialBudget
		}
	}
	g.at = now
}

var errBusy = errors.New("tsubasa: over the time allowed for unauthenticated handshakes; not tried")

type keyring struct {
	keys     []*serverKey
	resp     *Responder
	look     *mimic.Server
	syn      *synGate
	reserved []netip.Prefix
	refused  eventLog
	unowned  eventLog
	gate     trialGate
	failed   eventLog
}

func newKeyring(cfg Config) *keyring {
	k := &keyring{}
	var psks [][]byte
	add := func(name string, psk []byte, allowed []netip.Prefix, refuse string) {
		sk := &serverKey{name: name, refuse: refuse}
		if len(allowed) > 0 {
			sk.allowed = append([]netip.Prefix(nil), allowed...)
			k.reserved = append(k.reserved, allowed...)
		}
		switch {
		case cfg.lookSegments():
			sk.obf = mimic.NewRecordShaper(psk)
		case cfg.lookQUIC():
			sk.obf = mimic.NewDataShaper(psk, false)
		case cfg.Obfs:
			sk.obf = NewObfuscator(psk, cfg.obfsMode())
		}
		k.keys = append(k.keys, sk)
		psks = append(psks, psk)
	}
	if len(cfg.PSK) > 0 || len(cfg.Peers) == 0 {
		add("", cfg.PSK, nil, "")
	}
	for _, p := range cfg.Peers {
		add(p.Name, p.PSK, p.AllowedIPs, p.Refuse)
	}
	k.resp = NewMultiResponder(psks)
	k.syn = newSynGate(psks)
	caps := cfg.announced(DefaultCapabilities)
	if !cfg.Streams {
		caps &^= CapStream | CapDatagram | CapOldStream
	}
	k.resp.Announce(caps)
	if cfg.Look != "" {
		k.look = mimic.NewServer(psks, mimic.DefaultShape)
		k.look.Responder().Announce(caps)
	}
	return k
}

func (k *keyring) noteRefused(log logger.ContextLogger, key *serverKey, from fmt.Stringer) {
	if n, due := k.refused.count(time.Now()); due && log != nil {
		log.Warn("tsubasa: refused ", n, " handshake(s), the latest from ", from, " as ", key.who(), ": ", key.refuse)
	}
}

func (k *keyring) accept(pkt []byte, only int, from net.Addr, log logger.ContextLogger) (resp []byte, sess *Session, key *serverKey, err error) {
	start := time.Now()
	if only < 0 && !k.gate.open(start) {
		return nil, nil, nil, errBusy
	}
	resp, sess, i, err := k.resp.AcceptKey(pkt, only)
	if only < 0 && errors.Is(err, ErrAuth) {
		k.gate.spent(time.Since(start), time.Now())
	}
	if err != nil {
		if resp != nil && i >= 0 && i < len(k.keys) && k.keys[i].refuse == "" {
			return resp, nil, k.keys[i], err
		}
		return nil, nil, nil, err
	}
	sk := k.keys[i]
	if sk.refuse != "" {
		k.noteRefused(log, sk, from)
		return nil, nil, nil, fmt.Errorf("tsubasa: handshake under a refused key (%s)", sk.who())
	}
	return resp, sess, sk, nil
}

func (k *keyring) admit(key *serverKey, pkt []byte) bool {
	if k == nil || len(k.reserved) == 0 {
		return true
	}
	src, _, ok := innerIPs(pkt)
	if !ok {
		return key.allowed == nil
	}
	if key.allowed != nil {
		return containsPrefix(key.allowed, src)
	}
	return !containsPrefix(k.reserved, src)
}

func containsPrefix(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type hubRoute struct {
	owner any
	user  string
	queue *tun.OutboundQueue
}

// serverHub is the client inner-address table of a server. A carried server
// shares it with the server the chain is reached through, so clients behind
// the chain are clients like the others.
type serverHub struct {
	mu   sync.RWMutex
	byIP map[netip.Addr]hubRoute
	kept eventLog
}

type streamKey struct {
	key   *serverKey
	token uint32
}

type serverUDPSink struct {
	wire    packetWire
	batch   *udpBatchWriter
	fakeTCP bool
}

type Server struct {
	ctx          context.Context
	cancel       context.CancelFunc
	logger       logger.ContextLogger
	cfg          Config
	keys         *keyring
	handler      ServerHandler
	upstreamHook func(ctx context.Context, sid uint32) (serverUpstream, error)

	oldStreamsNoted atomic.Bool
	look            *serverLook
	segLook         *mimic.SegAcceptor
	sayPorts        []uint16
	single          bool
	current         atomic.Pointer[serverSession]
	singleOnce      sync.Once
	born            atomic.Uint64
	splices         chan struct{}
	siteAddr        atomic.Pointer[string]
	lookWatchOnce   sync.Once

	mu       sync.Mutex
	udpSink  atomic.Pointer[serverUDPSink]
	wires    []packetWire
	sessions map[uint32]*serverSession
	hints    map[netip.AddrPort]int

	hub *serverHub

	streamMu    sync.Mutex
	streamConns map[streamKey]*serverStreams
	pathMem     map[pathKey]pathMemory
	rateOnce    sync.Once
	rateLine    *rateLine
	streamFails eventLog

	tcpMu      sync.Mutex
	tcpConns   map[*StreamConn]struct{}
	sessionWg  sync.WaitGroup
	closedOnce sync.Once

	txBufPool  sync.Pool
	txSlabPool sync.Pool

	siteMu   sync.Mutex
	site     *sitestack.Stack
	siteDone bool
}

type serverSession struct {
	srv        *Server
	sink       *serverUDPSink
	link       *Link
	key        *serverKey
	up         serverUpstream
	sent       atomic.Uint64
	sentSeen   uint64
	kaAnswered atomic.Int64
	born       uint64
	pacer      *Pacer
	rb         *ReorderBuffer
	rbMu       sync.Mutex
	queue      *tun.OutboundQueue
	done       chan struct{}
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	fecMu      sync.Mutex
	fecRest    calm
	fecAsked   fecAsk
	after      atomic.Pointer[serverSession]
	heir       atomic.Pointer[serverSession]
	mu         sync.Mutex
	peer       net.Addr
	paths      [MaxPaths]net.Addr
	last       time.Time
	innerAddrs []netip.Addr
}

func (ss *serverSession) udpSink() *serverUDPSink {
	if ss.sink != nil {
		return ss.sink
	}
	return ss.srv.udpSink.Load()
}

func (ss *serverSession) upstream() serverUpstream {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.up
}

func (ss *serverSession) touch(path uint8, addr net.Addr) bool {
	return ss.touchAt(path, addr, time.Now())
}

func (ss *serverSession) touchAt(path uint8, addr net.Addr, now time.Time) (moved bool) {
	ss.mu.Lock()
	if addr != nil && int(path) < MaxPaths {
		at := ss.paths[path]
		if path == 0 || ss.peer == nil {
			at = ss.peer
		}
		moved = at != nil && !sameNetAddr(at, addr)
		if path == 0 || ss.peer == nil {
			ss.peer = addr
		}
		ss.paths[path] = addr
	}
	ss.last = now
	ss.mu.Unlock()
	return moved
}

func (ss *serverSession) pathAddr(path uint8) net.Addr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if int(path) < MaxPaths && ss.paths[path] != nil {
		return ss.paths[path]
	}
	return ss.peer
}

func sameNetAddr(a, b net.Addr) bool {
	if ua, okA := a.(*net.UDPAddr); okA {
		if ub, okB := b.(*net.UDPAddr); okB {
			return ua == ub || (ua != nil && ub != nil && ua.Port == ub.Port && ua.Zone == ub.Zone && ua.IP.Equal(ub.IP))
		}
	}
	if a == nil || b == nil {
		return a == b
	}
	return a.String() == b.String()
}

func (ss *serverSession) pathsSnapshot(now time.Time, addrs *[MaxPaths]net.Addr) net.Addr {
	ss.mu.Lock()
	*addrs = ss.paths
	peer := ss.peer
	ss.last = now
	ss.mu.Unlock()
	return peer
}

func (ss *serverSession) snapshot() (net.Addr, time.Time) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.peer, ss.last
}

func (ss *serverSession) heardAt() time.Time {
	_, last := ss.snapshot()
	return last
}

func (ss *serverSession) addInner(src netip.Addr) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if slices.Contains(ss.innerAddrs, src) || len(ss.innerAddrs) >= maxInnerAddrs {
		return false
	}
	ss.innerAddrs = append(ss.innerAddrs, src)
	return true
}

func (ss *serverSession) inners() []netip.Addr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return append([]netip.Addr(nil), ss.innerAddrs...)
}

func (ss *serverSession) writePacketBuffers(packetBuffers []*buf.Buffer) {
	defer buf.ReleaseMulti(packetBuffers)
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	if ss.pacer == nil && len(packetBuffers) > 1 {
		if sink := ss.udpSink(); sink != nil && sink.batch != nil {
			wires := make([][]byte, 0, len(packetBuffers))
			for _, pb := range packetBuffers {
				ws, err := ss.link.Encode(pb.Bytes())
				if err != nil {
					continue
				}
				for _, w := range ws {
					if ss.key.obf != nil {
						w = ss.key.obf.Wrap(w)
					}
					wires = append(wires, w)
				}
			}
			if len(wires) > 0 {
				_ = sink.batch.writeBatch(wires, peer, false)
			}
			return
		}
	}
	for _, pb := range packetBuffers {
		wires, err := ss.link.Encode(pb.Bytes())
		if err != nil {
			continue
		}
		for _, w := range wires {
			if ss.pacer != nil && ss.pacer.Pace(ss.link.PacingRate(), len(w), maxPaceWait) {
				continue
			}
			_, _ = ss.srv.writeUDPTo(ss, w, peer)
		}
	}
}

type serverStreams struct {
	conn *rstream.Conn
	cur  atomic.Pointer[serverSession]
}

func NewServer(options ServerOptions) (*Server, error) {
	if err := options.Config.Validate(); err != nil {
		return nil, err
	}
	hub := &serverHub{byIP: make(map[netip.Addr]hubRoute)}
	if options.ShareHub != nil && options.ShareHub.hub != nil {
		hub = options.ShareHub.hub
	}
	ctx, cancel := context.WithCancel(options.Context)
	return &Server{
		ctx:          ctx,
		cancel:       cancel,
		logger:       options.Logger,
		cfg:          options.Config,
		keys:         newKeyring(options.Config),
		handler:      options.Handler,
		upstreamHook: options.Upstream,
		sessions:     make(map[uint32]*serverSession),
		hints:        make(map[netip.AddrPort]int),
		hub:          hub,
		streamConns:  make(map[streamKey]*serverStreams),
		tcpConns:     make(map[*StreamConn]struct{}),
		splices:      make(chan struct{}, lookSpliceMax),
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
	}, nil
}

func (s *Server) Close() error {
	s.closedOnce.Do(func() {
		s.cancel()
		s.closeSite()
		s.mu.Lock()
		s.udpSink.Store(nil)
		wires := s.wires
		s.wires = nil
		sessions := make([]*serverSession, 0, len(s.sessions))
		for _, ss := range s.sessions {
			sessions = append(sessions, ss)
		}
		clear(s.sessions)
		s.mu.Unlock()
		for _, w := range wires {
			_ = w.Close()
		}
		for _, ss := range sessions {
			s.closeSession(ss)
		}
		s.tcpMu.Lock()
		tcs := make([]*StreamConn, 0, len(s.tcpConns))
		for sc := range s.tcpConns {
			tcs = append(tcs, sc)
		}
		s.tcpMu.Unlock()
		for _, sc := range tcs {
			_ = sc.Close()
		}
		s.closeStreams()
		s.sessionWg.Wait()
	})
	return nil
}

func (s *Server) closeStreams() {
	s.streamMu.Lock()
	scs := make([]*serverStreams, 0, len(s.streamConns))
	for _, st := range s.streamConns {
		scs = append(scs, st)
	}
	clear(s.streamConns)
	s.streamMu.Unlock()
	for _, st := range scs {
		st.conn.Close()
		st.conn.Wait()
	}
}

func (s *Server) registerIP(ip netip.Addr, owner any, user string, queue *tun.OutboundQueue) {
	s.hub.mu.Lock()
	s.hub.byIP[ip] = hubRoute{owner: owner, user: user, queue: queue}
	s.hub.mu.Unlock()
}

func (s *Server) unregisterIP(ip netip.Addr, owner any) {
	s.hub.mu.Lock()
	if r, ok := s.hub.byIP[ip]; ok && r.owner == owner {
		delete(s.hub.byIP, ip)
	}
	s.hub.mu.Unlock()
}

func (s *Server) Contains(address netip.Addr) bool {
	s.hub.mu.RLock()
	_, ok := s.hub.byIP[address]
	s.hub.mu.RUnlock()
	return ok
}

// Holds reports whether an inner address currently belongs to a client session.
func (s *Server) Holds(address netip.Addr) bool {
	s.hub.mu.RLock()
	r, ok := s.hub.byIP[address]
	if !ok && address.Is4In6() {
		r, ok = s.hub.byIP[address.Unmap()]
	}
	s.hub.mu.RUnlock()
	return ok && r.queue != nil
}

func (s *Server) fromClient(owner any, pkt []byte) bool {
	_, dst, ok := innerIPs(pkt)
	if !ok {
		return false
	}
	s.hub.mu.RLock()
	r := s.hub.byIP[dst]
	s.hub.mu.RUnlock()
	if r.queue == nil || r.owner == owner {
		return false
	}
	if s.cfg.ClientToClient {
		b := buf.NewSize(len(pkt))
		_, _ = b.Write(pkt)
		r.queue.WriteBuffers([]*buf.Buffer{b})
	} else if n, due := s.hub.kept.count(time.Now()); due {
		s.logf("dropped %d packet(s) of one client for another, the latest for %v: client_to_client lets them through", n, dst)
	}
	return true
}

func (s *Server) reclaimIP(ip netip.Addr, owner any, user string, queue *tun.OutboundQueue, since time.Time) {
	s.hub.mu.RLock()
	has := s.hub.byIP[ip].owner
	s.hub.mu.RUnlock()
	if has == owner {
		return
	}
	if o, ok := has.(interface{ heardAt() time.Time }); ok && !o.heardAt().Before(since) {
		return
	}
	s.registerIP(ip, owner, user, queue)
}

func (s *Server) AuthenticatedUsername(address netip.Addr) string {
	s.hub.mu.RLock()
	r, ok := s.hub.byIP[address]
	s.hub.mu.RUnlock()
	if !ok {
		return ""
	}
	return r.user
}

func (s *Server) RouteOutbound(packet []byte) *tun.OutboundQueue {
	_, dst, ok := innerIPs(packet)
	if !ok {
		return nil
	}
	s.hub.mu.RLock()
	r := s.hub.byIP[dst]
	s.hub.mu.RUnlock()
	return r.queue
}

func (s *Server) WritePacketBuffers(packetBuffers []*buf.Buffer, _ bool) error {
	var currentTarget *tun.OutboundQueue
	currentBatch := make([]*buf.Buffer, 0, len(packetBuffers))
	for _, pb := range packetBuffers {
		_, dst, ok := innerIPs(pb.Bytes())
		if !ok {
			pb.Release()
			continue
		}
		s.hub.mu.RLock()
		r := s.hub.byIP[dst]
		s.hub.mu.RUnlock()
		if r.queue == nil {
			pb.Release()
			continue
		}
		if len(currentBatch) > 0 && r.queue != currentTarget {
			currentTarget.WriteBuffers(currentBatch)
			currentBatch = currentBatch[:0]
		}
		currentTarget = r.queue
		currentBatch = append(currentBatch, pb)
	}
	if len(currentBatch) > 0 {
		currentTarget.WriteBuffers(currentBatch)
	}
	return nil
}

// ServePacketConn runs the UDP receive and session management loops until ctx is cancelled.
func (s *Server) ServePacketConn(ctx context.Context, conn net.PacketConn) error {
	return s.ServePacketConns(ctx, []net.PacketConn{conn})
}

// ServePacketConns runs UDP receive loops across one or more bound sockets (for example,
// SO_REUSEPORT workers on Linux) sharing the same Server session state.
func (s *Server) ServePacketConns(ctx context.Context, conns []net.PacketConn) error {
	if len(conns) == 0 {
		return errors.New("tsubasa: at least one UDP PacketConn is required")
	}
	warnedRcv := false
	wires := make([]packetWire, 0, len(conns))
	for _, conn := range conns {
		if rcvBuf := setUDPSocketBuffers(conn); !warnedRcv && rcvBuf > 0 && rcvBuf < 1<<20 && s.logger != nil {
			warnedRcv = true
			s.logger.Warn("tsubasa: UDP receive buffer capped at ", rcvBuf, " bytes; consider raising net.core.rmem_max or granting CAP_NET_ADMIN")
		}
		switch c := conn.(type) {
		case packetWire:
			wires = append(wires, c)
		case *fakeTCPPacketConn:
			port := 0
			if la, ok := c.LocalAddr().(*net.UDPAddr); ok {
				port = la.Port
			}
			wires = append(wires, &faketcpServerConn{l: c.l, first: port, last: port})
		default:
			wires = append(wires, &packetConnWire{c: conn})
		}
	}
	return s.ServeWires(ctx, wires...)
}

// ServeWire runs the receive and session management loops on one wire until ctx is cancelled.
func (s *Server) ServeWire(ctx context.Context, wire packetWire) error {
	return s.ServeWires(ctx, wire)
}

// ServeWires runs the receive and session management loops on the given wires
// (UDP sockets, a port range, a fake-TCP listener, or a carried wire) until ctx
// is cancelled.
func (s *Server) ServeWires(ctx context.Context, wires ...packetWire) error {
	if len(wires) == 0 {
		return errors.New("tsubasa: at least one wire is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	if s.cfg.Look == "tls" && s.cfg.Transport != "faketcp" {
		return errLookNeedsStream
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopSrv := context.AfterFunc(s.ctx, cancel)
	defer stopSrv()

	var conns []packetWire
	primary := make(map[packetWire]bool, len(wires))
	for _, w := range wires {
		if w == nil {
			continue
		}
		primary[w] = true
		if set, ok := w.(*PortSet); ok {
			conns = append(conns, set.listeners()...)
			s.logf("server: listening on %d ports", len(set.socks))
			continue
		}
		conns = append(conns, w)
	}
	if len(conns) == 0 {
		return errors.New("tsubasa: at least one wire is required")
	}
	for _, w := range wires {
		if ft, ok := w.(*faketcpServerConn); ok && s.cfg.lookSegments() {
			var stranger func([]byte)
			if s.cfg.LookTarget != "" {
				stranger = s.toSite(ft)
			}
			ft.admit(s.keys.syn, stranger)
		}
	}
	s.mu.Lock()
	s.wires = append(s.wires, wires...)
	s.mu.Unlock()
	if s.cfg.lookQUIC() {
		if err := s.startLook(runCtx); err != nil {
			return err
		}
	}
	if s.cfg.lookSegments() {
		s.startSegLook(runCtx)
	}
	sinks := make([]*serverUDPSink, len(conns))
	for i, c := range conns {
		_, isFake := c.(*faketcpServerConn)
		sinks[i] = &serverUDPSink{wire: c, batch: newUDPBatchWriter(c), fakeTCP: isFake}
	}
	s.udpSink.Store(sinks[0])
	for _, c := range conns {
		c := c
		stopCancel := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stopCancel()
		stopSrv := context.AfterFunc(s.ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stopSrv()
	}
	s.sessionWg.Add(1)
	go func() {
		defer s.sessionWg.Done()
		s.reaper(runCtx)
	}()
	var rxWg sync.WaitGroup
	errs := make(chan error, len(conns))
	for _, sink := range sinks {
		rxWg.Add(1)
		go func(sk *serverUDPSink) {
			defer rxWg.Done()
			if err := s.recvLoop(runCtx, sk); err != nil {
				select {
				case errs <- err:
				default:
				}
			}
		}(sink)
	}
	rxWg.Wait()
	cancel()
	for _, c := range conns {
		if !primary[c] {
			_ = c.Close()
		}
	}
	s.closeStreams()
	s.closeAllSessions()
	s.closeSite()
	if ctx.Err() != nil || s.ctx.Err() != nil {
		return nil
	}
	select {
	case err := <-errs:
		return err
	default:
		return nil
	}
}

func (s *Server) recvLoop(ctx context.Context, sink *serverUDPSink) error {
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil || s.ctx.Err() != nil {
			return nil
		}
		_ = sink.wire.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := sink.wire.ReadFromUDP(buf)
		if err != nil {
			if isTimeoutErr(err) {
				continue
			}
			if ctx.Err() != nil || s.ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.handleRawUDPPacket(ctx, sink, buf[:n], addr)
	}
}

type packetConnWire struct {
	c net.PacketConn
}

func (w *packetConnWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := w.c.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, nil, fmt.Errorf("tsubasa: unexpected address type %T", addr)
	}
	return n, ua, nil
}

func (w *packetConnWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return w.c.WriteTo(b, addr)
}
func (w *packetConnWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *packetConnWire) LocalAddr() net.Addr               { return w.c.LocalAddr() }
func (w *packetConnWire) Close() error                      { return w.c.Close() }

func asUDPAddr(addr net.Addr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return nil
	}
	return net.UDPAddrFromAddrPort(ap)
}

func addrPortOf(addr net.Addr) netip.AddrPort {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		return flowKey(ua)
	}
	if addr == nil {
		return netip.AddrPort{}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (s *Server) handleRawUDPPacket(ctx context.Context, sink *serverUDPSink, pkt []byte, addr net.Addr) {
	key := -1
	if s.look != nil && len(pkt) > 0 && pkt[0]&0x80 != 0 {
		s.lookLong(ctx, pkt, addr, sink)
		return
	}
	if s.cfg.shaped() {
		inner, k, ok := s.unwrap(pkt, addr)
		if !ok {
			if s.look != nil {
				s.lookStray(pkt, addr, sink)
			}
			if s.segLook != nil {
				s.lookSegment(ctx, pkt, addr, sink)
			}
			return
		}
		pkt, key = inner, k
	}
	s.handle(ctx, sink, pkt, addr, key)
}

func (s *Server) unwrap(pkt []byte, addr net.Addr) (inner []byte, key int, ok bool) {
	ks := s.keys.keys
	if len(ks) == 1 {
		inner, err := ks[0].obf.Unwrap(pkt)
		return inner, 0, err == nil
	}
	fits := func(i int) bool {
		sid, ok := ks[i].obf.PeekSID(pkt)
		if !ok {
			return false
		}
		if sid == 0 {
			return true
		}
		s.mu.Lock()
		ss := s.sessions[sid]
		s.mu.Unlock()
		return ss != nil && ss.key == ks[i]
	}
	from := addrPortOf(addr)
	s.mu.Lock()
	hint, hinted := s.hints[from]
	s.mu.Unlock()
	key = -1
	if hinted && hint < len(ks) && fits(hint) {
		key = hint
	} else {
		start := time.Now()
		if !s.keys.gate.open(start) {
			return nil, 0, false
		}
		for i := range ks {
			if !(hinted && i == hint) && fits(i) {
				key = i
				break
			}
		}
		if key < 0 {
			s.keys.gate.spent(time.Since(start), time.Now())
		}
	}
	if key < 0 {
		return nil, 0, false
	}
	if !hinted || hint != key {
		s.mu.Lock()
		if len(s.hints) > 4*len(s.sessions)+1024 {
			clear(s.hints)
		}
		s.hints[from] = key
		s.mu.Unlock()
	}
	inner, err := ks[key].obf.Unwrap(pkt)
	return inner, key, err == nil
}

func (s *Server) outbound(ss *serverSession, b []byte, addr net.Addr) ([]byte, net.Addr) {
	if ss.link != nil && len(b) >= 12 && binary.BigEndian.Uint32(b[0:4]) == ss.link.ID() {
		if path := b[4] & 0x7f; path != 0 && int(path) < MaxPaths {
			if a := ss.pathAddr(path); a != nil {
				addr = a
			}
		}
	}
	if ss.key != nil && ss.key.obf != nil {
		b = ss.key.obf.Wrap(b)
	}
	return b, addr
}

func (s *Server) writeUDPTo(ss *serverSession, wire []byte, addr net.Addr) (int, error) {
	wire, addr = s.outbound(ss, wire, addr)
	return s.writeRawUDPTo(ss, wire, addr)
}

func (s *Server) writeRawUDPTo(ss *serverSession, wire []byte, addr net.Addr) (int, error) {
	sink := ss.udpSink()
	if sink == nil {
		return 0, net.ErrClosed
	}
	ua := asUDPAddr(addr)
	if ua == nil {
		return 0, errors.New("tsubasa: peer address is not UDP")
	}
	return sink.wire.WriteToUDP(wire, ua)
}

func (s *Server) accept(ctx context.Context, pkt []byte, addr net.Addr, only int, sink *serverUDPSink) {
	from := addrPortOf(addr)
	if only < 0 && len(s.keys.keys) > 1 {
		s.mu.Lock()
		hint, hinted := s.hints[from]
		s.mu.Unlock()
		if hinted && hint < len(s.keys.keys) {
			only = hint
		}
	}
	resp, sess, key, err := s.keys.accept(pkt, only, addr, s.logger)
	if err != nil && only >= 0 && errors.Is(err, ErrAuth) && len(s.keys.keys) > 1 {
		resp, sess, key, err = s.keys.accept(pkt, -1, addr, s.logger)
	}
	if err != nil {
		if n, due := s.keys.failed.count(time.Now()); due {
			s.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, err)
		}
		if resp != nil {
			ss := &serverSession{srv: s, sink: sink, key: key}
			_, _ = s.writeUDPTo(ss, resp, addr)
		}
		return
	}
	if len(s.keys.keys) > 1 {
		for i, k := range s.keys.keys {
			if k == key {
				s.mu.Lock()
				s.hints[from] = i
				s.mu.Unlock()
				break
			}
		}
	}
	s.adopt(ctx, sess, key, addr, sink, func(ss *serverSession) error {
		_, err := s.writeUDPTo(ss, resp, addr)
		return err
	})
}

func (s *Server) adopt(ctx context.Context, sess *Session, key *serverKey, addr net.Addr, sink *serverUDPSink, answer func(*serverSession) error) {
	cfg := s.cfg
	if sink != nil && sink.fakeTCP && s.cfg.Transport != "faketcp" {
		cfg.MaxWire = max(cfg.maxWire()-fakeTCPWireOverhead, 256)
	}
	l, err := cfg.newLink(sess, true)
	if err != nil {
		s.logf("link: %v", err)
		return
	}
	var up serverUpstream
	if s.upstreamHook != nil {
		up, err = s.upstreamHook(ctx, l.ID())
		if err != nil {
			s.logf("upstream for session %d: %v", l.ID(), err)
			return
		}
	}
	if s.cfg.Streams && l.PeerAnnounced(CapOldStream) && !l.Has(CapStream) && s.oldStreamsNoted.CompareAndSwap(false, true) {
		if s.logger != nil {
			s.logger.Warn("tsubasa: the client at ", addr, " is 1.0.0-rc.2 to rc.2.5 (it announces those releases' streams, which this build does not read): no stream is opened with it, and what it sends goes as packets, until it is 1.0.0-rc.3 or later. Said once, of the first such client")
		}
	}
	sesCtx, sesCancel := context.WithCancel(s.ctx)
	var rb *ReorderBuffer
	if s.cfg.Reorder {
		rb = NewReorderBuffer(0, s.cfg.reorderDepth(), s.cfg.reorderHold())
		rb.AcceptLate(time.Second)
	}
	var ssPacer *Pacer
	if s.cfg.CC {
		ssPacer = NewPacer(0)
	}
	ss := &serverSession{
		srv:    s,
		sink:   sink,
		link:   l,
		key:    key,
		up:     up,
		pacer:  ssPacer,
		rb:     rb,
		done:   make(chan struct{}),
		cancel: sesCancel,
		born:   s.born.Add(1),
		peer:   addr,
		last:   time.Now(),
	}
	ss.paths[0] = addr
	if s.handler != nil {
		ss.queue = s.handler.NewOutboundQueue(ss.writePacketBuffers)
	}
	s.mu.Lock()
	if _, exists := s.sessions[l.ID()]; exists {
		s.mu.Unlock()
		sesCancel()
		if up != nil {
			_ = up.Close()
		}
		s.logf("session id collision %d; rejecting new handshake", l.ID())
		return
	}
	s.sessions[l.ID()] = ss
	s.mu.Unlock()
	if err := answer(ss); err != nil {
		s.logf("write resp: %v", err)
		s.mu.Lock()
		if s.sessions[l.ID()] == ss {
			delete(s.sessions, l.ID())
		}
		s.mu.Unlock()
		select {
		case <-ss.done:
		default:
			close(ss.done)
		}
		sesCancel()
		if up != nil {
			_ = up.Close()
		}
		return
	}
	if key.name != "" {
		s.logf("session %d up for %v (%s)", l.ID(), addr, key.who())
	} else {
		s.logf("session %d up for %v", l.ID(), addr)
	}
	if up != nil {
		if s.single {
			s.closeUnheard(ss)
			s.singleOnce.Do(func() { go s.pumpSingle(sesCtx, up) })
		} else {
			go s.pumpUpstream(sesCtx, ss)
		}
	}
	ss.wg.Add(1)
	go func() {
		defer ss.wg.Done()
		s.runUDPSessionLoops(sesCtx, ss)
	}()
}

func (s *Server) handle(ctx context.Context, sink *serverUDPSink, pkt []byte, addr net.Addr, key int) {
	if IsInit(pkt) {
		if s.look != nil {
			return
		}
		s.accept(ctx, pkt, addr, key, sink)
		return
	}
	if len(pkt) < 4 {
		return
	}
	id := binary.BigEndian.Uint32(pkt[0:4])
	s.mu.Lock()
	ss := s.sessions[id]
	s.mu.Unlock()
	if ss == nil || (key >= 0 && ss.key != s.keys.keys[key]) {
		return
	}
	evs, path, newest, err := ss.link.DecodeOn(pkt)
	if err != nil {
		return
	}
	if !newest {
		ss.touch(path, nil)
	} else {
		if port, ok := sink.wire.(*portSock); ok {
			if ua := asUDPAddr(addr); ua != nil {
				port.confirm(ua)
			}
		}
		if ss.touch(path, addr) {
			ss.link.PathMoved(path)
		}
	}
	for _, ev := range evs {
		switch ev.Type {
		case EventData:
			s.deliverUDPUp(ss, ev)
		case EventKeepalive:
			if ev.InPlaceOf != nil {
				s.inPlaceOf(ss, ev.InPlaceOf)
			}
			if s.single {
				s.heard(ss)
			}
			if now := time.Now().UnixNano(); now-ss.kaAnswered.Load() > int64(500*time.Millisecond) {
				ss.kaAnswered.Store(now)
				_, _ = s.writeUDPTo(ss, ss.link.KeepaliveOn(path), addr)
				if s.handler != nil {
					since := time.Now().Add(-s.cfg.failover() / 2)
					for _, ip := range ss.inners() {
						s.reclaimIP(ip, ss, ss.key.name, ss.queue, since)
					}
				}
			}
		case EventPortsAsk:
			ports := s.sayPorts
			if set, ok := sink.wire.(interface{ ports() []uint16 }); ok && ports == nil {
				ports = set.ports()
			} else if la, ok := sink.wire.LocalAddr().(*net.UDPAddr); ok && ports == nil {
				ports = []uint16{uint16(la.Port)}
			}
			if len(ports) > 1 {
				ss.link.Carry(ev.Carry)
			}
			if len(ports) > 0 {
				_, _ = s.writeUDPTo(ss, ss.link.EncodePortsOn(path, ports), addr)
			}
		case EventProbeReq:
			s.respondProbeReq(ss, ev.Gen, ev.Specs)
		case EventShapeCfg:
			if err := ss.link.SetWindow(ev.Win, ev.MaxWire); err != nil {
				s.logf("session %d shapecfg rejected: %v", id, err)
			} else {
				s.logf("session %d egress shaped to wire [%d,%d] mtu %d", id, ev.Win.Lo, ev.Win.Hi, ev.MaxWire)
			}
		case EventFecCfg:
			ss.link.SetRedundancy(ev.Redundancy)
			ss.link.SetEgressLoss(ev.LossPPM)
		case EventNack:
			s.answerNack(ss, ev.Nacks)
		case EventReply:
			for _, w := range ev.Reply {
				if _, err := s.writeUDPTo(ss, w, addr); err != nil {
					break
				}
			}
		case EventStream:
			s.onStream(ctx, ss, ev)
		}
	}
}

func (s *Server) deliverUDPUp(ss *serverSession, ev Event) {
	if ss.rb == nil || !ev.Ordered {
		s.writeUp(ss, ev.Data)
		return
	}
	now := time.Now()
	ss.rbMu.Lock()
	defer ss.rbMu.Unlock()
	for _, p := range ss.rb.Push(ev.Seq, ev.Data, now) {
		s.writeUp(ss, p)
	}
	for _, p := range ss.rb.Flush(now) {
		s.writeUp(ss, p)
	}
}

func (s *Server) writeUp(ss *serverSession, pkt []byte) {
	if !s.keys.admit(ss.key, pkt) {
		return
	}
	if s.single {
		s.heard(ss)
	}
	if up := ss.upstream(); up != nil {
		if err := up.WriteApp(pkt); err != nil {
			s.logf("upstream write (sid %d): %v", ss.link.ID(), err)
		}
		return
	}
	if s.handler == nil {
		return
	}
	if src, _, ok := innerIPs(pkt); ok && ss.addInner(src) {
		s.registerIP(src, ss, ss.key.name, ss.queue)
	}
	if s.fromClient(ss, pkt) {
		return
	}
	b := makeInboundBuffer(pkt, s.handler.FrontHeadroom())
	_ = s.handler.WriteInboundBuffers([]*buf.Buffer{b})
}

func (s *Server) answerNack(ss *serverSession, nacks []NackEntry) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, w := range ss.link.AnswerNack(nacks) {
		if _, err := s.writeUDPTo(ss, w, peer); err != nil {
			return
		}
	}
}

func (s *Server) respondProbeReq(ss *serverSession, gen uint32, specs []ProbeSpec) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, size := range probeSizes(specs) {
		wire, err := ss.link.EncodeProbe(gen, size)
		if err != nil {
			continue
		}
		if _, err := s.writeUDPTo(ss, wire, peer); err != nil {
			return
		}
	}
}

func (s *Server) runUDPSessionLoops(ctx context.Context, ss *serverSession) {
	var flushC <-chan time.Time
	var adaptC <-chan time.Time
	var harqC <-chan time.Time
	var reorderC <-chan time.Time
	var fecLog fecAdaptLog
	var reported fecReported
	var rest calm
	var asked fecAsk
	var adapt *time.Timer
	ask := func(peer net.Addr) {
		w, r, loss, symbols, k := s.cfg.FEC.ask(ss.link, &rest, s.cfg.FEC.minR(), false)
		_, _ = s.writeUDPTo(ss, w, peer)
		if r < 0 {
			return
		}
		asked = fecAsk{l: ss.link, rest: r == 0, wide: rest.level == calmWide, r: r, loss: loss}
		ss.fecMu.Lock()
		ss.fecRest, ss.fecAsked = rest, asked
		ss.fecMu.Unlock()
		fecLog.report(s.cfg, ss.link, "server", loss, symbols, k, r)
	}
	if s.cfg.FEC.Enabled {
		ft := time.NewTicker(s.cfg.FEC.flushInterval())
		defer ft.Stop()
		flushC = ft.C
		adapt = time.NewTimer(jittered(s.cfg.FEC.adaptInterval()))
		adaptC = adapt.C
		if s.cfg.FEC.HARQ {
			ht := time.NewTicker(harqScanInterval)
			defer ht.Stop()
			harqC = ht.C
		}
	}
	defer func() {
		if adapt != nil {
			adapt.Stop()
		}
	}()
	resetAdapt := func() {
		if adapt == nil {
			return
		}
		adapt.Stop()
		select {
		case <-adapt.C:
		default:
		}
		adapt.Reset(jittered(s.cfg.FEC.adaptInterval()))
	}
	announced := !s.cfg.FEC.HARQ
	if ss.rb != nil {
		rt := time.NewTicker(s.cfg.reorderHold())
		defer rt.Stop()
		reorderC = rt.C
	}
	ackT := time.NewTicker(pathTick)
	defer ackT.Stop()
	ticks := 0
	ackEvery := s.cfg.ackTicks()
	if ackEvery < 1 {
		ackEvery = 1
	}
	var lastPaths string
	var lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.done:
			return
		case <-flushC:
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			for _, w := range ss.link.Flush() {
				if _, err := s.writeUDPTo(ss, w, peer); err != nil {
					break
				}
			}
			if !announced {
				announced = true
				_, _ = s.writeUDPTo(ss, ss.link.EncodeFecKeep(s.cfg.FEC.minR(), false), peer)
			}
			if prev := ss.after.Swap(nil); prev != nil {
				prev.fecMu.Lock()
				carriedRest, carried := prev.fecRest, prev.fecAsked
				prev.fecMu.Unlock()
				if carried.l != nil {
					rest, asked = carriedRest, carried
					_, _ = s.writeUDPTo(ss, asked.again(ss.link, s.cfg.FEC.minR()), peer)
					asked.l = ss.link
					ss.fecMu.Lock()
					ss.fecRest, ss.fecAsked = rest, asked
					ss.fecMu.Unlock()
					resetAdapt()
				}
			}
			if s.cfg.FEC.stirred(ss.link, &rest) {
				ask(peer)
			}
			for _, w := range ss.link.NackScan() {
				if _, err := s.writeUDPTo(ss, w, peer); err != nil {
					break
				}
			}
		case <-adaptC:
			resetAdapt()
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			if !reported.due(ss.link) {
				continue
			}
			ask(peer)
		case <-harqC:
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			for _, w := range ss.link.NackScan() {
				if _, err := s.writeUDPTo(ss, w, peer); err != nil {
					break
				}
			}
		case <-reorderC:
			now := time.Now()
			ss.rbMu.Lock()
			pkts := ss.rb.Flush(now)
			ss.rbMu.Unlock()
			for _, p := range pkts {
				s.writeUp(ss, p)
			}
		case now := <-ackT.C:
			ticks++
			for _, w := range ss.link.PathProbes() {
				s.writePathOrPeer(ss, w)
			}
			if ticks >= ackEvery {
				ticks = 0
				if ss.link.Received() {
					for _, w := range ss.link.EncodeAcks() {
						s.writePathOrPeer(ss, w)
					}
				}
			}
			if ss.link.Multipath() && now.Sub(lastLog) >= pathLogEvery {
				lastLog = now
				if line := describePaths(ss.link.Paths()); line != lastPaths {
					lastPaths = line
					s.logf("session %d paths (* carries traffic): %s", ss.link.ID(), line)
				}
			}
		}
	}
}

func describePaths(paths []PathStat) string {
	var b strings.Builder
	for i, p := range paths {
		if i > 0 {
			b.WriteString(" | ")
		}
		fmt.Fprintf(&b, "%d", p.ID)
		if p.Active {
			b.WriteString("*")
		}
		switch {
		case p.Dead:
			b.WriteString(" dead")
		case !p.Known:
			b.WriteString(" measuring")
		default:
			fmt.Fprintf(&b, " %.1f%% %dms", 100*p.Loss, p.MinRTT.Milliseconds())
		}
	}
	return b.String()
}

type fecAdaptLog struct {
	link   *Link
	lastR  int
	rounds int
}

func (a *fecAdaptLog) report(cfg Config, l *Link, who string, loss float64, symbols, k, r int) {
	if cfg.Logger == nil {
		return
	}
	a.rounds++
	if r == a.lastR && a.rounds < 10 {
		return
	}
	a.lastR, a.rounds = r, 0
	a.link = l
	cfg.Logger.Debug(fmt.Sprintf("fec: %s session %d: inbound loss %.2f%% over %d symbols, generations ~%d sources -> asking the peer for %d repairs/gen | peer asks %d", who, l.ID(), 100*loss, symbols, k, r, l.Redundancy()))
}

func (s *Server) writePathOrPeer(ss *serverSession, wire []byte) {
	var target net.Addr
	if len(wire) >= 12 {
		meta := ParseCounter(binary.BigEndian.Uint64(wire[4:12]))
		ss.mu.Lock()
		if int(meta.Path) < MaxPaths {
			target = ss.paths[meta.Path]
		}
		if target == nil {
			target = ss.peer
		}
		ss.mu.Unlock()
	} else {
		target, _ = ss.snapshot()
	}
	if target != nil {
		_, _ = s.writeUDPTo(ss, wire, target)
	}
}

func (s *Server) pumpUpstream(ctx context.Context, ss *serverSession) {
	pacer := NewPacer(0)
	up := ss.upstream()
	if up == nil {
		return
	}
	bare, _ := up.(bareUpstream)
	for {
		if ctx.Err() != nil {
			return
		}
		for h := ss.heir.Load(); h != nil; h = ss.heir.Load() {
			ss, pacer = h, NewPacer(0)
		}
		select {
		case <-ss.done:
			return
		default:
		}
		var cl classed
		var err error
		if bare != nil {
			cl, err = bare.nextBack()
		} else {
			cl.b, err = up.ReadApp()
		}
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			return
		}
		if cl.bare {
			if w, ok := encodeBare(ss.link, cl); ok {
				ss.sent.Add(1)
				peer, _ := ss.snapshot()
				if _, err := s.writeUDPTo(ss, w, peer); err != nil {
					s.logf("write to peer: %v", err)
				}
				continue
			}
			cl.b = cl.datagram()
		}
		s.sendUp(ss, cl.b, pacer)
	}
}

func (s *Server) pumpSingle(ctx context.Context, up serverUpstream) {
	pacer := NewPacer(0)
	var last *serverSession
	for ctx.Err() == nil {
		app, err := up.ReadApp()
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			return
		}
		cur := s.current.Load()
		if cur == nil {
			continue
		}
		if cur != last {
			pacer, last = NewPacer(0), cur
		}
		s.sendUp(cur, app, pacer)
	}
}

func (s *Server) sendUp(ss *serverSession, app []byte, pacer *Pacer) {
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	wires, err := ss.link.Encode(app)
	if err != nil {
		s.logf("encode: %v", err)
		return
	}
	for _, w := range wires {
		if s.cfg.CC && pacer.Pace(ss.link.PacingRate(), len(w), maxPaceWait) {
			continue
		}
		if _, err := s.writeUDPTo(ss, w, peer); err != nil {
			s.logf("write to peer: %v", err)
			return
		}
	}
}

func (s *Server) closeSession(ss *serverSession) {
	select {
	case <-ss.done:
	default:
		close(ss.done)
	}
	ss.cancel()
	ss.wg.Wait()
	if ss.queue != nil {
		ss.queue.Close()
	}
	for _, ip := range ss.inners() {
		s.unregisterIP(ip, ss)
	}
	if ss.heir.Load() == nil {
		if up := ss.upstream(); up != nil {
			_ = up.Close()
		}
	}
	s.current.CompareAndSwap(ss, nil)
	if peer, _ := ss.snapshot(); peer != nil {
		s.mu.Lock()
		delete(s.hints, addrPortOf(peer))
		s.mu.Unlock()
	}
}

func (s *Server) closeUnheard(ss *serverSession) {
	cur := s.current.Load()
	s.mu.Lock()
	var old []*serverSession
	for id, o := range s.sessions {
		if o != ss && o != cur {
			delete(s.sessions, id)
			old = append(old, o)
		}
	}
	s.mu.Unlock()
	for _, o := range old {
		s.closeSession(o)
	}
}

func (s *Server) heard(ss *serverSession) {
	for {
		cur := s.current.Load()
		if cur == ss || (cur != nil && cur.born > ss.born) {
			return
		}
		select {
		case <-ss.done:
			return
		default:
		}
		if cur != nil {
			s.follows(ss, cur)
		}
		if !s.current.CompareAndSwap(cur, ss) {
			continue
		}
		select {
		case <-ss.done:
			s.current.CompareAndSwap(ss, nil)
		default:
		}
		if cur != nil {
			s.logf("session %d replaced by session %d", cur.link.ID(), ss.link.ID())
			time.AfterFunc(replacedGrace, func() { s.drop(cur) })
		}
		return
	}
}

func (s *Server) drop(ss *serverSession) {
	s.mu.Lock()
	mine := s.sessions[ss.link.ID()] == ss
	if mine {
		delete(s.sessions, ss.link.ID())
	}
	s.mu.Unlock()
	if mine {
		s.closeSession(ss)
	}
}

func (s *Server) inPlaceOf(ss *serverSession, proof []byte) {
	if len(proof) < 4 {
		return
	}
	sid := binary.BigEndian.Uint32(proof)
	s.mu.Lock()
	old := s.sessions[sid]
	s.mu.Unlock()
	if old == nil || old == ss || old.key != ss.key || old.born > ss.born || !old.link.MovedTo(proof, ss.link.ID()) {
		return
	}
	s.mu.Lock()
	took := s.sessions[sid] == old && old.heir.CompareAndSwap(nil, ss)
	s.mu.Unlock()
	if !took {
		return
	}
	oldUp := old.upstream()
	ss.mu.Lock()
	fresh := ss.up
	ss.up = oldUp
	ss.mu.Unlock()
	if fresh != nil {
		_ = fresh.Close()
	}
	// The addresses the old session carried from the device are the new one's.
	if s.handler != nil {
		for _, ip := range old.inners() {
			if ss.addInner(ip) {
				s.registerIP(ip, ss, ss.key.name, ss.queue)
			}
		}
	}
	s.follows(ss, old)
	s.logf("session %d takes the place of session %d", ss.link.ID(), old.link.ID())
	if !s.single {
		time.AfterFunc(replacedGrace, func() { s.drop(old) })
	}
}

func (s *Server) follows(ss, old *serverSession) {
	if s.cfg.FEC.Enabled && ss.after.CompareAndSwap(nil, old) {
		ss.link.InheritFEC(old.link)
	}
}

func (s *Server) closeAllSessions() {
	s.mu.Lock()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for id, ss := range s.sessions {
		delete(s.sessions, id)
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	for _, ss := range sessions {
		s.closeSession(ss)
	}
}

func (s *Server) reaper(ctx context.Context) {
	t := time.NewTicker(s.cfg.idle() / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			wires := append([]packetWire(nil), s.wires...)
			s.mu.Unlock()
			for _, w := range wires {
				if set, ok := w.(*PortSet); ok {
					set.prune(now)
				}
			}
			cutoff := now.Add(-s.cfg.idle())
			type expiredSession struct {
				id uint32
				ss *serverSession
			}
			var expired []expiredSession
			s.mu.Lock()
			for id, ss := range s.sessions {
				if n := ss.sent.Load(); n != ss.sentSeen {
					ss.sentSeen = n
					ss.touch(0, nil)
				}
				if _, last := ss.snapshot(); last.Before(cutoff) {
					delete(s.sessions, id)
					expired = append(expired, expiredSession{id, ss})
				}
			}
			s.mu.Unlock()
			for _, item := range expired {
				s.closeSession(item.ss)
				s.logf("session %d reaped (idle)", item.id)
			}
		}
	}
}

// ServeStreamConn serves one accepted TCP/TLS stream connection.
func (s *Server) ServeStreamConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	stopSrv := context.AfterFunc(s.ctx, func() { _ = conn.Close() })
	defer stopSrv()
	var (
		sc   *StreamConn
		sess *Session
		sk   *serverKey
	)
	msgBuf := make([]byte, maxDatagram)
	if s.cfg.lookTLS() {
		if s.cfg.LookTarget != "" {
			s.lookWatchOnce.Do(func() { go s.watchSite(s.ctx) })
		}
		tc, se, k, ok := s.acceptLook(conn)
		if !ok {
			return
		}
		sc, sess, sk = NewStreamConn(tc, maxDatagram), se, k
	} else {
		if err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
			return
		}
		sc = NewStreamConn(conn, maxDatagram)
		n, err := sc.ReadMsg(msgBuf)
		if err != nil {
			return
		}
		resp, se, k, err := s.keys.accept(msgBuf[:n], -1, conn.RemoteAddr(), s.logger)
		if err != nil {
			if n, due := s.keys.failed.count(time.Now()); due {
				s.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
			}
			if resp != nil {
				_ = sc.WriteMsg(resp)
			}
			return
		}
		if err := sc.WriteMsg(resp); err != nil {
			return
		}
		sess, sk = se, k
	}
	s.tcpMu.Lock()
	s.tcpConns[sc] = struct{}{}
	s.tcpMu.Unlock()
	defer func() {
		s.tcpMu.Lock()
		delete(s.tcpConns, sc)
		s.tcpMu.Unlock()
		_ = sc.Close()
	}()
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	if s.handler == nil {
		return
	}
	l, err := NewLink(sess, Window{}, MaxUDPPayload, PolicyAuto)
	if err != nil {
		return
	}
	l.SetLossless()
	done := make(chan struct{})
	pulse := startStreamPulse(0, done, l, sc, func(time.Duration) { _ = sc.Close() })
	var innerAddrs []netip.Addr
	queue := s.handler.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
		defer bufRelease(packetBuffers)
		for _, pb := range packetBuffers {
			wires, werr := l.Encode(pb.Bytes())
			if werr != nil {
				continue
			}
			for _, w := range wires {
				if err := sc.WriteMsg(w); err != nil {
					_ = sc.Close()
					return
				}
			}
		}
	})
	defer func() {
		close(done)
		_ = sc.Close()
		pulse.wait()
		if queue != nil {
			queue.Close()
		}
		for _, ip := range innerAddrs {
			s.unregisterIP(ip, pulse)
		}
	}()
	for {
		rn, err := sc.ReadMsg(msgBuf)
		if err != nil {
			return
		}
		evs, err := l.Decode(msgBuf[:rn])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		var outBufs []*buf.Buffer
		for _, ev := range evs {
			if ev.Type == EventReply {
				for _, w := range ev.Reply {
					_ = sc.WriteMsg(w)
				}
				continue
			}
			if ev.Type == EventKeepalive {
				since := time.Now().Add(-s.cfg.failover() / 2)
				for _, ip := range innerAddrs {
					s.reclaimIP(ip, pulse, sk.name, queue, since)
				}
				continue
			}
			if ev.Type != EventData {
				continue
			}
			if !s.keys.admit(sk, ev.Data) {
				continue
			}
			if src, _, ok := innerIPs(ev.Data); ok && !slices.Contains(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				s.registerIP(src, pulse, sk.name, queue)
			}
			if s.fromClient(pulse, ev.Data) {
				continue
			}
			outBufs = append(outBufs, makeInboundBuffer(ev.Data, s.handler.FrontHeadroom()))
		}
		if len(outBufs) > 0 {
			_ = s.handler.WriteInboundBuffers(outBufs)
		}
	}
}

func bufRelease(packetBuffers []*buf.Buffer) {
	buf.ReleaseMulti(packetBuffers)
}

func (s *Server) onStream(ctx context.Context, ss *serverSession, ev Event) {
	s.onStreamRaw(ctx, ss, ev.Token, ev.Data)
}

func (s *Server) onStreamRaw(ctx context.Context, ss *serverSession, token uint32, data []byte) {
	if !s.cfg.Streams {
		if up, ok := ss.upstream().(bareUpstream); ok {
			up.bareUp(token, data)
		}
		return
	}
	k := streamKey{ss.key, token}
	s.streamMu.Lock()
	st := s.streamConns[k]
	s.streamMu.Unlock()
	if st == nil {
		st = s.newServerStreams(ctx, k, ss, token)
	}
	st.cur.Store(ss)
	st.conn.Receive(data)
}

func (s *Server) streamReserve(st *serverStreams) func(n int) time.Time {
	if s.cfg.MaxRate <= 0 {
		return nil
	}
	s.rateOnce.Do(func() {
		s.rateLine = &rateLine{rate: float64(s.cfg.MaxRate) / 8}
	})
	return func(n int) time.Time {
		return s.rateLine.take(n + st.cur.Load().link.StreamOverhead())
	}
}

func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if st := s.streamConns[k]; st != nil {
		return st
	}
	st := &serverStreams{}
	st.cur.Store(ss)
	peer, _ := ss.snapshot()
	peerIP := peerIPOf(peer)
	resume, level := s.recallPathLocked(k.key, peerIP, time.Now())
	if linkLoss := ss.link.Loss(); linkLoss > 0 {
		if resume == nil {
			resume = &rstream.Resume{Seen: linkLoss}
		} else if linkLoss > resume.Seen {
			resume.Seen = linkLoss
		}
	}
	st.conn = rstream.New(rstream.Config{
		Client:       false,
		Send:         func(p []byte) error { return s.sendStream(st, token, p) },
		SendBatch:    func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) },
		MaxPacket:    func() int { return st.cur.Load().link.MaxStreamPayload() },
		InitialRTT:   ss.link.MinRTT(),
		Reserve:      s.streamReserve(st),
		Arrived:      func() (uint64, uint64) { return st.cur.Load().link.Arrived() },
		IdleTimeout:  streamIdle,
		TailRepair:   !s.cfg.NoTailRepair,
		StreamWindow: s.cfg.StreamWindow,
		ConnWindow:   s.cfg.ConnWindow,
		SendBuffer:   s.cfg.StreamSendBuffer,
		Resume:       resume,
		Logf:         s.logf,
	})
	s.streamConns[k] = st
	s.sessionWg.Add(2)
	go func() {
		defer s.sessionWg.Done()
		s.acceptStreams(ctx, k, st)
	}()
	go func() {
		defer s.sessionWg.Done()
		s.watchPath(k.key, peerIP, level, st.conn)
	}()
	traceStream(s.logger, fmt.Sprintf("server %v", peer), st.conn)
	return st
}

func (s *Server) logf(format string, args ...any) {
	if s.logger != nil {
		s.logger.Debug(fmt.Sprintf(format, args...))
	}
}

func (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {
	ss := st.cur.Load()
	sink := ss.udpSink()
	if sink == nil {
		return net.ErrClosed
	}
	// outbound wraps with Wrap, which allocates; EncodeStreamInto's headroom is
	// only for in-place WrapInPlace. Keep the sealed packet at the slice start.
	const headroom = 0
	bp := s.txBufPool.Get().(*[]byte)
	wire, _, err := ss.link.EncodeStreamInto(*bp, headroom, token, p)
	if err != nil {
		s.txBufPool.Put(bp)
		return err
	}
	*bp = wire[:0]
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	wire, target := s.outbound(ss, wire, peer)
	s.txBufPool.Put(bp)
	if target == nil {
		return net.ErrClosed
	}
	ua := asUDPAddr(target)
	if ua == nil {
		return net.ErrClosed
	}
	if bw, ok := sink.wire.(bareWriter); ok {
		_, err = bw.writeBareToUDP(wire, ua)
		return err
	}
	_, err = sink.wire.WriteToUDP(wire, ua)
	return err
}

func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	ss := st.cur.Load()
	sink := ss.udpSink()
	if sink == nil {
		return net.ErrClosed
	}
	peer, _ := ss.snapshot()
	if peer == nil {
		return net.ErrClosed
	}
	const headroom = 0
	sp := s.txSlabPool.Get().(*[]byte)
	slab := *sp
	est := len(pkts) * 1600
	if cap(slab) < est {
		slab = make([]byte, est)
	} else {
		slab = slab[:cap(slab)]
	}
	wires := make([][]byte, 0, len(pkts))
	targets := make([]net.Addr, 0, len(pkts))
	off := 0
	var firstErr error
	for _, p := range pkts {
		var dst []byte
		rem := len(slab) - off
		usedSlab := rem >= headroom+len(p)+128
		if usedSlab {
			dst = slab[off:off]
		}
		w, _, err := ss.link.EncodeStreamInto(dst, headroom, token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if usedSlab && len(w) > 0 && &w[0] == &slab[off] {
			off += len(w)
		}
		var target net.Addr
		w, target = s.outbound(ss, w, peer)
		if target == nil {
			target = peer
		}
		wires = append(wires, w)
		targets = append(targets, target)
	}
	ss.sent.Add(1)
	if len(wires) == 0 {
		*sp = slab[:0]
		s.txSlabPool.Put(sp)
		return firstErr
	}
	start := 0
	for start < len(wires) {
		curAddr := targets[start]
		end := start + 1
		for end < len(wires) && sameNetAddr(targets[end], curAddr) {
			end++
		}
		batch := wires[start:end]
		if sink.batch != nil {
			segment := st.conn.PacketLoss() < segmentMaxLoss
			err := sink.batch.writeBatch(batch, curAddr, segment)
			if rerr := sink.batch.takeRefusal(); rerr != nil {
				s.logf("UDP segmentation offload refused (%v): sending stream packets one message each", rerr)
			}
			if err != nil {
				*sp = slab[:0]
				s.txSlabPool.Put(sp)
				return err
			}
		} else {
			ua := asUDPAddr(curAddr)
			if ua == nil {
				*sp = slab[:0]
				s.txSlabPool.Put(sp)
				return net.ErrClosed
			}
			bw, _ := sink.wire.(bareWriter)
			for _, w := range batch {
				var err error
				if bw != nil {
					_, err = bw.writeBareToUDP(w, ua)
				} else {
					_, err = sink.wire.WriteToUDP(w, ua)
				}
				if err != nil {
					*sp = slab[:0]
					s.txSlabPool.Put(sp)
					return err
				}
			}
		}
		start = end
	}
	*sp = slab[:0]
	s.txSlabPool.Put(sp)
	return firstErr
}

func (s *Server) acceptStreams(ctx context.Context, k streamKey, st *serverStreams) {
	stop := context.AfterFunc(ctx, st.conn.Close)
	defer stop()
	for {
		str, err := st.conn.Accept(ctx)
		if err != nil {
			break
		}
		if s.handler == nil {
			continue
		}
		ss := st.cur.Load()
		peer, _ := ss.snapshot()
		source := M.SocksaddrFromNet(peer)
		addr := str.Addr()
		if target, ok := strings.CutPrefix(addr, udpStreamPrefix); ok {
			dest := M.ParseSocksaddr(target)
			s.handler.NewDatagramFlow(ctx, ss.key.name, str, source, dest)
		} else {
			dest := M.ParseSocksaddr(addr)
			s.handler.NewStreamConnection(ctx, ss.key.name, str, source, dest)
		}
	}
	st.conn.Close()
	st.conn.Wait()
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
	}
	s.streamMu.Unlock()
}
