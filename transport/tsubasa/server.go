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

	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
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
)

type ServerHandler interface {
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
	NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue
	NewStreamConnection(ctx context.Context, user string, conn net.Conn, source M.Socksaddr, destination M.Socksaddr)
	NewDatagramFlow(ctx context.Context, user string, stream *rstream.Stream, source M.Socksaddr, destination M.Socksaddr)
}

type ServerOptions struct {
	Context context.Context
	Logger  logger.ContextLogger
	Config  Config
	Handler ServerHandler
}

type serverKey struct {
	name    string
	allowed []netip.Prefix
	refuse  string
	obf     *Obfuscator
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
		return "shared"
	}
	return sk.name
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

type keyring struct {
	keys     []*serverKey
	resp     *Responder
	reserved []netip.Prefix
	gate     trialGate
	refused  eventLog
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
		if cfg.Obfs {
			sk.obf = NewObfuscator(psk, cfg.ObfsMode)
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
	caps := DefaultCapabilities
	if cfg.DisablePQ {
		caps &^= CapPQ
	}
	if !cfg.Streams {
		caps &^= CapStream | CapDatagram
	}
	k.resp.Announce(caps)
	return k
}

func (k *keyring) accept(pkt []byte, only int, from net.Addr, log logger.ContextLogger) (resp []byte, sess *Session, key *serverKey, err error) {
	start := time.Now()
	if only < 0 && !k.gate.open(start) {
		return nil, nil, nil, errors.New("tsubasa: trial gate exhausted")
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
		if n, due := k.refused.count(time.Now()); due && log != nil {
			log.Warn("tsubasa: refused ", n, " handshake(s), latest from ", from, " as ", sk.who(), ": ", sk.refuse)
		}
		return nil, nil, nil, fmt.Errorf("tsubasa: handshake under refused key (%s)", sk.who())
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

type streamKey struct {
	key   *serverKey
	token uint32
}

type serverUDPSink struct {
	conn    net.PacketConn
	batch   *udpBatchWriter
	fakeTCP bool
}

type Server struct {
	ctx     context.Context
	cancel  context.CancelFunc
	logger  logger.ContextLogger
	cfg     Config
	keys    *keyring
	handler ServerHandler

	mu       sync.Mutex
	udpSink  atomic.Pointer[serverUDPSink]
	udpConns []net.PacketConn
	sessions map[uint32]*serverSession
	hints    map[netip.AddrPort]int

	hubMu sync.RWMutex
	byIP  map[netip.Addr]hubRoute

	streamMu    sync.Mutex
	streamConns map[streamKey]*serverStreams
	pathMem     map[pathKey]pathMemory

	tcpMu      sync.Mutex
	tcpConns   map[*StreamConn]struct{}
	sessionWg  sync.WaitGroup
	closedOnce sync.Once

	txBufPool  sync.Pool
	txSlabPool sync.Pool
}

type serverSession struct {
	srv        *Server
	sink       *serverUDPSink
	link       *Link
	key        *serverKey
	pacer      *Pacer
	rb         *ReorderBuffer
	rbMu       sync.Mutex
	queue      *tun.OutboundQueue
	done       chan struct{}
	cancel     context.CancelFunc
	wg         sync.WaitGroup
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

func (ss *serverSession) touch(path uint8, addr net.Addr) {
	ss.touchAt(path, addr, time.Now())
}

func (ss *serverSession) touchAt(path uint8, addr net.Addr, now time.Time) {
	ss.mu.Lock()
	if addr != nil {
		if path == 0 || ss.peer == nil {
			ss.peer = addr
		}
		if int(path) < MaxPaths {
			ss.paths[path] = addr
		}
	}
	ss.last = now
	ss.mu.Unlock()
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
	ctx, cancel := context.WithCancel(options.Context)
	return &Server{
		ctx:         ctx,
		cancel:      cancel,
		logger:      options.Logger,
		cfg:         options.Config,
		keys:        newKeyring(options.Config),
		handler:     options.Handler,
		sessions:    make(map[uint32]*serverSession),
		hints:       make(map[netip.AddrPort]int),
		byIP:        make(map[netip.Addr]hubRoute),
		streamConns: make(map[streamKey]*serverStreams),
		tcpConns:    make(map[*StreamConn]struct{}),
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
		s.mu.Lock()
		sink := s.udpSink.Swap(nil)
		if sink != nil {
			_ = sink.conn.Close()
		}
		conns := s.udpConns
		s.udpConns = nil
		for _, c := range conns {
			_ = c.Close()
		}
		sessions := make([]*serverSession, 0, len(s.sessions))
		for _, ss := range s.sessions {
			sessions = append(sessions, ss)
		}
		clear(s.sessions)
		s.mu.Unlock()

		for _, ss := range sessions {
			s.closeUDPSession(ss)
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

		s.sessionWg.Wait()
	})
	return nil
}

func (s *Server) registerIP(ip netip.Addr, owner any, user string, queue *tun.OutboundQueue) {
	s.hubMu.Lock()
	s.byIP[ip] = hubRoute{owner: owner, user: user, queue: queue}
	s.hubMu.Unlock()
}

func (s *Server) unregisterIP(ip netip.Addr, owner any) {
	s.hubMu.Lock()
	if r, ok := s.byIP[ip]; ok && r.owner == owner {
		delete(s.byIP, ip)
	}
	s.hubMu.Unlock()
}

func (s *Server) Contains(address netip.Addr) bool {
	s.hubMu.RLock()
	_, ok := s.byIP[address]
	s.hubMu.RUnlock()
	return ok
}

func (s *Server) AuthenticatedUsername(address netip.Addr) string {
	s.hubMu.RLock()
	r, ok := s.byIP[address]
	s.hubMu.RUnlock()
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
	s.hubMu.RLock()
	r := s.byIP[dst]
	s.hubMu.RUnlock()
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
		s.hubMu.RLock()
		r := s.byIP[dst]
		s.hubMu.RUnlock()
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
	for _, conn := range conns {
		if rcvBuf := setUDPSocketBuffers(conn); !warnedRcv && rcvBuf > 0 && rcvBuf < 1<<20 && s.logger != nil {
			warnedRcv = true
			s.logger.Warn("tsubasa: UDP receive buffer capped at ", rcvBuf, " bytes; consider raising net.core.rmem_max or granting CAP_NET_ADMIN")
		}
	}
	s.mu.Lock()
	s.udpConns = append([]net.PacketConn(nil), conns...)
	s.mu.Unlock()
	sinks := make([]*serverUDPSink, len(conns))
	for i, c := range conns {
		_, isFake := c.(fakeTCPMarker)
		sinks[i] = &serverUDPSink{
			conn:    c,
			batch:   newUDPBatchWriter(c),
			fakeTCP: isFake,
		}
	}
	s.udpSink.Store(sinks[0])

	for _, c := range conns {
		stopCancel := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stopCancel()
		stopSrv := context.AfterFunc(s.ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stopSrv()
	}

	s.sessionWg.Add(1)
	go func() {
		defer s.sessionWg.Done()
		s.reaper(ctx)
	}()

	var rxWg sync.WaitGroup
	errs := make(chan error, len(conns))
	for _, sink := range sinks {
		rxWg.Add(1)
		go func(sk *serverUDPSink) {
			defer rxWg.Done()
			if err := s.serveOnePacketConn(ctx, sk); err != nil {
				select {
				case errs <- err:
				default:
				}
			}
		}(sink)
	}
	rxWg.Wait()
	select {
	case err := <-errs:
		return err
	default:
		return nil
	}
}

func (s *Server) serveOnePacketConn(ctx context.Context, sink *serverUDPSink) error {
	rxBuf := make([]byte, 0, maxDatagram)
	if br := newUDPBatchReader(sink.conn); br != nil {
		for {
			n, err := br.readBatch()
			if err != nil {
				if ctx.Err() != nil || s.ctx.Err() != nil {
					return nil
				}
				return err
			}
			now := time.Now()
			for i := 0; i < n; i++ {
				s.handleRawUDPPacket(ctx, sink, &rxBuf, br.packet(i), br.addr(i), now)
			}
		}
	}

	buf := make([]byte, maxDatagram)
	for {
		n, addr, err := sink.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || s.ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.handleRawUDPPacket(ctx, sink, &rxBuf, buf[:n], addr, time.Now())
	}
}

func (s *Server) handleRawUDPPacket(ctx context.Context, sink *serverUDPSink, rxBuf *[]byte, pkt []byte, addr net.Addr, now time.Time) {
	key := -1
	if s.cfg.Obfs {
		inner, k, ok := s.unwrapUDP(pkt, addr)
		if !ok {
			return
		}
		pkt, key = inner, k
	}
	s.handleUDPPacket(ctx, sink, rxBuf, pkt, addr, key, now)
}

func (s *Server) unwrapUDP(pkt []byte, addr net.Addr) (inner []byte, key int, ok bool) {
	ks := s.keys.keys
	if len(ks) == 1 {
		inner, err := ks[0].obf.UnwrapInPlace(pkt)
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
	var from netip.AddrPort
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		from = ap
	}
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
	inner, err := ks[key].obf.UnwrapInPlace(pkt)
	return inner, key, err == nil
}

func (s *Server) writeUDPTo(ss *serverSession, wire []byte, addr net.Addr) (int, error) {
	if ss.key.obf != nil {
		wire = ss.key.obf.Wrap(wire)
	}
	sink := ss.udpSink()
	if sink == nil {
		return 0, net.ErrClosed
	}
	return sink.conn.WriteTo(wire, addr)
}

func (s *Server) handleUDPPacket(ctx context.Context, sink *serverUDPSink, rxBuf *[]byte, pkt []byte, addr net.Addr, key int, now time.Time) {
	if IsInit(pkt) {
		resp, sess, sk, err := s.keys.accept(pkt, key, addr, s.logger)
		if err != nil {
			if resp != nil && sk != nil {
				if sk.obf != nil {
					resp = sk.obf.Wrap(resp)
				}
				replySink := sink
				if replySink == nil {
					replySink = s.udpSink.Load()
				}
				if replySink != nil {
					_, _ = replySink.conn.WriteTo(resp, addr)
				}
			}
			return
		}
		linkCfg := s.cfg
		if sink != nil && sink.fakeTCP {
			linkCfg.MaxWire = max(linkCfg.maxWire()-fakeTCPWireOverhead, 256)
		}
		l, err := linkCfg.newLink(sess)
		if err != nil {
			return
		}
		var rb *ReorderBuffer
		if s.cfg.Reorder {
			rb = NewReorderBuffer(0, s.cfg.reorderDepth(), s.cfg.reorderHold())
			rb.AcceptLate(time.Second)
		}
		sesCtx, sesCancel := context.WithCancel(s.ctx)
		var ssPacer *Pacer
		if s.cfg.CC {
			ssPacer = NewPacer(0)
		}
		ss := &serverSession{
			srv:    s,
			sink:   sink,
			link:   l,
			key:    sk,
			pacer:  ssPacer,
			rb:     rb,
			done:   make(chan struct{}),
			cancel: sesCancel,
			peer:   addr,
			last:   time.Now(),
		}
		ss.queue = s.handler.NewOutboundQueue(ss.writePacketBuffers)
		ss.paths[0] = addr

		s.mu.Lock()
		s.sessions[l.ID()] = ss
		s.mu.Unlock()

		_, _ = s.writeUDPTo(ss, resp, addr)

		ss.wg.Add(1)
		go func() {
			defer ss.wg.Done()
			s.runUDPSessionLoops(sesCtx, ss)
		}()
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
	var touched bool
	onStream := func(token uint32, data []byte) {
		var pktPath uint8
		if len(pkt) >= 12 {
			pktPath = ParseCounter(binary.BigEndian.Uint64(pkt[4:12])).Path
		}
		ss.touchAt(pktPath, addr, now)
		touched = true
		s.onStreamRaw(ctx, ss, token, data)
	}
	evs, path, nextBuf, err := ss.link.DecodeOnInto(*rxBuf, pkt, now, onStream)
	*rxBuf = nextBuf
	if err != nil {
		return
	}
	if !touched {
		ss.touchAt(path, addr, now)
	}
	for _, ev := range evs {
		switch ev.Type {
		case EventData:
			s.deliverUDPUp(ss, ev)
		case EventProbeReq:
			for _, spec := range ev.Specs {
				for i := 0; i < int(spec.Count); i++ {
					if p, perr := ss.link.EncodeProbe(ev.Gen, int(spec.Size)); perr == nil {
						_, _ = s.writeUDPTo(ss, p, addr)
					}
				}
			}
		case EventShapeCfg:
			_ = ss.link.SetWindow(ev.Win, ev.MaxWire)
		case EventFecCfg:
			ss.link.SetRedundancy(ev.Redundancy)
			ss.link.SetEgressLoss(ev.LossPPM)
		case EventNack:
			peer, _ := ss.snapshot()
			if peer != nil {
				for _, w := range ss.link.AnswerNack(ev.Nacks) {
					_, _ = s.writeUDPTo(ss, w, peer)
				}
			}
		case EventReply:
			for _, w := range ev.Reply {
				_, _ = s.writeUDPTo(ss, w, addr)
			}
		case EventStream:
			s.onStreamRaw(ctx, ss, ev.Token, ev.Data)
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
	if src, _, ok := innerIPs(pkt); ok && ss.addInner(src) {
		s.registerIP(src, ss, ss.key.name, ss.queue)
	}
	b := makeInboundBuffer(pkt, s.handler.FrontHeadroom())
	_ = s.handler.WriteInboundBuffers([]*buf.Buffer{b})
}

func (s *Server) runUDPSessionLoops(ctx context.Context, ss *serverSession) {
	var flushC <-chan time.Time
	var adaptC <-chan time.Time
	var harqC <-chan time.Time
	var reorderC <-chan time.Time

	if s.cfg.FEC.Enabled {
		ft := time.NewTicker(s.cfg.FEC.flushInterval())
		defer ft.Stop()
		flushC = ft.C

		at := time.NewTicker(s.cfg.FEC.adaptInterval())
		defer at.Stop()
		adaptC = at.C

		if s.cfg.FEC.HARQ {
			ht := time.NewTicker(harqScanInterval)
			defer ht.Stop()
			harqC = ht.C
		}
	}
	if ss.rb != nil {
		rt := time.NewTicker(s.cfg.reorderHold())
		defer rt.Stop()
		reorderC = rt.C
	}
	ackT := time.NewTicker(pathTick)
	defer ackT.Stop()
	ticks := 0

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
				_, _ = s.writeUDPTo(ss, w, peer)
			}
		case <-adaptC:
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			loss, symbols := ss.link.InboundLossSample()
			k := int(ss.link.PeerGenerationSize() + 0.5)
			r := s.cfg.FEC.redundancyFor(loss, symbols, k, s.cfg.FEC.minR())
			ppm := int(loss * 1_000_000)
			_, _ = s.writeUDPTo(ss, ss.link.EncodeFecCfg(r, ppm), peer)
		case <-harqC:
			peer, _ := ss.snapshot()
			if peer == nil {
				continue
			}
			for _, w := range ss.link.NackScan() {
				_, _ = s.writeUDPTo(ss, w, peer)
			}
		case <-reorderC:
			now := time.Now()
			ss.rbMu.Lock()
			pkts := ss.rb.Flush(now)
			ss.rbMu.Unlock()
			for _, p := range pkts {
				s.writeUp(ss, p)
			}
		case <-ackT.C:
			ticks++
			for _, w := range ss.link.PathProbes() {
				s.writePathOrPeer(ss, w)
			}
			if ticks >= int(pathAckInterval/pathTick) {
				ticks = 0
				for _, w := range ss.link.EncodeAcks() {
					s.writePathOrPeer(ss, w)
				}
			}
		}
	}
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

func (s *Server) closeUDPSession(ss *serverSession) {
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
}

func (s *Server) reaper(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	idle := s.cfg.idle()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return
		case now := <-t.C:
			var expired []*serverSession
			s.mu.Lock()
			for id, ss := range s.sessions {
				_, last := ss.snapshot()
				if now.Sub(last) > idle {
					delete(s.sessions, id)
					expired = append(expired, ss)
				}
			}
			s.mu.Unlock()
			for _, ss := range expired {
				s.closeUDPSession(ss)
			}
		}
	}
}

// ServeStreamConn serves one accepted TCP/TLS stream connection.
func (s *Server) ServeStreamConn(ctx context.Context, conn net.Conn) {
	sc := NewStreamConn(conn, maxDatagram)
	s.tcpMu.Lock()
	s.tcpConns[sc] = struct{}{}
	s.tcpMu.Unlock()
	defer func() {
		s.tcpMu.Lock()
		delete(s.tcpConns, sc)
		s.tcpMu.Unlock()
		_ = sc.Close()
	}()

	stopCancel := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stopCancel()

	if err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
		return
	}
	msgBuf := make([]byte, maxDatagram)
	n, err := sc.ReadMsg(msgBuf)
	if err != nil {
		return
	}
	resp, sess, sk, err := s.keys.accept(msgBuf[:n], -1, conn.RemoteAddr(), s.logger)
	if err != nil {
		if resp != nil {
			_ = sc.WriteMsg(resp)
		}
		return
	}
	if err := sc.WriteMsg(resp); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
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
			s.unregisterIP(ip, sc)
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
			if ev.Type != EventData {
				continue
			}
			if !s.keys.admit(sk, ev.Data) {
				continue
			}
			if src, _, ok := innerIPs(ev.Data); ok && !slices.Contains(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				s.registerIP(src, sc, sk.name, queue)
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
		Client:      false,
		Send:        func(p []byte) error { return s.sendStream(st, token, p) },
		SendBatch:   func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) },
		MaxPacket:   func() int { return st.cur.Load().link.MaxStreamPayload() },
		InitialRTT:  ss.link.MinRTT(),
		Resume:      resume,
		IdleTimeout: streamIdle,
		TailRepair:  !s.cfg.NoTailRepair,
		Logf:        s.logf,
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
	headroom := 0
	if ss.key.obf != nil {
		headroom = ObfsOverhead
	}
	bp := s.txBufPool.Get().(*[]byte)
	wire, path, err := ss.link.EncodeStreamInto(*bp, headroom, token, p)
	if err != nil {
		s.txBufPool.Put(bp)
		return err
	}
	*bp = wire[:0]
	if ss.key.obf != nil {
		wire = ss.key.obf.WrapInPlace(wire)
	}
	ss.touch(0, nil)
	target := ss.pathAddr(path)
	if target == nil {
		s.txBufPool.Put(bp)
		return net.ErrClosed
	}
	_, err = sink.conn.WriteTo(wire, target)
	s.txBufPool.Put(bp)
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
	var addrs [MaxPaths]net.Addr
	peer := ss.pathsSnapshot(time.Now(), &addrs)
	if peer == nil {
		return net.ErrClosed
	}
	headroom := 0
	if ss.key.obf != nil {
		headroom = ObfsOverhead
	}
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
		w, path, err := ss.link.EncodeStreamInto(dst, headroom, token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if usedSlab && len(w) > 0 && &w[0] == &slab[off] {
			off += len(w)
		}
		if ss.key.obf != nil {
			w = ss.key.obf.WrapInPlace(w)
		}
		target := addrs[path]
		if target == nil {
			target = peer
		}
		wires = append(wires, w)
		targets = append(targets, target)
	}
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
			if rerr := sink.batch.takeRefusal(); rerr != nil && s.logger != nil {
				s.logger.Debug("tsubasa: UDP GSO refused (", rerr, "), falling back to sendmmsg")
			}
			if err != nil {
				*sp = slab[:0]
				s.txSlabPool.Put(sp)
				return err
			}
		} else {
			for _, w := range batch {
				if _, err := sink.conn.WriteTo(w, curAddr); err != nil {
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
