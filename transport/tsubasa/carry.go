// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// Sessions carried by a chain.
//
// A relay opens what it carries, so through a plain chain the two ends' keys,
// who the client is and the streams between them are cut at every relay.
// Here the two ends keep a session of their own and the chain carries its
// datagrams as any application's: the client's wire is a channel of the chain
// (CarryPort), and the server at the far end reads that channel as a socket
// (NewCarrier). A relay sees only bytes sealed under keys it does not have.
//
// A channel is two bytes before each datagram. Nothing opens or closes one:
// the client takes a new number for each wire it would have dialled, and the
// far end takes a channel it has not seen for a new peer, so a lossy chain
// has no exchange to lose.
//
// The session inside leaves error correction, size shaping, a look and pacing
// to the hops. Its stream packets go bare (classed): no hop repairs them or
// holds them for order, since the stream layer does both. An end without
// crypto.CapCarry is sent them as datagrams, behind their channel.

// errUpTimeout is returned by takeClassed when nothing arrived for a while; the
// callers loop and check their context or session state.
var errUpTimeout = errors.New("tsubasa: upstream read timeout")

// carryHdr is the channel number before each carried datagram.
const carryHdr = 2

// classed is a carried packet as a hop is to take it: a datagram, its channel
// before it, which the hop repairs and orders like any other; or, bare, a
// packet the hop is only to pass on, its channel beside it.
type classed struct {
	b       []byte
	channel uint32
	bare    bool
}

// datagram is a bare packet as a datagram: for a hop that takes none bare.
func (c classed) datagram() []byte {
	d := make([]byte, carryHdr+len(c.b))
	binary.BigEndian.PutUint16(d, uint16(c.channel))
	copy(d[carryHdr:], c.b)
	return d
}

// carriedPacket is a copy of b for channel: bare, or as a datagram.
func carriedPacket(b []byte, channel uint32, bare bool) classed {
	c := classed{b: b, channel: channel}
	if !bare {
		return classed{b: c.datagram()}
	}
	c.b, c.bare = append([]byte(nil), b...), true
	return c
}

// encodeBare seals a bare packet for a link whose two ends take them, when it
// fits one datagram there.
func encodeBare(l *Link, c classed) ([]byte, bool) {
	if !l.Has(CapCarry) {
		return nil, false
	}
	w, err := l.EncodeStream(c.channel, c.b, false)
	return w, err == nil
}

// barePort is the application of a client that carries for others: it says
// which of what it sends goes bare, and takes what came bare.
type barePort interface {
	nextOut() (classed, error)
	bareIn(channel uint32, pkt []byte)
}

// bareUpstream is the same of a server session's upstream.
type bareUpstream interface {
	bareUp(channel uint32, pkt []byte)
	nextBack() (classed, error)
}

// bareWire and bareWriter (in obfswire.go) are the wire sides of the same.

// takeClassed is the next of q: at once when one waits, as it does under
// load, and otherwise within a second (errUpTimeout) or until done.
func takeClassed(q chan classed, done <-chan struct{}) (classed, error) {
	select {
	case c := <-q:
		return c, nil
	default:
	}
	t := time.NewTimer(time.Second)
	defer t.Stop()
	select {
	case c := <-q:
		return c, nil
	case <-done:
		return classed{}, net.ErrClosed
	case <-t.C:
		return classed{}, errUpTimeout
	}
}

// asDatagram is c as an application that knows no classes reads it.
func asDatagram(c classed, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if c.bare {
		return c.datagram(), nil
	}
	return c.b, nil
}

// shed counts what the queues below had no room for.
var shed eventLog

// offer puts v in q, or sheds it when q is full, as a full socket buffer
// does, and says so now and then: to the ends it is loss, and of no path.
func offer[T any](q chan<- T, v T, logf func(string, ...any), way string) {
	select {
	case q <- v:
	default:
		if n, due := shed.count(time.Now()); due && logf != nil {
			logf("relay: dropped %d carried packet(s), the latest %s: %d were waiting already", n, way, cap(q))
		}
	}
}

// carryQueue is how many datagrams wait each way where a carried wire meets
// the chain: what a socket's buffer is to a socket.
const carryQueue = 1024

// CarryPort is the application of a chain's client when what the chain
// carries is sessions: hand it to the client of the first relay (as its
// ClientHandler), and to dial() for each session that goes through the chain.
type CarryPort struct {
	out    chan classed // what the sessions send, for the chain
	closed chan struct{}
	once   sync.Once

	mu    sync.Mutex
	chans map[uint16]*carriedConn
	last  uint16

	cameBare atomic.Uint64 // packets the chain brought bare
}

// NewCarryPort makes the port between a chain's client and the sessions it
// carries.
func NewCarryPort() *CarryPort {
	return &CarryPort{out: make(chan classed, carryQueue), closed: make(chan struct{}), chans: make(map[uint16]*carriedConn)}
}

// ReadPacket is what the chain's client sends next.
func (p *CarryPort) ReadPacket() ([]byte, error) { return asDatagram(p.nextOut()) }

func (p *CarryPort) nextOut() (classed, error) { return takeClassed(p.out, p.closed) }

// WritePacket takes what the chain brought: a datagram for the channel it
// names, dropped when that channel is not open.
func (p *CarryPort) WritePacket(pkt []byte) error {
	if len(pkt) >= carryHdr {
		p.deliver(uint32(binary.BigEndian.Uint16(pkt)), pkt[carryHdr:])
	}
	return nil
}

func (p *CarryPort) bareIn(channel uint32, pkt []byte) {
	p.cameBare.Add(1)
	p.deliver(channel, append([]byte(nil), pkt...)) // pkt is in the reader's buffer
}

func (p *CarryPort) deliver(channel uint32, pkt []byte) {
	if channel > 0xffff {
		return
	}
	p.mu.Lock()
	c := p.chans[uint16(channel)]
	p.mu.Unlock()
	if c != nil {
		offer(c.in, pkt, nil, "for a session here")
	}
}

// Close ends the port: the wires dialled on it read no more.
func (p *CarryPort) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

// dial opens a channel: the wire of one handshake and of the session it makes.
func (p *CarryPort) dial() (*carriedConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for range 1 << 16 {
		p.last++
		if _, taken := p.chans[p.last]; p.last != 0 && !taken {
			c := &carriedConn{p: p, channel: p.last, in: make(chan []byte, carryQueue), closed: make(chan struct{}), moved: make(chan struct{}, 1)}
			p.chans[p.last] = c
			return c, nil
		}
	}
	return nil, errors.New("tsubasa: every channel of the chain is in use")
}

// carriedConn is a client's wire through a chain: a wireConn and a net.Conn.
type carriedConn struct {
	p       *CarryPort
	channel uint16
	in      chan []byte
	closed  chan struct{}
	once    sync.Once

	mu       sync.Mutex
	deadline time.Time
	moved    chan struct{} // the deadline was set: a read under way looks at it again
}

func (c *carriedConn) Read(b []byte) (int, error) {
	for {
		select {
		case d := <-c.in:
			return copy(b, d), nil
		default:
		}
		c.mu.Lock()
		deadline := c.deadline
		c.mu.Unlock()
		var late <-chan time.Time
		var t *time.Timer
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(time.Until(deadline))
			late = t.C
		}
		var d []byte
		var err error
		again := false
		select {
		case d = <-c.in:
		case <-late:
			err = os.ErrDeadlineExceeded
		case <-c.closed:
			err = net.ErrClosed
		case <-c.p.closed:
			err = net.ErrClosed
		case <-c.moved:
			again = true
		}
		if t != nil {
			t.Stop()
		}
		if !again {
			return copy(b, d), err
		}
	}
}

func (c *carriedConn) Write(b []byte) (int, error) { return c.send(b, false) }

func (c *carriedConn) writeBare(b []byte) (int, error) { return c.send(b, true) }

func (c *carriedConn) send(b []byte, bare bool) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.p.out <- carriedPacket(b, uint32(c.channel), bare):
	default: // shed, as a full socket buffer does
	}
	return len(b), nil
}

// SetReadDeadline bounds reads, the one under way too, as a socket's does: a
// client that has made its session again ends its read of the old wire so.
func (c *carriedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.moved <- struct{}{}:
	default:
	}
	return nil
}

// The rest of net.Conn. A carried wire is a connected datagram socket to the
// far end of the chain; writes never block, so SetDeadline only bounds reads.
func (c *carriedConn) LocalAddr() net.Addr           { return carriedFar }
func (c *carriedConn) RemoteAddr() net.Addr          { return carriedFar }
func (c *carriedConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *carriedConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (c *carriedConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.p.mu.Lock()
		delete(c.p.chans, c.channel)
		c.p.mu.Unlock()
	})
	return nil
}

// carriedFar stands for the server at the far end of a chain where a client
// wants an address: the chain has the address, the session inside has none.
var carriedFar = &net.UDPAddr{IP: net.IP{0xfd, 'c', 'a', 'r', 'r', 'i', 'e', 'd', 0, 0, 0, 0, 0, 0, 0, 1}, Port: 1}

// carryApp is the ClientHandler of the chain's client: what the chain brought
// back, framed with its channel, goes to the CarryPort to reach the session
// on that channel.
type carryApp struct {
	port *CarryPort
}

func (a carryApp) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, pb := range packetBuffers {
		// CarryPort hands the bytes to the channel's reader, which may read
		// after the client's buffer has gone back to its pool.
		pkt := append([]byte(nil), pb.Bytes()...)
		_ = a.port.WritePacket(pkt)
		pb.Release()
	}
	return nil
}

func (a carryApp) FrontHeadroom() int { return 0 }

// nextOut and bareIn make carryApp a barePort: the chain's client asks its
// application what goes bare (the payloads of the sessions, stream packets
// of the sessions' own links) and hands it what came back bare.
func (a carryApp) nextOut() (classed, error) { return a.port.nextOut() }

func (a carryApp) bareIn(channel uint32, pkt []byte) {
	a.port.bareIn(channel, pkt)
}

// startCarryPump forwards what the carried sessions send to the chain, in its
// own goroutine; it ends when the port closes or ctx is done.
func startCarryPump(ctx context.Context, port *CarryPort, chain *Client) {
	go func() {
		for {
			cl, err := port.nextOut()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue // a quiet second: check ctx and read again
			}
			if ctx.Err() != nil {
				return
			}
			if err := writeCarried(chain, cl); err != nil && ctx.Err() != nil {
				return
			}
		}
	}()
}

// writeCarried sends one packet of a carried session over the chain's
// client. A bare packet goes as the chain's own link stream packet, behind
// its channel, when the link can carry it; otherwise both bare and datagram
// packets go as the chain's datagrams, the channel in front.
func writeCarried(chain *Client, cl classed) error {
	if cl.bare {
		chain.udpMu.Lock()
		ul, conns := chain.udpLink, chain.udpConns
		chain.udpMu.Unlock()
		if ul != nil && len(conns) > 0 && ul.Has(CapCarry) {
			if err := chain.sendStream(cl.channel, cl.b, false); err == nil {
				return nil
			}
		}
		chain.tcpMu.Lock()
		tl, tc := chain.tcpLink, chain.tcpConn
		chain.tcpMu.Unlock()
		if tl != nil && tc != nil && tl.Has(CapCarry) {
			w, err := tl.EncodeStream(cl.channel, cl.b, false)
			if err != nil {
				return err
			}
			return tc.WriteMsg(w)
		}
	}
	pkt := cl.b
	if cl.bare {
		// A bare packet is the payload alone; as a datagram it goes behind
		// the channel like one the port read.
		pkt = cl.datagram()
	}
	bb := makeInboundBuffer(pkt, 0)
	return chain.WritePacketBuffers([]*buf.Buffer{bb})
}

// CarriedOverhead is what a carried session adds to each of its datagrams:
// the channel.
const CarriedOverhead = carryHdr

// carriedConfig is cfg without what a chain does for the session it carries:
// repairs, the sizes kept clear of, the look and the rest are each hop's.
func carriedConfig(cfg Config) Config {
	cfg.FEC = FECConfig{}
	cfg.Win = Window{}
	cfg.CC = false
	cfg.Obfs, cfg.ObfsMode, cfg.Look, cfg.LookName, cfg.LookTarget = false, ObfsModePlain, "", "", ""
	cfg.Transport, cfg.Paths, cfg.Hop, cfg.ServerPortRange, cfg.Autotune = "", 1, 0, PortRange{}, 0
	return cfg
}

// CarriedConfig is carriedConfig for callers outside the package: the
// configuration of the server (or client) running on a carrier's carried wire,
// without the last hop's own repairs, window, look and wire transport. The
// caller sets MaxWire from CarriedSizes(cfg.MaxWire).
func CarriedConfig(cfg Config) Config { return carriedConfig(cfg) }

// NewCarrier is the server of a chain's last hop where what the chain carries
// is sessions. It returns the wire they come in on: another server runs on it
// as on a socket, under its own keys, and each channel of each client of this
// one is a peer to it.
//
// conn is the wire the last hop comes in on; run the returned server on it with
// srv.ServeWire(ctx, conn), and run the inner server on the returned carried
// wire with inner.ServeWire(ctx, wire).
func NewCarrier(ctx context.Context, conn packetWire, cfg Config) (*Server, packetWire) {
	_ = conn // the caller serves the carrier on it with ServeWire
	w := &carriedWire{in: make(chan carriedDatagram, carryQueue), closed: make(chan struct{}), carriers: make(map[uint32]*carrier)}
	cfg.bare = true
	cfg.Streams = false
	cfg.Peers = nil
	cfg.Transport = "udp"
	if ctx == nil {
		ctx = context.Background()
	}
	s, err := NewServer(ServerOptions{
		Context: ctx,
		Logger:  cfg.Logger,
		Config:  cfg,
		Upstream: func(context.Context, uint32) (serverUpstream, error) {
			return w.join(), nil
		},
	})
	if err != nil {
		if cfg.Logger != nil {
			cfg.Logger.Error("tsubasa: carrier: ", err)
		}
		return nil, w
	}
	return s, w
}

// Carried is where a VPN server takes the last hop of chains that carry
// sessions with it (Config.Carried).
type Carried struct {
	// Conn is the wire the last hop comes to: what ListenWire or ListenPorts
	// returns. The caller closes it.
	Conn packetWire
	// PSK is the last hop's key: the chain's, not the server's. A relay that
	// held the server's key could answer the server's clients in its place.
	PSK []byte
}

// hopCost is what a hop's own framing takes of each datagram: at the default
// -mtu, 1452, it carries 1380, a TUN's MTU over one hop.
const hopCost = 1452 - 1380

// CarriedSizes is, for a session carried by a chain whose hop from this end
// puts datagrams of up to hopMaxWire on the wire (0: the default -mtu), the
// session's MaxWire and the MTU for its TUN. A hop further on with a smaller
// -mtu splits what does not fit.
func CarriedSizes(hopMaxWire int) (maxWire, mtu int) {
	if hopMaxWire <= 0 {
		hopMaxWire = 1452
	}
	maxWire = hopMaxWire - hopCost - carryHdr
	return maxWire, maxWire - Overhead - DataHdr
}

// carriedWire is the wire of carried sessions at the far end: a packetWire.
// A peer's address there names the session of the chain that brought it and
// its channel: where an answer goes back.
type carriedWire struct {
	in     chan carriedDatagram
	closed chan struct{}
	once   sync.Once

	mu       sync.Mutex
	carriers map[uint32]*carrier
	last     uint32
	deadline time.Time

	cameBare atomic.Uint64 // packets the chain brought bare
}

type carriedDatagram struct {
	b    []byte
	from *net.UDPAddr
}

// carriedPeer is the address of a channel of a carrier, and carrierOf reads
// it back.
func carriedPeer(id uint32, channel uint16) *net.UDPAddr {
	ip := net.IP{0xfd, 'c', 'a', 'r', 'r', 'i', 'e', 'd', 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(ip[12:], id)
	return &net.UDPAddr{IP: ip, Port: int(channel)}
}

func carrierOf(addr *net.UDPAddr) (id uint32, channel uint16, ok bool) {
	if addr == nil || len(addr.IP) != net.IPv6len || string(addr.IP[:8]) != "\xfdcarried" || addr.Port < 1 || addr.Port > 0xffff {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(addr.IP[12:]), uint16(addr.Port), true
}

func (w *carriedWire) join() *carrier {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		w.last++
		if _, taken := w.carriers[w.last]; w.last != 0 && !taken {
			break
		}
	}
	c := &carrier{w: w, id: w.last, back: make(chan classed, carryQueue), closed: make(chan struct{})}
	w.carriers[c.id] = c
	return c
}

func (w *carriedWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	select {
	case d := <-w.in:
		return copy(b, d.b), d.from, nil
	default:
	}
	w.mu.Lock()
	deadline := w.deadline
	w.mu.Unlock()
	var late <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		late = t.C
	}
	select {
	case d := <-w.in:
		return copy(b, d.b), d.from, nil
	case <-late:
		return 0, nil, os.ErrDeadlineExceeded
	case <-w.closed:
		return 0, nil, net.ErrClosed
	}
}

func (w *carriedWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return w.send(b, addr, false)
}

func (w *carriedWire) writeBareToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return w.send(b, addr, true)
}

func (w *carriedWire) send(b []byte, addr *net.UDPAddr, bare bool) (int, error) {
	if id, channel, ok := carrierOf(addr); ok {
		w.mu.Lock()
		c := w.carriers[id]
		w.mu.Unlock()
		if c != nil {
			offer(c.back, carriedPacket(b, uint32(channel), bare), nil, "on its way back into the chain")
		}
	}
	return len(b), nil
}

func (w *carriedWire) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.mu.Unlock()
	return nil
}

func (w *carriedWire) LocalAddr() net.Addr { return carriedFar }

func (w *carriedWire) Close() error {
	w.once.Do(func() { close(w.closed) })
	return nil
}

// carrier is one session of the chain at the far end, as the upstream of
// that session: what it decodes goes to the carried wire, and what the
// server on that wire sends to its channels comes back through it.
type carrier struct {
	w      *carriedWire
	id     uint32
	back   chan classed
	closed chan struct{}
	once   sync.Once
}

func (c *carrier) WriteApp(app []byte) error {
	if len(app) >= carryHdr {
		c.deliver(uint32(binary.BigEndian.Uint16(app)), app[carryHdr:])
	}
	return nil
}

func (c *carrier) bareUp(channel uint32, pkt []byte) {
	c.w.cameBare.Add(1)
	c.deliver(channel, pkt)
}

func (c *carrier) deliver(channel uint32, pkt []byte) {
	if channel == 0 || channel > 0xffff {
		return
	}
	offer(c.w.in, carriedDatagram{append([]byte(nil), pkt...), carriedPeer(c.id, uint16(channel))}, nil, "come out of the chain")
}

func (c *carrier) ReadApp() ([]byte, error) { return asDatagram(c.nextBack()) }

func (c *carrier) nextBack() (classed, error) { return takeClassed(c.back, c.closed) }

func (c *carrier) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.w.mu.Lock()
		delete(c.w.carriers, c.id)
		c.w.mu.Unlock()
	})
	return nil
}
