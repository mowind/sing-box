package tsubasa

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

const (
	DefaultMTU     = 1380
	DefaultWireMTU = 1452
	maxDatagram    = 65535
	segmentMaxLoss = 0.05
)

type FECConfig struct {
	Enabled        bool
	MaxGen         int
	FlushInterval  time.Duration
	MinRedundancy  int
	MaxRedundancy  int
	AdaptInterval  time.Duration
	ResidualTarget float64
	HARQ           bool
}

func (f FECConfig) maxGen() int {
	if f.MaxGen <= 0 {
		return 16
	}
	if f.MaxGen > fec.MaxGenK {
		return fec.MaxGenK
	}
	return f.MaxGen
}

func (f FECConfig) flushInterval() time.Duration {
	if f.FlushInterval <= 0 {
		return 25 * time.Millisecond
	}
	return f.FlushInterval
}

func (f FECConfig) adaptInterval() time.Duration {
	if f.AdaptInterval <= 0 {
		return 2 * time.Second
	}
	return f.AdaptInterval
}

func (f FECConfig) minR() int {
	if f.MinRedundancy <= 0 {
		return 1
	}
	return f.MinRedundancy
}

func (f FECConfig) maxR() int {
	if f.MaxRedundancy <= 0 || f.MaxRedundancy > f.maxGen() {
		return f.maxGen()
	}
	return f.MaxRedundancy
}

func (f FECConfig) target() float64 {
	if f.ResidualTarget <= 0 {
		return 1e-3
	}
	return f.ResidualTarget
}

func (f FECConfig) generationFor(k int) int {
	if k < 1 {
		return f.maxGen()
	}
	if k > fec.MaxGenK {
		return fec.MaxGenK
	}
	return k
}

func (f FECConfig) redundancyFor(loss float64, symbols, k, minR int) int {
	if minR < 1 {
		minR = 1
	}
	p := loss
	if symbols > 0 {
		p = fec.WilsonUpper(loss, symbols, 1.645)
	}
	return fec.RepairsFor(p, f.generationFor(k), f.target(), minR, f.maxR())
}

func (f FECConfig) validate() error {
	if f.MaxGen < 0 || f.MaxGen > fec.MaxGenK {
		return fmt.Errorf("tsubasa: FEC max_gen %d out of range 0..%d", f.MaxGen, fec.MaxGenK)
	}
	maxGen := f.maxGen()
	if f.MinRedundancy < 0 || f.MinRedundancy > maxGen {
		return fmt.Errorf("tsubasa: FEC min_redundancy %d out of range 0..%d", f.MinRedundancy, maxGen)
	}
	if f.MaxRedundancy < 0 || f.MaxRedundancy > maxGen {
		return fmt.Errorf("tsubasa: FEC max_redundancy %d out of range 0..%d", f.MaxRedundancy, maxGen)
	}
	if f.MinRedundancy > 0 && f.MaxRedundancy > 0 && f.MinRedundancy > f.MaxRedundancy {
		return fmt.Errorf("tsubasa: FEC min_redundancy exceeds max_redundancy")
	}
	if f.FlushInterval < 0 || f.AdaptInterval < 0 {
		return fmt.Errorf("tsubasa: FEC intervals must not be negative")
	}
	if f.ResidualTarget < 0 || f.ResidualTarget >= 1 {
		return fmt.Errorf("tsubasa: FEC residual_target %v out of range [0, 1)", f.ResidualTarget)
	}
	return nil
}

type Peer struct {
	Name       string
	PSK        []byte
	AllowedIPs []netip.Prefix
	Refuse     string
	// StreamsOnly says, as it must be said, that the client has no inner
	// address: its inner packets are refused, and it is served streams alone
	// (Config.Streams).
	StreamsOnly bool
}

type Config struct {
	PSK     []byte
	Peers   []Peer
	Win     Window
	MaxWire int
	Policy  Policy
	Idle    time.Duration
	Measure bool
	FEC     FECConfig
	// Report is how often a client emits a scorecard (0 = off).
	Report time.Duration
	// OnReport is the sink for rendered scorecards (default: Logger).
	OnReport func(string)
	// Inner is the inner networks a client holds: its adapter's addresses.
	Inner []netip.Prefix
	// ClientToClient lets packets from one client be delivered to another
	// client's inner address instead of being written to the device.
	ClientToClient bool
	Obfs           bool
	ObfsMode       ObfsMode
	// Look is how the wire looks to someone watching it. "": as Obfs says.
	// "quic": a session opens as a browser's QUIC handshake and every packet
	// after is a QUIC short-header packet; it takes the obfuscation's place,
	// and both ends must be set alike. "tls": the TLS look, for streams and
	// fake-TCP (over TCP headers either look is the TLS one).
	Look             string
	LookName         string // client: the server name the QUIC look asks for
	LookTarget       string // server: the real site, host:port, non-handshake flights are carried to
	Transport        string // datagram wire: "" / "udp" (default), "faketcp", or "auto" (UDP with fake-TCP fallback)
	Reorder          bool
	ReorderDepth     int
	ReorderHold      time.Duration
	Paths            int
	Hop              time.Duration // client: make a new session from fresh source ports about this often; streams survive
	ServerPortRange  PortRange     // client: UDP handshake and reconnect ports; zero uses the server port
	CC               bool
	CCDelta          float64
	Autotune         time.Duration
	DisablePQ        bool
	Streams          bool
	Datagrams        bool
	NoTailRepair     bool
	StreamWindow     uint64
	ConnWindow       uint64
	MaxRate          int64
	StreamSendBuffer int
	Logger           logger.ContextLogger

	// noPQ and judgeOn exist for tests of the upstream relay.
	noPQ    bool
	judgeOn int
	// relays says this end is a chain's relay: it says how the hops beyond
	// it are doing (crypto.CapHops).
	relays bool
	// wayOutOf says the local address a socket to a server would have; tests
	// and carried sessions replace it.
	wayOutOf func(server *net.UDPAddr) (net.IP, error)
	// carry is the chain channel this session's wire runs over
	// (NewCarriedClient); bare and noBare describe an end that carries for
	// others and takes bare payloads to carry (crypto.CapCarry).
	carry  *CarryPort
	bare   bool
	noBare bool
}

// linkConfig is the configuration a link is built with: under fake-TCP the
// link trims its datagrams so the IP+TCP framing stays within the same path
// MTU a UDP datagram would.
func (c Config) linkConfig() Config {
	if c.Transport == "faketcp" {
		c.MaxWire -= fakeTCPWireOverhead
	}
	return c
}

// lookQUIC reports whether datagrams of this configuration go under the QUIC
// look: over UDP, which is every datagram wire but the one under TCP headers.
func (c Config) lookQUIC() bool { return c.Look == "quic" && c.Transport != "faketcp" }

// lookSegments reports whether the wire is segments under TCP headers with a
// look: the flow then opens as a browser's TLS handshake does, whichever look
// is named, since TLS is what a look is where the headers say TCP.
func (c Config) lookSegments() bool { return c.Look != "" && c.Transport == "faketcp" }

// lookTLS reports whether a stream of this configuration opens as a browser's
// TLS handshake: under either look, since TLS is what a look is over TCP.
func (c Config) lookTLS() bool { return c.Look != "" }

// errLookNeedsStream is the TLS look asked of an end that carries datagrams.
var errLookNeedsStream = errors.New(`tsubasa: look "tls" is for the TCP stream transport and for fake-TCP; over UDP the look is "quic"`)

// shaped reports whether something stands between the session's packets and the
// wire, so that a datagram must be unwrapped before it can be read.
func (c Config) shaped() bool { return c.Obfs || c.lookQUIC() || c.lookSegments() }

// ackInterval is how often each side ACKs delivery so the peer can estimate RTT
// and bandwidth.
const ackInterval = 20 * time.Millisecond

// pathTick is how often an end looks for keepalives due on its paths, and
// pathAckInterval how often it reports when nothing but the choice of paths
// needs the reports.
const (
	pathTick        = 10 * time.Millisecond
	pathAckInterval = ReportEvery
)

// ackEvery is how often this end reports what it has received.
func (c Config) ackEvery() time.Duration {
	if c.Measure || c.CC || c.Autotune > 0 {
		return ackInterval
	}
	return pathAckInterval
}

// ackTicks is that in pathTicks.
func (c Config) ackTicks() int { return int(c.ackEvery() / pathTick) }

func (c Config) maxWire() int {
	if c.MaxWire <= 0 {
		return DefaultWireMTU
	}
	return c.MaxWire
}

func (c Config) reorderDepth() int {
	if c.ReorderDepth <= 0 {
		return 256
	}
	return c.ReorderDepth
}

func (c Config) reorderHold() time.Duration {
	if c.ReorderHold <= 0 {
		return 40 * time.Millisecond
	}
	return c.ReorderHold
}

func (c Config) idle() time.Duration {
	if c.Idle <= 0 {
		return 120 * time.Second
	}
	return c.Idle
}

func (c Config) paths() int {
	if c.Paths < 1 || (c.Transport != "" && c.Transport != "udp") || c.carry != nil {
		return 1
	}
	return min(c.Paths, MaxPaths)
}

func (c Config) Validate() error {
	if len(c.PSK) != PSKSize && !(len(c.PSK) == 0 && len(c.Peers) > 0) {
		return fmt.Errorf("tsubasa: PSK must be %d bytes, got %d", PSKSize, len(c.PSK))
	}
	if err := c.validatePeers(); err != nil {
		return err
	}
	switch c.Transport {
	case "", "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("tsubasa: invalid transport %q", c.Transport)
	}
	if c.Idle < 0 || c.Report < 0 || c.ReorderHold < 0 || c.Autotune < 0 || c.Hop < 0 {
		return fmt.Errorf("tsubasa: durations must not be negative")
	}
	if err := c.ServerPortRange.Validate(); err != nil {
		return err
	}
	if c.CCDelta < 0 {
		return fmt.Errorf("tsubasa: cc delta must not be negative")
	}
	if c.ReorderDepth < 0 || c.ReorderDepth > 1<<16 {
		return fmt.Errorf("tsubasa: reorder depth %d out of range 0..65536", c.ReorderDepth)
	}
	if c.Paths < 0 || c.Paths > MaxPaths {
		return fmt.Errorf("tsubasa: paths %d out of range 1..%d", c.Paths, MaxPaths)
	}
	if c.Paths > 1 && c.Transport != "" && c.Transport != "udp" {
		return fmt.Errorf("tsubasa: several paths need the UDP transport, not %q", c.Transport)
	}
	if c.ObfsMode != ObfsModePlain && c.ObfsMode != ObfsModeTLS && c.ObfsMode != ObfsModeQUIC && c.ObfsMode != ObfsModeDTLS {
		return fmt.Errorf("tsubasa: invalid obfs prefix %q", c.ObfsMode.String())
	}
	switch c.Look {
	case "":
		if c.LookName != "" || c.LookTarget != "" {
			return fmt.Errorf("tsubasa: a look's name or target without the look")
		}
	case "quic":
		if c.Obfs {
			return fmt.Errorf("tsubasa: the QUIC look takes the obfuscation's place; set one of them")
		}
	case "tls":
		if c.Obfs {
			return fmt.Errorf("tsubasa: the TLS look takes the obfuscation's place; set one of them")
		}
	default:
		return fmt.Errorf("tsubasa: invalid look %q", c.Look)
	}
	if c.MaxRate < 0 {
		return fmt.Errorf("tsubasa: max_rate must not be negative")
	}
	if c.StreamSendBuffer < 0 {
		return fmt.Errorf("tsubasa: stream_send_buffer must not be negative")
	}
	if err := c.FEC.validate(); err != nil {
		return err
	}
	if c.Transport == "auto" {
		udp := c
		udp.Transport = "udp"
		if err := udp.validateLinkBudget(); err != nil {
			return err
		}
		ftcp := c
		ftcp.Transport = "faketcp"
		if err := ftcp.validateLinkBudget(); err != nil {
			return fmt.Errorf("tsubasa: auto/faketcp: %w", err)
		}
		return nil
	}
	return c.validateLinkBudget()
}

func (c Config) validateLinkBudget() error {
	cfg := c.linkConfig()
	maxW := cfg.maxWire()
	overhead := Overhead
	if cfg.FEC.Enabled {
		overhead += FecDataHdr
		maxW -= (FecRepairHdr - FecDataHdr) + fec.SymOverhead
	}
	overhead += cfg.obfsOverhead()
	p := SizingParams{
		Overhead: overhead,
		DataHdr:  DataHdr,
		FragHdr:  FragHdr,
		MaxWire:  maxW,
		Win:      cfg.Win,
		Policy:   cfg.Policy,
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("tsubasa: %w", err)
	}
	return nil
}

func (c Config) validatePeers() error {
	if len(c.Peers) > maxPeers {
		return fmt.Errorf("tsubasa: %d users, at most %d", len(c.Peers), maxPeers)
	}
	for i, p := range c.Peers {
		if len(p.PSK) != PSKSize {
			return fmt.Errorf("tsubasa: user %q: PSK must be %d bytes, got %d", p.Name, PSKSize, len(p.PSK))
		}
		if p.StreamsOnly && len(p.AllowedIPs) > 0 {
			return fmt.Errorf("tsubasa: peer %q is served streams only and holds inner addresses", p.Name)
		}
		if p.StreamsOnly && !c.Streams {
			return fmt.Errorf("tsubasa: peer %q is served streams only, and the server takes no streams: it could do nothing", p.Name)
		}
		for _, pfx := range p.AllowedIPs {
			if !pfx.IsValid() || pfx != pfx.Masked() {
				return fmt.Errorf("tsubasa: user %q: %v is not a valid prefix", p.Name, pfx)
			}
		}
		for _, q := range c.Peers[:i] {
			if len(p.PSK) == len(q.PSK) && string(p.PSK) == string(q.PSK) {
				return fmt.Errorf("tsubasa: users %q and %q share a password", p.Name, q.Name)
			}
		}
	}
	return nil
}

func (c Config) newInitiator() (*Initiator, error) {
	init, err := NewInitiator(c.PSK)
	if err != nil {
		return nil, err
	}
	caps := DefaultCapabilities
	if c.DisablePQ {
		caps &^= CapPQ
	}
	if !c.Streams {
		caps &^= CapStream | CapDatagram
	} else if !c.Datagrams {
		caps &^= CapDatagram
	}
	init.Announce(c.announced(caps))
	return init, nil
}

// announced is caps as this configuration announces them: tests take parts out,
// and an end that carries for others announces crypto.CapCarry.
func (c Config) announced(caps Caps) Caps {
	if c.noPQ {
		caps &^= CapPQ
	}
	if c.bare && !c.noBare {
		caps |= CapCarry
	}
	return caps
}

func (c Config) newObfuscator() *Obfuscator {
	if !c.Obfs {
		return nil
	}
	return NewObfuscator(c.PSK, c.obfsMode())
}

func (c Config) newLink(sess *Session, server bool) (*Link, error) {
	cfg := c.linkConfig()
	l, err := NewLink(sess, cfg.Win, cfg.maxWire(), cfg.Policy)
	if err != nil {
		return nil, err
	}
	l.JudgeOn(cfg.judgeOn)
	if cfg.FEC.Enabled {
		l.EnableFEC(cfg.FEC.maxGen(), cfg.FEC.minR())
		if cfg.FEC.HARQ {
			l.EnableHARQ(HARQConfig{})
		}
	}
	if n := cfg.wireOverhead(server); n > 0 {
		l.EnableObfs(n)
	}
	if cfg.CC || cfg.Measure {
		l.WantReports(cfg.ackEvery())
	}
	return l, nil
}

func innerIPs(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return netip.Addr{}, netip.Addr{}, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(pkt[2])<<8 | int(pkt[3])
		if ihl < 20 || ihl > len(pkt) || total < ihl || total != len(pkt) {
			return netip.Addr{}, netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}),
			netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, netip.Addr{}, false
		}
		payloadLen := int(pkt[4])<<8 | int(pkt[5])
		if 40+payloadLen != len(pkt) {
			return netip.Addr{}, netip.Addr{}, false
		}
		var s, d [16]byte
		copy(s[:], pkt[8:24])
		copy(d[:], pkt[24:40])
		return netip.AddrFrom16(s), netip.AddrFrom16(d), true
	}
	return netip.Addr{}, netip.Addr{}, false
}

func makeInboundBuffer(pkt []byte, headroom int) *buf.Buffer {
	b := buf.NewSize(headroom + len(pkt))
	b.Resize(headroom, 0)
	_, _ = b.Write(pkt)
	return b
}

func isTimeoutErr(err error) bool {
	type timeout interface{ Timeout() bool }
	if ne, ok := err.(timeout); ok && ne.Timeout() {
		return true
	}
	return false
}
