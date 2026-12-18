package tsubasa

import (
	"fmt"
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
}

type Config struct {
	PSK          []byte
	Peers        []Peer
	Win          Window
	MaxWire      int
	Policy       Policy
	Idle         time.Duration
	FEC          FECConfig
	Failover     time.Duration
	Obfs         bool
	ObfsMode     ObfsMode
	Reorder      bool
	ReorderDepth int
	ReorderHold  time.Duration
	Paths        int
	CC           bool
	CCDelta      float64
	CCCompete    bool
	Autotune     time.Duration
	DisablePQ    bool
	Streams      bool
	Datagrams    bool
	NoTailRepair bool
	Logger       logger.ContextLogger
}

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

func (c Config) failover() time.Duration {
	if c.Failover <= 0 {
		return 5 * time.Second
	}
	return c.Failover
}

func (c Config) paths() int {
	if c.Paths < 1 {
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
	if c.Idle < 0 || c.Failover < 0 || c.ReorderHold < 0 || c.Autotune < 0 {
		return fmt.Errorf("tsubasa: durations must not be negative")
	}
	if c.CCDelta < 0 {
		return fmt.Errorf("tsubasa: cc delta must not be negative")
	}
	if c.ReorderDepth < 0 {
		return fmt.Errorf("tsubasa: reorder depth must not be negative")
	}
	if c.Paths < 0 || c.Paths > MaxPaths {
		return fmt.Errorf("tsubasa: paths %d out of range 1..%d", c.Paths, MaxPaths)
	}
	if err := c.FEC.validate(); err != nil {
		return err
	}
	maxW := c.maxWire()
	overhead := Overhead
	if c.FEC.Enabled {
		overhead += FecDataHdr
		maxW -= (FecRepairHdr - FecDataHdr) + fec.SymOverhead
	}
	if c.Obfs {
		overhead += ObfsOverhead
	}
	p := SizingParams{
		Overhead: overhead,
		DataHdr:  DataHdr,
		FragHdr:  FragHdr,
		MaxWire:  maxW,
		Win:      c.Win,
		Policy:   c.Policy,
	}
	return p.Validate()
}

func (c Config) validatePeers() error {
	if len(c.Peers) > maxPeers {
		return fmt.Errorf("tsubasa: %d users, at most %d", len(c.Peers), maxPeers)
	}
	for i, p := range c.Peers {
		if len(p.PSK) != PSKSize {
			return fmt.Errorf("tsubasa: user %q: PSK must be %d bytes, got %d", p.Name, PSKSize, len(p.PSK))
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
	init.Announce(caps)
	return init, nil
}

func (c Config) newObfuscator() *Obfuscator {
	if !c.Obfs {
		return nil
	}
	return NewObfuscator(c.PSK, c.ObfsMode)
}

func (c Config) newLink(sess *Session) (*Link, error) {
	l, err := NewLink(sess, c.Win, c.maxWire(), c.Policy)
	if err != nil {
		return nil, err
	}
	if c.FEC.Enabled {
		l.EnableFEC(c.FEC.maxGen(), c.FEC.minR())
		if c.FEC.HARQ {
			l.EnableHARQ(HARQConfig{})
		}
	}
	if c.Obfs {
		l.EnableObfs(ObfsOverhead)
	}
	if c.CC {
		l.EnableCC(c.CCDelta, c.CCCompete)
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
