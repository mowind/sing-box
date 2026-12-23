package tsubasa

import (
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
)

// wireConn is the client/segment side of the tsubasa wire (a connected UDP
// socket to the server), optionally wrapped in the outer obfuscation layer.
// Read/Write carry one inner wire datagram each.
type wireConn interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// plainWire is a wireConn over a connected datagram socket (UDP or fake-TCP) with
// no obfuscation.
type plainWire struct{ c wireConn }

func (w plainWire) Read(p []byte) (int, error)        { return w.c.Read(p) }
func (w plainWire) Write(p []byte) (int, error)       { return w.c.Write(p) }
func (w plainWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w plainWire) Close() error                      { return w.c.Close() }

// bareWire is a client's wire that is a chain's channel, and bareWriter a
// server's: they send what the chain is to pass on bare.
type bareWire interface {
	writeBare(b []byte) (int, error)
}

type bareWriter interface {
	writeBareToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

// writeBare sends b bare where the wire is a chain's channel, and as Write
// does elsewhere.
func (w plainWire) writeBare(b []byte) (int, error) {
	if bw, ok := w.c.(bareWire); ok {
		return bw.writeBare(b)
	}
	return w.c.Write(b)
}

// obfsWire wraps a connected datagram socket (UDP or fake-TCP), obfuscating writes
// and de-obfuscating reads with the PSK-keyed Obfuscator. A datagram too short to
// be one of ours is skipped, not reported: the relay loops take a read error for a
// broken socket and reconnect.
type obfsWire struct {
	c wireConn
	o *Obfuscator
}

// obfsPool hands each Read and Write its own scratch buffer so two goroutines
// reading the same wire (pumpWire and drainOld during a make-before-break
// re-handshake) never share one, while still reusing buffers across them to avoid
// a 64 KiB allocation per packet.
var obfsPool = sync.Pool{New: func() any { b := make([]byte, maxDatagram+64); return &b }}

func (w *obfsWire) Read(p []byte) (int, error) {
	bp := obfsPool.Get().(*[]byte)
	defer obfsPool.Put(bp)
	buf := *bp
	for {
		n, err := w.c.Read(buf)
		if err != nil {
			return 0, err // propagate timeouts etc. unchanged
		}
		inner, derr := w.o.UnwrapTo(p, buf[:n])
		if derr != nil {
			continue // a stray; the read deadline still bounds the wait
		}
		return len(inner), nil
	}
}

func (w *obfsWire) Write(p []byte) (int, error) {
	bp := obfsPool.Get().(*[]byte)
	defer obfsPool.Put(bp)
	if _, err := w.c.Write(w.o.WrapTo(*bp, p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *obfsWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *obfsWire) Close() error                      { return w.c.Close() }

// obfsMode maps the configuration to an obfs mode.
func (c Config) obfsMode() ObfsMode {
	switch c.ObfsMode {
	case ObfsModeTLS, ObfsModeQUIC, ObfsModeDTLS:
		return c.ObfsMode
	default:
		return ObfsModePlain
	}
}

// newObf builds the Obfuscator an initiator OWNS across re-handshakes, so an
// autotuned shaping mode survives reconnects (the obfuscator stores its mode
// atomically and is reused by every fresh wire). Returns nil when obfuscation
// is off.
func (c Config) newObf() *Obfuscator {
	if c.Obfs {
		return NewObfuscator(c.PSK, c.obfsMode())
	}
	return nil
}

// wrapWire turns a freshly-dialed UDP socket into a wireConn, adding the
// obfuscation layer when cfg.Obfs is set. If obf is non-nil it is reused (so
// the caller's persistent, possibly-tuned shaping mode carries across a
// reconnect); otherwise a fresh obfuscator is derived from cfg.
func wrapWire(c wireConn, cfg Config, obf *Obfuscator) wireConn {
	switch u := c.(type) {
	case *net.UDPConn:
		c = coalesced(u)
	case wireNetConn:
		if udp, ok := u.w.(*net.UDPConn); ok {
			c = coalesced(udp)
		}
	}
	if cfg.lookSegments() {
		return &shapedWire{c: c, s: mimic.NewRecordShaper(cfg.PSK)}
	}
	if cfg.lookQUIC() {
		return &shapedWire{c: c, s: mimic.NewDataShaper(cfg.PSK, true)}
	}
	if !cfg.Obfs {
		return plainWire{c: c}
	}
	if obf == nil {
		obf = NewObfuscator(cfg.PSK, cfg.obfsMode())
	}
	return &obfsWire{c: c, o: obf}
}

// obfsOverhead reports the wire bytes the obfuscation layer adds (0 if off), so
// the link can reserve it from the size budget.
func (c Config) obfsOverhead() int {
	if c.lookSegments() {
		return mimic.RecordOverhead
	}
	if c.lookQUIC() {
		return mimic.DataOverheadClient // the larger of the two ends': see wireOverhead
	}
	if c.Obfs {
		return NewObfuscator(c.PSK, c.obfsMode()).Overhead()
	}
	return 0
}

// wireOverhead is the bytes this end's wrapping adds to each datagram it sends:
// what its link takes from the size budget, and what it works the lengths of
// its datagrams out from. The obfuscation adds the same at both ends. The QUIC
// look does not -- a client's packet carries a connection ID and a server's
// none -- and an end that counted the other's would put the datagrams it pads
// out of a drop window eight bytes off, which is to say back into it.
func (c Config) wireOverhead(server bool) int {
	if c.lookSegments() {
		return mimic.RecordOverhead // a record's header, the same either way
	}
	if c.lookQUIC() {
		if server {
			return mimic.DataOverheadServer
		}
		return mimic.DataOverheadClient
	}
	return c.obfsOverhead()
}
