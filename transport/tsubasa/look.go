package tsubasa

import (
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/crypto"
	"github.com/sagernet/sing-box/transport/tsubasa/mimic"
)

// The QUIC look (Config.Look "quic").
//
// Without it the wire is what the obfuscation makes it: bytes with no form,
// which is itself a form. With it a session opens as a browser's QUIC handshake
// to a real site's name, and every packet after is a QUIC short-header packet.
// It takes the obfuscation's place at the same point of the code -- one wrap as
// a datagram leaves, one unwrap as it arrives -- and everything else is as
// before: the session inside is the same session, shaped to the same drop
// window, corrected, spread over the same paths. Its size is in the same
// budget, so the lengths calibration found to pass still pass.
//
// The handshake is the hybrid one (crypto.HybridInitiator): the post-quantum
// keys cross in the first round trip, and no exchange follows it. On a path
// that loses datagrams it is carried as QUIC carries one: sent again when not
// answered, answered again when seen again.

// wireShaper is what stands between a session's packets and the wire: the
// obfuscation, or the QUIC look's data shaper.
type wireShaper interface {
	Wrap(pkt []byte) []byte
	Unwrap(pkt []byte) ([]byte, error)
	PeekSID(pkt []byte) (sid uint32, ok bool)
}

// unwrapIn is w.Unwrap, where the packet lies if w does that: pkt is spent.
func unwrapIn(w wireShaper, pkt []byte) ([]byte, error) {
	if o, ok := w.(*Obfuscator); ok {
		return o.UnwrapIn(pkt)
	}
	return w.Unwrap(pkt)
}

// shapedWire is a client's socket under the QUIC look: data packets go out and
// come in as short-header packets. What arrives and is not one -- a late copy of
// the server's handshake flight, a stray -- is passed over, not reported: the
// loops above take a read error for a broken socket.
type shapedWire struct {
	c wireConn
	s wireShaper // the QUIC look's shaper, or the record shaper of a wire of segments
}

func (w *shapedWire) Read(p []byte) (int, error) {
	bp := obfsPool.Get().(*[]byte)
	defer obfsPool.Put(bp)
	buf := *bp
	for {
		n, err := w.c.Read(buf)
		if err != nil {
			return 0, err
		}
		inner, derr := w.s.Unwrap(buf[:n])
		if derr != nil {
			continue
		}
		return copy(p, inner), nil
	}
}

func (w *shapedWire) Write(p []byte) (int, error) {
	if _, err := w.c.Write(w.s.Wrap(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *shapedWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *shapedWire) Close() error                      { return w.c.Close() }

// The client sends its flight again when it has had no answer for lookResend,
// and then after twice as long each time, as the browser it takes after does
// (which sent again 300, 600, 1200 and 2400 ms after its first flight).
const lookResend = 300 * time.Millisecond

// handshakeQUIC makes a session over a client's socket as a QUIC handshake. It
// returns the session, upgraded, and how long it took from the first flight.
func handshakeQUIC(wc wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	return lookHandshake(wc, cfg, nil, handshakeTimeout)
}

// lookHandshake is handshakeQUIC within a time of the caller's choosing and,
// with path not nil, for a further path of a session: the handshake that path's
// socket opens with, as a connection of its own would. The session returned for
// a path is not one to use.
func lookHandshake(wc wireConn, cfg Config, path *crypto.PathJoin, within time.Duration) (*crypto.Session, time.Duration, error) {
	if cfg.LookName == "" {
		return nil, 0, errors.New("tsubasa: the QUIC look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return nil, 0, err
	}
	rng := mrand.New(mrand.NewPCG(mrand.Uint64(), mrand.Uint64()))
	var hs *mimic.ClientHandshake
	var flight [][]byte
	if path != nil {
		hs, flight, err = mimic.StartPathHandshake(tmpl, cfg.PSK, cfg.LookName, mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng, *path)
	} else {
		hs, flight, err = mimic.StartHandshake(tmpl, cfg.PSK, cfg.LookName, mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng)
	}
	if err != nil {
		return nil, 0, err
	}
	send := func(ds [][]byte) error {
		for _, d := range ds {
			if _, err := wc.Write(d); err != nil {
				return err
			}
		}
		return nil
	}
	start := time.Now()
	end := start.Add(within)
	if err := send(flight); err != nil {
		return nil, 0, err
	}
	wait := lookResend
	next := start.Add(wait)
	buf := make([]byte, 2048)
	for {
		if next.After(end) {
			next = end
		}
		_ = wc.SetReadDeadline(next)
		n, err := wc.Read(buf)
		if err != nil {
			if !isTimeoutErr(err) {
				return nil, 0, err
			}
			if !time.Now().Before(end) {
				return nil, 0, fmt.Errorf("tsubasa: no answer to the handshake in %v: %w", within, err)
			}
			// Not answered in time: the same flight again, in new packets.
			if flight, err = hs.Resend(); err != nil {
				return nil, 0, err
			}
			if err := send(flight); err != nil {
				return nil, 0, err
			}
			wait *= 2
			next = time.Now().Add(wait)
			continue
		}
		sess, err := hs.Receive(buf[:n])
		if err != nil {
			return nil, 0, err // an answer that authenticated, and says no
		}
		if sess != nil {
			took := time.Since(start)
			// What a QUIC client sends on having its server's flight; the server
			// needs none of it, so it does not matter whether it arrives.
			if second, err := hs.SecondFlight(); err == nil {
				_ = send(second)
			}
			return sess, took, nil
		}
	}
}

// handshakeSegments makes a session over a client's wire of segments as a TLS
// handshake: the hello in two segments, sent again when no answer has come, and
// the first segment of the server's answer is all it needs. It returns the
// session, upgraded, and how long it took from the first sending.
func handshakeSegments(wc wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	if cfg.LookName == "" {
		return nil, 0, errors.New("tsubasa: the look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return nil, 0, err
	}
	hs, hello, err := mimic.StartTLSSegments(tmpl, cfg.PSK, cfg.LookName)
	if err != nil {
		return nil, 0, err
	}
	send := func(segs [][]byte) error {
		for _, s := range segs {
			if _, err := wc.Write(s); err != nil {
				return err
			}
		}
		return nil
	}
	start := time.Now()
	end := start.Add(handshakeTimeout)
	if err := send(hello); err != nil {
		return nil, 0, err
	}
	wait := lookResend
	next := start.Add(wait)
	buf := make([]byte, 2048)
	for {
		if next.After(end) {
			next = end
		}
		_ = wc.SetReadDeadline(next)
		n, err := wc.Read(buf)
		if err != nil {
			if !isTimeoutErr(err) {
				return nil, 0, err
			}
			if !time.Now().Before(end) {
				return nil, 0, fmt.Errorf("tsubasa: no answer to the handshake in %v: %w", handshakeTimeout, err)
			}
			if err := send(hs.Hello()); err != nil { // not answered in time: the hello again
				return nil, 0, err
			}
			wait *= 2
			next = time.Now().Add(wait)
			continue
		}
		sess, err := hs.Receive(buf[:n])
		if err != nil {
			return nil, 0, err // an answer that authenticated, and says no
		}
		if sess != nil {
			took := time.Since(start)
			if fin, err := hs.Finished(); err == nil {
				_, _ = wc.Write(fin) // what a client sends on having the answer; the server needs none of it
			}
			return sess, took, nil
		}
	}
}
