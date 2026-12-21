package tsubasa

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const defaultProbeTimeout = 5 * time.Second

// Probe measures the handshake round-trip time to a Tsubasa server over "udp", "tcp", or "faketcp".
func Probe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, cfg Config, transport string, tlsConfig tls.Config) (time.Duration, error) {
	switch transport {
	case "", "udp", "tcp", "faketcp":
	default:
		return 0, fmt.Errorf("tsubasa: unsupported probe transport %q", transport)
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultProbeTimeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	init, err := cfg.newInitiator()
	if err != nil {
		return 0, err
	}
	hello, err := init.Hello()
	if err != nil {
		return 0, err
	}
	var raw net.Conn
	if transport == "faketcp" {
		raw, err = dialFakeTCP(ctx, dialer, server, defaultProbeTimeout)
	} else {
		network := N.NetworkUDP
		if transport == "tcp" {
			network = N.NetworkTCP
		}
		raw, err = dialer.DialContext(ctx, network, server)
	}
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()

	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return 0, err
		}
	}

	if transport == "tcp" {
		var c net.Conn = raw
		if tlsConfig != nil {
			tc, err := tls.ClientHandshake(ctx, raw, tlsConfig)
			if err != nil {
				return 0, err
			}
			c = tc
		}
		sc := NewStreamConn(c, maxDatagram)
		start := time.Now()
		if err := sc.WriteMsg(hello); err != nil {
			return 0, err
		}
		buf := make([]byte, maxDatagram)
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return 0, err
		}
		if _, err := init.Finish(buf[:n]); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}

	ob := cfg.newObfuscator()
	out := hello
	if ob != nil {
		out = ob.Wrap(hello)
	}
	start := time.Now()
	if _, err := raw.Write(out); err != nil {
		return 0, err
	}
	buf := make([]byte, maxDatagram)
	n, err := raw.Read(buf)
	if err != nil {
		return 0, err
	}
	resp := buf[:n]
	if ob != nil {
		if resp, err = ob.UnwrapInPlace(resp); err != nil {
			return 0, err
		}
	}
	if _, err := init.Finish(resp); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// Probe measures handshake RTT to the configured server using the client's transport settings.
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	srv := c.currentServer()
	switch c.transport {
	case "tcp":
		return Probe(ctx, c.dialer, srv, c.cfg, "tcp", c.tlsConfig)
	case "faketcp":
		return Probe(ctx, c.dialer, c.probeServer(srv, false), c.cfg, "faketcp", nil)
	case "auto", "faketcp-auto":
		udpCtx := ctx
		var cancel context.CancelFunc
		if c.autoUDPTimeout > 0 {
			udpCtx, cancel = context.WithTimeout(ctx, c.autoUDPTimeout)
		}
		rtt, err := Probe(udpCtx, c.dialer, c.probeServer(srv, true), c.cfg, "udp", nil)
		if cancel != nil {
			cancel()
		}
		if err == nil || ctx.Err() != nil {
			return rtt, err
		}
		if c.transport == "faketcp-auto" {
			return Probe(ctx, c.dialer, c.probeServer(srv, false), c.cfg, "faketcp", nil)
		}
		return Probe(ctx, c.dialer, srv, c.cfg, "tcp", c.tlsConfig)
	default:
		return Probe(ctx, c.dialer, c.probeServer(srv, true), c.cfg, "udp", nil)
	}
}

// probeServer is the address a probe dials: the plan's port when it has one,
// or a fresh draw from the static range when useRange is set, without touching
// the session's failure rotation. FakeTCP passes false: it ignores the static
// range but shares the server's announced ports.
func (c *Client) probeServer(server M.Socksaddr, useRange bool) M.Socksaddr {
	if port := c.probePort(server.String(), useRange); port != 0 {
		server.Port = port
	}
	return server
}
