package tsubasa

import (
	"math/rand/v2"
	"net"
	"slices"
)

// A session made on one of a server's ports carries on over the others
// (explore.go), but a port can stop answering while the others go on: a
// censor that judged a flow blocks the client's traffic to that port for
// minutes, or closes the port for good. So the client keeps each server's
// ports and sends a handshake to the port last found answering: at first the
// one it was given; once the flows to the session's own port have died, the
// port of a flow that carries the traffic; once a handshake goes unanswered,
// the server's next port.
//
// A server that redirects a range of ports to its listening port (port
// hopping) announces no ports of its own: the client draws a fresh port from
// the configured range for every new session and rotates through the range
// when a handshake goes unanswered.
type dialPlan struct {
	ports   []uint16 // as the server gave them
	port    uint16   // where the next handshake goes; 0 for the address the client was given
	pending bool     // port was chosen by a failed handshake or a flow that answered, not a fresh draw
}

// dialAddr is where a handshake with server goes.
func (c *Client) dialAddr(server *net.UDPAddr) *net.UDPAddr {
	if port := c.dialPort(server.String()); port != 0 && int(port) != server.Port {
		return &net.UDPAddr{IP: server.IP, Port: int(port), Zone: server.Zone}
	}
	return server
}

// dialPort is the port the plan for key currently holds, 0 for the address the
// client was given.
func (c *Client) dialPort(key string) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.dial[key]; p != nil {
		return p.port
	}
	return 0
}

// dialPortFor is the port a handshake with key over a wire that may or may not
// use the static range goes to. A server that named its ports keeps its plan;
// the static range applies only when useRange is set.
func (c *Client) dialPortFor(key string, useRange bool) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[key]
	if p == nil {
		return 0
	}
	if len(p.ports) >= 2 {
		return p.port
	}
	if useRange && c.cfg.ServerPortRange.IsSet() {
		return p.port
	}
	return 0
}

// dialStart chooses where a new handshake with key goes: the plan's current
// port for a server that named its ports, the port chosen after a failure or a
// flow that answered, or a fresh random port from the configured range.
func (c *Client) dialStart(key string, useRange bool) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[key]
	if p != nil && len(p.ports) >= 2 {
		return p.port
	}
	if !useRange {
		return 0
	}
	r := c.cfg.ServerPortRange
	if !r.IsSet() {
		if p != nil {
			return p.port
		}
		return 0
	}
	if p == nil {
		p = c.dialPlanFor(key)
	}
	return c.dialStartPlan(p)
}

// dialStartPlan chooses the port for a handshake with p's server. It applies
// the static range when no server-named plan is in place. Callers hold c.mu.
func (c *Client) dialStartPlan(p *dialPlan) uint16 {
	r := c.cfg.ServerPortRange
	if p.pending && p.port != 0 {
		p.pending = false
		return p.port
	}
	p.port = c.pickPort(r, p.port)
	return p.port
}

// probePort is the port a probe with key uses without changing the session's
// plan. A server that named its ports keeps its plan; the static range applies
// only when useRange is set, in which case a pending port is kept and
// otherwise a fresh port is drawn.
func (c *Client) probePort(key string, useRange bool) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[key]
	if p != nil && len(p.ports) >= 2 {
		return p.port
	}
	if !useRange {
		return 0
	}
	if !c.cfg.ServerPortRange.IsSet() {
		if p != nil {
			return p.port
		}
		return 0
	}
	var probe dialPlan
	if p != nil {
		probe = *p
	}
	return c.dialStartPlan(&probe)
}

// dialPlanFor returns key's plan, creating it. Callers hold c.mu.
func (c *Client) dialPlanFor(key string) *dialPlan {
	if c.dial == nil {
		c.dial = make(map[string]*dialPlan)
	}
	p := c.dial[key]
	if p == nil {
		p = &dialPlan{}
		c.dial[key] = p
	}
	return p
}

// pickPort draws a port from r, avoiding current when the range has another.
func (c *Client) pickPort(r PortRange, current uint16) uint16 {
	n := r.Count()
	if n < 1 {
		return 0
	}
	pick := c.dialPick
	if pick == nil {
		pick = rand.IntN
	}
	idx := pick(n) % n
	if idx < 0 {
		idx += n
	}
	if n > 1 && r.Contains(current) && r.First+uint16(idx) == current {
		idx = (idx + 1) % n
	}
	return r.First + uint16(idx)
}

// learnPortsKey takes the ports server said it has for key. A server that
// names its ports takes priority over the static range; a server that names
// fewer than two has no plan of its own, and the static range applies again.
func (c *Client) learnPortsKey(key string, ports []uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ports) < 2 {
		delete(c.dial, key)
		return
	}
	p := c.dialPlanFor(key)
	p.ports = slices.Clone(ports)
	p.pending = false
	if p.port != 0 && !slices.Contains(p.ports, p.port) {
		p.port = 0
	}
}

// dialFailedKey moves the next handshake with key on from tried, which did not
// answer. A server that named its ports rotates through them; otherwise the
// static range rotates from tried, wrapping at the end. 0 says there is no
// next port.
func (c *Client) dialFailedKey(key string, tried uint16, useRange bool) uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[key]
	if p != nil && len(p.ports) >= 2 {
		i := slices.Index(p.ports, tried)
		p.port = p.ports[(i+1)%len(p.ports)]
		return p.port
	}
	if !useRange {
		return 0
	}
	r := c.cfg.ServerPortRange
	if !r.IsSet() {
		return 0
	}
	if p == nil {
		p = c.dialPlanFor(key)
	}
	next := tried + 1
	if next < r.First || next > r.Last {
		next = r.First
	}
	if next == tried {
		return 0
	}
	p.port = next
	p.pending = true
	return next
}

// dialOnKey sends the next handshake with key to port, found answering. A
// server that named its ports accepts only one of them; otherwise a port in
// the static range is accepted.
func (c *Client) dialOnKey(key string, port uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.dial[key]
	if p == nil {
		return
	}
	if len(p.ports) >= 2 {
		if slices.Contains(p.ports, port) {
			p.port = port
		}
		return
	}
	if c.cfg.ServerPortRange.Contains(port) {
		p.port = port
		p.pending = true
	}
}
