package process

import (
	"net/netip"
	"sync"
	"time"
)

// refreshDuty bounds OS socket-table re-reads on lookup misses to at most 1/refreshDuty
// of caller time: after a refresh that took d, misses within 4*d use the current snapshot.
const refreshDuty = 5

type refreshGate struct {
	mu   sync.Mutex
	next time.Time
	now  func() time.Time
}

func (g *refreshGate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *refreshGate) refresh(fn func() error) bool {
	start := g.clock()
	g.mu.Lock()
	early := start.Before(g.next)
	g.mu.Unlock()
	if early {
		return false
	}
	err := fn()
	end := g.clock()
	took := end.Sub(start)
	g.mu.Lock()
	g.next = end.Add((refreshDuty - 1) * took)
	g.mu.Unlock()
	return err == nil
}

func (g *refreshGate) reset() {
	g.mu.Lock()
	g.next = time.Time{}
	g.mu.Unlock()
}

const (
	sockProtoTCP uint8 = 6
	sockProtoUDP uint8 = 17
)

type socketFlow struct {
	proto      uint8
	localAddr  netip.Addr
	localPort  uint16
	remoteAddr netip.Addr
	remotePort uint16
	pid        uint32
}

func socketTableKey(proto uint8, localPort uint16) uint32 {
	return uint32(proto)<<16 | uint32(localPort)
}

type socketTable struct {
	flows []socketFlow
	byKey map[uint32][]int
}

func buildSocketTable(flows []socketFlow) socketTable {
	byKey := make(map[uint32][]int, len(flows))
	for i := range flows {
		f := &flows[i]
		k := socketTableKey(f.proto, f.localPort)
		byKey[k] = append(byKey[k], i)
	}
	return socketTable{flows: flows, byKey: byKey}
}

func (t *socketTable) lookup(proto uint8, source, destination netip.AddrPort) (uint32, bool) {
	if len(t.byKey) == 0 {
		return 0, false
	}
	localAddr := source.Addr().Unmap()
	localPort := source.Port()
	remoteAddr := destination.Addr().Unmap()
	remotePort := destination.Port()

	var localOnly *socketFlow
	var unspecFallback *socketFlow
	for _, idx := range t.byKey[socketTableKey(proto, localPort)] {
		f := &t.flows[idx]
		if f.pid == 0 {
			continue
		}
		if f.localAddr == localAddr {
			if proto == sockProtoTCP && f.remotePort == remotePort && f.remoteAddr == remoteAddr {
				return f.pid, true
			}
			if localOnly == nil {
				localOnly = f
			}
			continue
		}
		if f.localAddr.IsUnspecified() && f.localAddr.Is4() == localAddr.Is4() {
			if unspecFallback == nil {
				unspecFallback = f
			}
		}
	}
	if localOnly != nil {
		return localOnly.pid, true
	}
	if unspecFallback != nil {
		return unspecFallback.pid, true
	}
	return 0, false
}

type pidPathCache struct {
	mu    sync.Mutex
	epoch uint64
	paths map[uint32]string
}

func newPIDPathCache() *pidPathCache {
	return &pidPathCache{paths: make(map[uint32]string)}
}

func (c *pidPathCache) lookup(pid uint32) (path string, epoch uint64, ok bool) {
	c.mu.Lock()
	epoch = c.epoch
	if c.paths != nil {
		path, ok = c.paths[pid]
	}
	c.mu.Unlock()
	return path, epoch, ok
}

func (c *pidPathCache) store(pid uint32, path string, epoch uint64) {
	c.mu.Lock()
	if c.epoch == epoch {
		if c.paths == nil {
			c.paths = make(map[uint32]string)
		}
		c.paths[pid] = path
	}
	c.mu.Unlock()
}

func (c *pidPathCache) invalidate() {
	c.mu.Lock()
	c.epoch++
	c.paths = make(map[uint32]string)
	c.mu.Unlock()
}
