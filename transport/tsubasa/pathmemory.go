package tsubasa

import (
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/cc"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	M "github.com/sagernet/sing/common/metadata"
)

type pathKey struct {
	key *serverKey
	pfx netip.Prefix
}

type pathMemory struct {
	r  cc.Resume
	at time.Time
}

const (
	pathMemoryLife = time.Hour
	pathMemoryMax  = 4096 * 3
)

var pathMemoryEvery = 5 * time.Second

func pathWidths(a netip.Addr) [3]int {
	if a.Is4() {
		return [3]int{32, 24, 16}
	}
	return [3]int{128, 48, 32}
}

func pathKeys(key *serverKey, a netip.Addr) []pathKey {
	if !a.IsValid() {
		return nil
	}
	a = a.Unmap()
	var out []pathKey
	for _, bits := range pathWidths(a) {
		if p, err := a.Prefix(bits); err == nil {
			out = append(out, pathKey{key: key, pfx: p})
		}
	}
	return out
}

func peerIPOf(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	sa := M.SocksaddrFromNet(addr)
	if !sa.Addr.IsValid() {
		return netip.Addr{}
	}
	return sa.Addr.Unmap()
}

func (s *Server) recallPath(key *serverKey, a netip.Addr, now time.Time) (*cc.Resume, int) {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	return s.recallPathLocked(key, a, now)
}

func (s *Server) recallPathLocked(key *serverKey, a netip.Addr, now time.Time) (*cc.Resume, int) {
	for i, k := range pathKeys(key, a) {
		m, ok := s.pathMem[k]
		if !ok || now.Sub(m.at) > pathMemoryLife {
			continue
		}
		r := m.r
		r.Bandwidth /= float64(int(1) << i)
		return &r, i
	}
	return nil, -1
}

func (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {
	if !st.Filled || st.Bandwidth <= 0 || st.MinRTT <= 0 {
		return
	}
	keys := pathKeys(key, a)
	if len(keys) == 0 {
		return
	}
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.pathMem == nil {
		s.pathMem = make(map[pathKey]pathMemory)
	}
	for _, k := range keys {
		if _, ok := s.pathMem[k]; !ok && len(s.pathMem) >= pathMemoryMax {
			for old, m := range s.pathMem {
				if now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {
					delete(s.pathMem, old)
				}
				if len(s.pathMem) < pathMemoryMax {
					break
				}
			}
		}
		s.pathMem[k] = pathMemory{
			r: cc.Resume{
				Bandwidth: st.Bandwidth,
				MinRTT:    st.MinRTT,
				Loss:      max(st.Loss, 0),
				Seen:      st.PacketLoss,
			},
			at: now,
		}
	}
}

func (s *Server) forgetPath(key *serverKey, a netip.Addr, level int) {
	keys := pathKeys(key, a)
	if level < 0 || level >= len(keys) {
		return
	}
	s.streamMu.Lock()
	delete(s.pathMem, keys[level])
	s.streamMu.Unlock()
}

func (s *Server) watchPath(key *serverKey, a netip.Addr, level int, conn *rstream.Conn) {
	if !a.IsValid() {
		return
	}
	t := time.NewTicker(pathMemoryEvery)
	defer t.Stop()
	for {
		st := conn.Stats()
		if level >= 0 && st.Resume != "" && st.Resume != "waiting" && st.Resume != "jumped" {
			if st.Resume == "retreated" {
				s.forgetPath(key, a, level)
			}
			level = -1
		}
		select {
		case <-conn.Done():
			s.rememberPath(key, a, conn.Stats(), time.Now())
			return
		case <-t.C:
			s.rememberPath(key, a, conn.Stats(), time.Now())
		}
	}
}
