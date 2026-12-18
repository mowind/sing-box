//go:build linux

package faketcp

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const recvBufLen = 65535

var errClosed = errors.New("faketcp: socket closed")

type recvItem struct {
	data []byte
	peer netip.AddrPort
}

type rawSock struct {
	fd      int
	port    uint16
	recvCh  chan recvItem
	closed  chan struct{}
	closeMu sync.RWMutex
	once    sync.Once
	rstDrop bool
	onPkt   func(src netip.AddrPort, dstIP [4]byte, raw []byte)
}

func openRawSock(port uint16, onPkt func(netip.AddrPort, [4]byte, []byte)) (*rawSock, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("faketcp: socket (need CAP_NET_RAW/root): %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("faketcp: IP_HDRINCL: %w", err)
	}
	if err := attachPortFilter(fd, port); err != nil {
		unix.Close(fd)
		return nil, err
	}
	rstDrop, err := addRSTDrop(port)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &rawSock{
		fd:      fd,
		port:    port,
		recvCh:  make(chan recvItem, 256),
		closed:  make(chan struct{}),
		rstDrop: rstDrop,
		onPkt:   onPkt,
	}, nil
}

func (s *rawSock) start() { go s.readLoop() }

func (s *rawSock) readLoop() {
	defer func() {
		s.close()
		s.closeMu.Lock()
		_ = unix.Close(s.fd)
		s.closeMu.Unlock()
	}()
	buf := make([]byte, recvBufLen)
	for {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		select {
		case <-s.closed:
			return
		default:
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		seg, perr := parsePacket(buf[:n])
		if perr != nil || seg.dstPort != s.port {
			continue
		}
		src := netip.AddrPortFrom(netip.AddrFrom4(seg.srcIP), seg.srcPort)
		s.onPkt(src, seg.dstIP, append([]byte(nil), buf[:n]...))
	}
}

func (s *rawSock) send(pkt []byte, dstIP [4]byte) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	select {
	case <-s.closed:
		return errClosed
	default:
	}
	return unix.Sendto(s.fd, pkt, 0, &unix.SockaddrInet4{Addr: dstIP})
}

func (s *rawSock) deliver(data []byte, peer netip.AddrPort) {
	select {
	case s.recvCh <- recvItem{data: data, peer: peer}:
	case <-s.closed:
	default:
	}
}

func (s *rawSock) close() {
	s.once.Do(func() {
		close(s.closed)
		if s.rstDrop {
			_ = delRSTDrop(s.port)
		}
		_ = unix.Shutdown(s.fd, unix.SHUT_RDWR)
	})
}

type Conn struct {
	s         *rawSock
	ep        *Endpoint
	serverIP  [4]byte
	deadline  time.Time
	dmu       sync.Mutex
	closeOnce sync.Once
}

func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	if !localIP.Is4() || !server.Addr().Is4() {
		return nil, errors.New("faketcp: IPv4 only")
	}
	lip, sip := localIP.As4(), server.Addr().As4()
	ep := NewEndpoint(lip, localPort, sip, server.Port(), isn, false)
	c := &Conn{ep: ep, serverIP: sip}
	s, err := openRawSock(localPort, func(src netip.AddrPort, _ [4]byte, raw []byte) {
		if src != server {
			return
		}
		send, deliver := ep.OnPacket(raw)
		for _, p := range send {
			_ = c.s.send(p, sip)
		}
		for _, d := range deliver {
			c.s.deliver(d, server)
		}
	})
	if err != nil {
		return nil, err
	}
	c.s = s
	s.start()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if syn := ep.Open(); syn != nil {
			_ = s.send(syn, sip)
		}
		if waitFor(func() bool { return ep.Established() }, 300*time.Millisecond) {
			return c, nil
		}
	}
	s.close()
	return nil, errors.New("faketcp: handshake timed out (path may block TCP too)")
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	pkt := c.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: not established")
	}
	if err := c.s.send(pkt, c.serverIP); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) Read(b []byte) (int, error) {
	c.dmu.Lock()
	dl := c.deadline
	c.dmu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timer = t.C
	}
	select {
	case it := <-c.s.recvCh:
		return copy(b, it.data), nil
	case <-timer:
		return 0, timeoutError{}
	case <-c.s.closed:
		return 0, errors.New("faketcp: closed")
	}
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	c.deadline = t
	c.dmu.Unlock()
	return nil
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if rst := c.ep.Reset(); rst != nil {
			_ = c.s.send(rst, c.serverIP)
		}
		c.s.close()
	})
	return nil
}

type trackedPeer struct {
	ep       *Endpoint
	lastSeen time.Time
}

const (
	maxPeers     = 4096
	peerTTL      = 5 * time.Minute
	peerSweepGap = 30 * time.Second
)

type Listener struct {
	s         *rawSock
	mu        sync.Mutex
	peers     map[netip.AddrPort]*trackedPeer
	nextISN   uint32
	deadline  time.Time
	lastSweep time.Time
}

func Listen(port uint16, baseISN uint32) (WirePacketConn, error) {
	l := &Listener{peers: make(map[netip.AddrPort]*trackedPeer), nextISN: baseISN}
	s, err := openRawSock(port, l.onPacket)
	if err != nil {
		return nil, err
	}
	l.s = s
	s.start()
	return l, nil
}

func (l *Listener) onPacket(src netip.AddrPort, dstIP [4]byte, raw []byte) {
	now := time.Now()
	l.mu.Lock()
	tp := l.peers[src]
	if tp == nil {
		seg, err := parsePacket(raw)
		if err != nil || seg.flags&flagSYN == 0 {
			l.mu.Unlock()
			return
		}
		if now.Sub(l.lastSweep) > peerSweepGap {
			l.sweepLocked(now)
			l.lastSweep = now
		}
		if len(l.peers) >= maxPeers {
			l.mu.Unlock()
			return
		}
		l.nextISN += 0x01000000
		tp = &trackedPeer{ep: NewEndpoint(dstIP, l.s.port, src.Addr().As4(), src.Port(), l.nextISN, true)}
		l.peers[src] = tp
	}
	tp.lastSeen = now
	ep := tp.ep
	l.mu.Unlock()
	send, deliver := ep.OnPacket(raw)
	dip := src.Addr().As4()
	for _, p := range send {
		_ = l.s.send(p, dip)
	}
	for _, d := range deliver {
		l.s.deliver(d, src)
	}
}

func (l *Listener) sweepLocked(now time.Time) {
	for k, tp := range l.peers {
		if now.Sub(tp.lastSeen) > peerTTL {
			delete(l.peers, k)
		}
	}
}

func (l *Listener) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	l.mu.Lock()
	dl := l.deadline
	l.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timer = t.C
	}
	select {
	case it := <-l.s.recvCh:
		return copy(b, it.data), it.peer, nil
	case <-timer:
		return 0, netip.AddrPort{}, timeoutError{}
	case <-l.s.closed:
		return 0, netip.AddrPort{}, errors.New("faketcp: closed")
	}
}

func (l *Listener) WriteTo(b []byte, peer netip.AddrPort) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	l.mu.Lock()
	tp := l.peers[peer]
	l.mu.Unlock()
	if tp == nil {
		return 0, errors.New("faketcp: no such peer")
	}
	pkt := tp.ep.Seal(b)
	if pkt == nil {
		return 0, errors.New("faketcp: peer not established")
	}
	if err := l.s.send(pkt, peer.Addr().As4()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (l *Listener) SetReadDeadline(t time.Time) error {
	l.mu.Lock()
	l.deadline = t
	l.mu.Unlock()
	return nil
}

func (l *Listener) Close() error { l.s.close(); return nil }

type timeoutError struct{}

func (timeoutError) Error() string   { return "faketcp: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func waitFor(cond func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func attachPortFilter(fd int, port uint16) error {
	const (
		ldB    = 0x30
		andK   = 0x54
		lshK   = 0x64
		tax    = 0x07
		ldhInd = 0x48
		jeqK   = 0x15
		retK   = 0x06
	)
	prog := []unix.SockFilter{
		{Code: ldB, K: 0},
		{Code: andK, K: 0x0f},
		{Code: lshK, K: 2},
		{Code: tax},
		{Code: ldhInd, K: 2},
		{Code: jeqK, Jt: 0, Jf: 1, K: uint32(port)},
		{Code: retK, K: 0xFFFFFFFF},
		{Code: retK, K: 0},
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	})
}
