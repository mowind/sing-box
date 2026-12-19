// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"bytes"
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

var (
	_ wireConn       = (*carriedConn)(nil)
	_ net.Conn       = (*carriedConn)(nil)
	_ bareWire       = (*carriedConn)(nil)
	_ packetWire     = (*carriedWire)(nil)
	_ bareWriter     = (*carriedWire)(nil)
	_ barePort       = carryApp{}
	_ ClientHandler  = carryApp{}
	_ serverUpstream = (*carrier)(nil)
	_ bareUpstream   = (*carrier)(nil)
)

func waitResult[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for result")
		var zero T
		return zero
	}
}

func TestCarryPacketClassing(t *testing.T) {
	// A non-bare packet is already a datagram, its channel in front.
	c := carriedPacket([]byte{1, 2}, 7, false)
	require.False(t, c.bare)
	require.Zero(t, c.channel)
	require.Equal(t, []byte{0, 7, 1, 2}, c.b)
	d, err := asDatagram(c, nil)
	require.NoError(t, err)
	require.Equal(t, []byte{0, 7, 1, 2}, d)

	// A bare packet keeps its payload and channel; it copies b.
	b := []byte{3, 4}
	c = carriedPacket(b, 9, true)
	b[0] = 0xff
	require.True(t, c.bare)
	require.Equal(t, uint32(9), c.channel)
	require.Equal(t, []byte{3, 4}, c.b)
	d, err = asDatagram(c, nil)
	require.NoError(t, err)
	require.Equal(t, []byte{0, 9, 3, 4}, d)

	// Errors pass through asDatagram.
	_, err = asDatagram(classed{}, errUpTimeout)
	require.ErrorIs(t, err, errUpTimeout)

	// takeClassed takes a waiting packet first, then notices done.
	q := make(chan classed, 1)
	done := make(chan struct{})
	close(done)
	_, err = takeClassed(q, done)
	require.ErrorIs(t, err, net.ErrClosed)
	q <- classed{b: []byte("x"), bare: true}
	got, err := takeClassed(q, done)
	require.NoError(t, err)
	require.True(t, got.bare)
	require.Equal(t, []byte("x"), got.b)
}

func TestCarryPortChannelRouting(t *testing.T) {
	port := NewCarryPort()
	a, err := port.dial()
	require.NoError(t, err)
	require.Equal(t, uint16(1), a.channel)
	b, err := port.dial()
	require.NoError(t, err)
	require.Equal(t, uint16(2), b.channel)

	// Outbound datagrams carry their channel in front.
	n, err := a.Write([]byte("one"))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	cl, err := port.nextOut()
	require.NoError(t, err)
	require.False(t, cl.bare)
	require.Equal(t, []byte{0, 1, 'o', 'n', 'e'}, cl.b)
	_, err = b.Write([]byte("two"))
	require.NoError(t, err)
	pkt, err := port.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 2, 't', 'w', 'o'}, pkt)

	// Bare writes keep the payload and channel apart; ReadPacket frames them.
	_, err = a.writeBare([]byte("raw"))
	require.NoError(t, err)
	cl, err = port.nextOut()
	require.NoError(t, err)
	require.True(t, cl.bare)
	require.Equal(t, uint32(1), cl.channel)
	require.Equal(t, []byte("raw"), cl.b)
	_, err = a.writeBare([]byte("raw2"))
	require.NoError(t, err)
	pkt, err = port.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 1, 'r', 'a', 'w', '2'}, pkt)

	// plainWire.writeBare forwards to the channel's bare write.
	_, err = plainWire{a}.writeBare([]byte("pw"))
	require.NoError(t, err)
	cl, err = port.nextOut()
	require.NoError(t, err)
	require.True(t, cl.bare)
	require.Equal(t, uint32(1), cl.channel)
	require.Equal(t, []byte("pw"), cl.b)

	// Inbound datagrams go to the channel they name.
	require.NoError(t, port.WritePacket([]byte{0, 2, 'i', 'n'}))
	readBuf := make([]byte, 16)
	n, err = b.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, "in", string(readBuf[:n]))
	// writeBare on a plain wireConn (no bareWire) sends a datagram.
	pw := plainWire{a}
	_, err = pw.Write([]byte("dat"))
	require.NoError(t, err)
	pkt, err = port.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 1, 'd', 'a', 't'}, pkt)

	// Bare inbound packets reach their channel and are counted.
	port.bareIn(1, []byte("bare-in"))
	require.Equal(t, uint64(1), port.cameBare.Load())
	n, err = a.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, "bare-in", string(readBuf[:n]))

	// Short, channel-zero and unknown-channel packets are dropped.
	require.NoError(t, port.WritePacket(nil))
	require.NoError(t, port.WritePacket([]byte{0}))
	require.NoError(t, port.WritePacket([]byte{0, 0, 'x'}))
	require.NoError(t, port.WritePacket([]byte{0, 9, 'x'}))
	require.Zero(t, len(a.in))
	require.Zero(t, len(b.in))
	port.bareIn(9, []byte("lost"))
	require.Equal(t, uint64(2), port.cameBare.Load())
	require.Zero(t, len(a.in))

	// A closed channel frees its number, and dialing takes the next.
	require.NoError(t, a.Close())
	require.NoError(t, a.Close())
	_, inUse := port.chans[1]
	require.False(t, inUse)
	require.NoError(t, port.WritePacket([]byte{0, 1, 'x'}))
	require.Zero(t, len(a.in))
	c, err := port.dial()
	require.NoError(t, err)
	require.Equal(t, uint16(3), c.channel)

	// Closing the port ends reads and nextOut on every channel.
	require.NoError(t, port.Close())
	require.NoError(t, port.Close())
	_, err = b.Read(readBuf)
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = c.Read(readBuf)
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = port.ReadPacket()
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestCarriedConnReadDeadlineMoved(t *testing.T) {
	port := NewCarryPort()
	c, err := port.dial()
	require.NoError(t, err)
	defer c.Close()
	defer port.Close()

	// A read under way notices a new deadline.
	require.NoError(t, c.SetReadDeadline(time.Now().Add(time.Minute)))
	errCh := make(chan error, 1)
	go func() {
		b := make([]byte, 8)
		_, err := c.Read(b)
		errCh <- err
	}()
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, c.SetReadDeadline(time.Now()))
	require.ErrorIs(t, waitResult(t, errCh), os.ErrDeadlineExceeded)

	// Clearing the deadline lets data through.
	require.NoError(t, c.SetReadDeadline(time.Time{}))
	require.NoError(t, port.WritePacket([]byte{0, 1, 'd', 'a', 't', 'a'}))
	readBuf := make([]byte, 8)
	n, err := c.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, "data", string(readBuf[:n]))

	// An already-expired deadline fails at once when nothing waits.
	require.NoError(t, c.SetReadDeadline(time.Now().Add(-time.Second)))
	_, err = c.Read(readBuf)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// The rest of net.Conn: carriedFar is both ends, writes never block.
	require.NoError(t, c.SetWriteDeadline(time.Now()))
	require.Equal(t, carriedFar, c.LocalAddr())
	require.Equal(t, carriedFar, c.RemoteAddr())
	require.NoError(t, c.SetDeadline(time.Time{}))

	// SetDeadline clears the read deadline (read blocks until close).
	errCh = make(chan error, 1)
	go func() {
		b := make([]byte, 8)
		_, err := c.Read(b)
		errCh <- err
	}()
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, c.Close())
	require.ErrorIs(t, waitResult(t, errCh), net.ErrClosed)
	_, err = c.Read(readBuf)
	require.ErrorIs(t, err, net.ErrClosed)

	// Closing the port ends the read of a channel left open.
	c2, err := port.dial()
	require.NoError(t, err)
	errCh = make(chan error, 1)
	go func() {
		b := make([]byte, 8)
		_, err := c2.Read(b)
		errCh <- err
	}()
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, port.Close())
	require.ErrorIs(t, waitResult(t, errCh), net.ErrClosed)
}

func TestCarriedConnSendShedsWhenFull(t *testing.T) {
	port := NewCarryPort()
	defer port.Close()
	c, err := port.dial()
	require.NoError(t, err)
	defer c.Close()
	// Fill the outbound queue with datagrams, then overflow it: writes shed
	// without blocking, as a full socket buffer would.
	pkt := make([]byte, carryHdr+1)
	pkt[carryHdr] = 'x'
	for range carryQueue {
		n, err := c.Write(pkt[carryHdr:])
		require.NoError(t, err)
		require.Equal(t, 1, n)
	}
	n, err := c.Write([]byte("overflow"))
	require.NoError(t, err)
	require.Equal(t, len("overflow"), n)
	require.Equal(t, carryQueue, len(port.out))
	// With the queue full a closed channel reports closed on write.
	require.NoError(t, c.Close())
	_, err = c.Write([]byte("closed"))
	require.ErrorIs(t, err, net.ErrClosed)
	cl, err := port.nextOut()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 1, 'x'}, cl.b)
}

func TestCarriedSizes(t *testing.T) {
	require.Equal(t, 2, CarriedOverhead)
	require.Equal(t, 1452-1380, hopCost)
	require.Equal(t, 28, Overhead)
	require.Equal(t, 7, DataHdr)
	cases := []struct {
		hop     int
		maxWire int
		mtu     int
	}{
		{0, 1378, 1343},
		{-1, 1378, 1343},
		{1452, 1378, 1343},
		{1380, 1306, 1271},
		{1400, 1326, 1291},
		{1500, 1426, 1391},
	}
	for _, tc := range cases {
		maxWire, mtu := CarriedSizes(tc.hop)
		require.Equal(t, tc.maxWire, maxWire, "hop %d", tc.hop)
		require.Equal(t, tc.mtu, mtu, "hop %d", tc.hop)
		require.Equal(t, maxWire-Overhead-DataHdr, mtu, "hop %d", tc.hop)
	}
}

func TestCarriedConfig(t *testing.T) {
	port := NewCarryPort()
	defer port.Close()
	wayOut := func(*net.UDPAddr) (net.IP, error) { return net.IPv4(192, 0, 2, 1), nil }
	log := logger.NOP()
	cfg := Config{
		PSK:              bytes.Repeat([]byte{1}, PSKSize),
		Peers:            []Peer{{Name: "u", PSK: bytes.Repeat([]byte{2}, PSKSize)}},
		Win:              Window{Lo: 10, Hi: 20},
		MaxWire:          1400,
		Policy:           PolicySplit,
		Idle:             time.Minute,
		Measure:          true,
		FEC:              FECConfig{Enabled: true, MaxGen: 8, FlushInterval: 10 * time.Millisecond},
		Failover:         time.Second,
		Obfs:             true,
		ObfsMode:         ObfsModeTLS,
		Look:             "quic",
		LookName:         "example.com",
		LookTarget:       "example.com:443",
		Transport:        "udp",
		Reorder:          true,
		ReorderDepth:     4,
		ReorderHold:      time.Millisecond,
		Paths:            3,
		Hop:              time.Second,
		CC:               true,
		CCDelta:          0.1,
		CCCompete:        true,
		Autotune:         time.Second,
		DisablePQ:        true,
		Streams:          true,
		Datagrams:        true,
		NoTailRepair:     true,
		StreamWindow:     123,
		ConnWindow:       456,
		MaxRate:          1000,
		StreamSendBuffer: 789,
		Logger:           log,
		noPQ:             true,
		oldStreams:       true,
		judgeOn:          2,
		wayOutOf:         wayOut,
		carry:            port,
		bare:             true,
		noBare:           true,
	}
	got := carriedConfig(cfg)
	// Cleared: each hop's own FEC, window, pacing, look and wire transport.
	require.Equal(t, FECConfig{}, got.FEC)
	require.Equal(t, Window{}, got.Win)
	require.False(t, got.CC)
	require.False(t, got.CCCompete)
	require.False(t, got.Obfs)
	require.Equal(t, ObfsModePlain, got.ObfsMode)
	require.Empty(t, got.Look)
	require.Empty(t, got.LookName)
	require.Empty(t, got.LookTarget)
	require.Empty(t, got.Transport)
	require.Equal(t, 1, got.Paths)
	require.Zero(t, got.Hop)
	require.Zero(t, got.Autotune)
	// Kept: the session's own keys, sizing, flows and switches.
	require.Equal(t, cfg.PSK, got.PSK)
	require.Equal(t, cfg.Peers, got.Peers)
	require.Equal(t, 1400, got.MaxWire)
	require.Equal(t, PolicySplit, got.Policy)
	require.Equal(t, time.Minute, got.Idle)
	require.True(t, got.Measure)
	require.Equal(t, time.Second, got.Failover)
	require.True(t, got.Reorder)
	require.Equal(t, 4, got.ReorderDepth)
	require.Equal(t, time.Millisecond, got.ReorderHold)
	require.Equal(t, 0.1, got.CCDelta)
	require.True(t, got.DisablePQ)
	require.True(t, got.Streams)
	require.True(t, got.Datagrams)
	require.True(t, got.NoTailRepair)
	require.Equal(t, uint64(123), got.StreamWindow)
	require.Equal(t, uint64(456), got.ConnWindow)
	require.Equal(t, int64(1000), got.MaxRate)
	require.Equal(t, 789, got.StreamSendBuffer)
	require.Equal(t, log, got.Logger)
	require.True(t, got.noPQ)
	require.True(t, got.oldStreams)
	require.Equal(t, 2, got.judgeOn)
	require.NotNil(t, got.wayOutOf)
	require.Equal(t, port, got.carry)
	require.True(t, got.bare)
	require.True(t, got.noBare)
	ip, err := got.wayOutOf(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 53})
	require.NoError(t, err)
	require.Equal(t, net.IPv4(192, 0, 2, 1), ip)
}

func TestCarryApp(t *testing.T) {
	port := NewCarryPort()
	defer port.Close()
	a, err := port.dial()
	require.NoError(t, err)
	defer a.Close()
	app := carryApp{port: port}
	require.Zero(t, app.FrontHeadroom())

	// WriteInboundBuffers copies and releases each buffer.
	pb1 := makeInboundBuffer([]byte{0, 1, 'h', 'i'}, 0)
	pb2 := makeInboundBuffer([]byte{0, 2, 'n', 'o'}, 0)
	require.NoError(t, app.WriteInboundBuffers([]*buf.Buffer{pb1, pb2}))
	readBuf := make([]byte, 8)
	n, err := a.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, "hi", string(readBuf[:n]))

	// bareIn delivers to the channel and counts the bare packet.
	app.bareIn(1, []byte("bare"))
	require.Equal(t, uint64(1), port.cameBare.Load())
	n, err = a.Read(readBuf)
	require.NoError(t, err)
	require.Equal(t, "bare", string(readBuf[:n]))

	// nextOut passes classed packets through unchanged.
	_, err = a.writeBare([]byte("out"))
	require.NoError(t, err)
	cl, err := app.nextOut()
	require.NoError(t, err)
	require.True(t, cl.bare)
	require.Equal(t, uint32(1), cl.channel)
	require.Equal(t, []byte("out"), cl.b)
}

func TestStartCarryPump(t *testing.T) {
	port := NewCarryPort()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	chain := &Client{} // no transport ready: packets are refused, the pump stays up
	a, err := port.dial()
	require.NoError(t, err)
	defer a.Close()
	startCarryPump(ctx, port, chain)

	// A datagram and a bare packet are both drained from the port.
	_, err = a.Write([]byte("datagram"))
	require.NoError(t, err)
	_, err = a.writeBare([]byte("bare"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(port.out) == 0 }, 2*time.Second, 5*time.Millisecond)

	// Closing the port lets the pump return; ReadPacket reports closed.
	require.NoError(t, port.Close())
	_, err = port.ReadPacket()
	require.ErrorIs(t, err, net.ErrClosed)
	time.Sleep(30 * time.Millisecond)
}

func TestCarriedWireRouting(t *testing.T) {
	w := &carriedWire{in: make(chan carriedDatagram, carryQueue), closed: make(chan struct{}), carriers: make(map[uint32]*carrier)}
	defer w.Close()
	require.Equal(t, net.Addr(carriedFar), w.LocalAddr())
	c1 := w.join()
	require.Equal(t, uint32(1), c1.id)
	c2 := w.join()
	require.Equal(t, uint32(2), c2.id)

	// carriedPeer and carrierOf read the id and channel back.
	id, channel, ok := carrierOf(carriedPeer(9, 0x1234))
	require.True(t, ok)
	require.Equal(t, uint32(9), id)
	require.Equal(t, uint16(0x1234), channel)
	_, _, ok = carrierOf(nil)
	require.False(t, ok)
	_, _, ok = carrierOf(&net.UDPAddr{IP: net.IP{1, 2, 3, 4}, Port: 1})
	require.False(t, ok)
	good := carriedPeer(3, 1)
	_, _, ok = carrierOf(&net.UDPAddr{IP: good.IP, Port: 0})
	require.False(t, ok)
	_, _, ok = carrierOf(&net.UDPAddr{IP: good.IP, Port: 0x10000})
	require.False(t, ok)
	badIP := &net.UDPAddr{IP: append(net.IP(nil), good.IP...), Port: 1}
	badIP.IP[0] = 0xfc
	_, _, ok = carrierOf(badIP)
	require.False(t, ok)

	// A packet from an inner peer reaches its carrier with channel in front.
	n, err := w.WriteToUDP([]byte("app"), carriedPeer(c1.id, 7))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	app, err := c1.ReadApp()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 7, 'a', 'p', 'p'}, app)
	require.Zero(t, len(c2.back))

	// A bare reply keeps its payload and channel; ReadApp frames it.
	n, err = w.writeBareToUDP([]byte("bare"), carriedPeer(c1.id, 7))
	require.NoError(t, err)
	require.Equal(t, 4, n)
	cl, err := c1.nextBack()
	require.NoError(t, err)
	require.True(t, cl.bare)
	require.Equal(t, uint32(7), cl.channel)
	require.Equal(t, []byte("bare"), cl.b)
	_, err = w.writeBareToUDP([]byte("b2"), carriedPeer(c1.id, 9))
	require.NoError(t, err)
	app, err = c1.ReadApp()
	require.NoError(t, err)
	require.Equal(t, []byte{0, 9, 'b', '2'}, app)

	// Unknown ids and bad peer addresses are dropped without error.
	n, err = w.WriteToUDP([]byte("lost"), carriedPeer(99, 1))
	require.NoError(t, err)
	require.Equal(t, 4, n)
	n, err = w.WriteToUDP([]byte("lost"), &net.UDPAddr{IP: carriedPeer(c1.id, 1).IP})
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Zero(t, len(c1.back))

	// carrier.WriteApp drops short and channel-zero packets.
	require.NoError(t, c1.WriteApp(nil))
	require.NoError(t, c1.WriteApp([]byte{0}))
	require.NoError(t, c1.WriteApp([]byte{0, 0, 'x'}))
	require.Zero(t, len(w.in))
	// A valid channel reaches ReadFromUDP from that carrier's peer address.
	require.NoError(t, c1.WriteApp([]byte{0, 5, 'o', 'k'}))
	readBuf := make([]byte, 16)
	n, from, err := w.ReadFromUDP(readBuf)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, "ok", string(readBuf[:n]))
	require.Equal(t, carriedPeer(c1.id, 5), from)

	// bareUp counts what came bare and drops channel zero before delivery.
	c1.bareUp(0, []byte("no"))
	require.Zero(t, len(w.in))
	require.Equal(t, uint64(1), w.cameBare.Load())
	c1.bareUp(1, []byte("bare-back"))
	require.Equal(t, uint64(2), w.cameBare.Load())
	n, from, err = w.ReadFromUDP(readBuf)
	require.NoError(t, err)
	require.Equal(t, "bare-back", string(readBuf[:n]))
	require.Equal(t, carriedPeer(c1.id, 1), from)

	// Closing a carrier frees its id and ends its reads.
	require.NoError(t, c1.Close())
	require.NoError(t, c1.Close())
	_, err = c1.ReadApp()
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = c1.nextBack()
	require.ErrorIs(t, err, net.ErrClosed)
	n, err = w.WriteToUDP([]byte("gone"), carriedPeer(c1.id, 7))
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Zero(t, len(c1.back))
	w.mu.Lock()
	_, ok = w.carriers[c1.id]
	w.mu.Unlock()
	require.False(t, ok)
	c3 := w.join()
	require.Equal(t, uint32(3), c3.id)
}

func TestCarriedWireDeadlineAndClose(t *testing.T) {
	w := &carriedWire{in: make(chan carriedDatagram, carryQueue), closed: make(chan struct{}), carriers: make(map[uint32]*carrier)}
	readBuf := make([]byte, 8)
	// An expired deadline fails at once.
	require.NoError(t, w.SetReadDeadline(time.Now().Add(-time.Second)))
	_, _, err := w.ReadFromUDP(readBuf)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	// A future deadline expires while waiting.
	require.NoError(t, w.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, _, err = w.ReadFromUDP(readBuf)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, w.SetReadDeadline(time.Time{}))
	// Close ends a blocked read and reports closed afterwards.
	errCh := make(chan error, 1)
	go func() {
		_, _, err := w.ReadFromUDP(readBuf)
		errCh <- err
	}()
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, w.Close())
	require.NoError(t, w.Close())
	require.ErrorIs(t, waitResult(t, errCh), net.ErrClosed)
	_, _, err = w.ReadFromUDP(readBuf)
	require.ErrorIs(t, err, net.ErrClosed)
}

func TestNewCarrierConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := logger.NOP()
	cfg := Config{
		PSK:       bytes.Repeat([]byte{7}, PSKSize),
		Peers:     []Peer{{Name: "u", PSK: bytes.Repeat([]byte{8}, PSKSize)}},
		Streams:   true,
		Transport: "udp",
		Obfs:      true,
		ObfsMode:  ObfsModeTLS,
		CC:        true,
		CCCompete: true,
		Paths:     2,
		Hop:       time.Second,
		Autotune:  time.Second,
		Logger:    log,
	}
	srv, wire := NewCarrier(ctx, nil, cfg)
	require.NotNil(t, srv)
	require.NotNil(t, wire)
	_, ok := wire.(*carriedWire)
	require.True(t, ok)
	require.True(t, srv.cfg.bare)
	require.False(t, srv.cfg.Streams)
	require.Nil(t, srv.cfg.Peers)
	require.Equal(t, "udp", srv.cfg.Transport)
	// The hop's own transport settings are kept (the caller's hop config).
	require.True(t, srv.cfg.Obfs)
	require.Equal(t, ObfsModeTLS, srv.cfg.ObfsMode)
	require.NoError(t, srv.Close())

	// An invalid hop config fails the carrier server and still returns the wire.
	bad := Config{PSK: []byte("short"), Logger: log}
	srv, wire = NewCarrier(ctx, nil, bad)
	require.Nil(t, srv)
	require.NotNil(t, wire)
}
