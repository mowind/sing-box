package rstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/cc"
)

// sing-box-specific tests: Wait, StreamsOpen, ResetReceived and the
// receiver-side additions on top of the upstream rc.3 suite.

func newPair(t *testing.T, dropRate float64, tailRepair bool) (cli, srv *Conn) {
	t.Helper()
	cl, sv, _, _ := pair(t, pathSpec{delay: 10 * time.Millisecond, loss: dropRate}, func(c *Config) { c.TailRepair = tailRepair })
	return cl, sv
}
func TestConnWaitAndStreamsOpen(t *testing.T) {
	c := New(Config{
		Client:    true,
		Send:      func([]byte, bool) error { return nil },
		MaxPacket: func() int { return 1200 },
	})
	if _, err := c.Open("wait.test:443"); err != nil {
		t.Fatal(err)
	}
	if n := c.StreamsOpen(); n != 1 {
		t.Fatalf("StreamsOpen = %d, want 1", n)
	}
	c.Close()
	done := make(chan struct{})
	go func() {
		c.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return after Close")
	}
}

func TestStreamBidirectionalHalfCloseAndReset(t *testing.T) {
	cli, srv := newPair(t, 0.05, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	payload := bytes.Repeat([]byte("tsubasa-stream-payload-"), 1500)
	srvDone := make(chan error, 1)
	go func() {
		st, err := srv.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer st.Close()
		if st.Addr() != "example.com:443" {
			srvDone <- errors.New("unexpected stream addr: " + st.Addr())
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvDone <- err
			return
		}
		if !bytes.Equal(got, payload) {
			srvDone <- errors.New("server payload mismatch")
			return
		}
		if _, err := st.Write([]byte("pong")); err != nil {
			srvDone <- err
			return
		}
		srvDone <- st.CloseWrite()
	}()

	st, err := cli.Open("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "pong" {
		t.Fatalf("expected 'pong', got %q", reply)
	}
	st.Close()
	if err := <-srvDone; err != nil {
		t.Fatal(err)
	}

	// Test stream Reset.
	srvReset := make(chan error, 1)
	go func() {
		s2, err := srv.Accept(ctx)
		if err != nil {
			srvReset <- err
			return
		}
		defer s2.Close()
		s2.Reset(3)
		srvReset <- nil
	}()
	s2, err := cli.Open("reset.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s2.Write([]byte("hi"))
	buf := make([]byte, 32)
	if _, err := s2.Read(buf); err == nil {
		t.Fatal("expected error reading from reset stream")
	}
	if !s2.ResetReceived() {
		t.Fatal("expected ResetReceived to report the peer reset")
	}
	s2.Close()
	if err := <-srvReset; err != nil {
		t.Fatal(err)
	}
}

func TestStreamDatagramsAndTooLarge(t *testing.T) {
	cli, srv := newPair(t, 0, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvErr := make(chan error, 1)
	go func() {
		st, err := srv.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer st.Close()
		d, err := st.ReadDatagram()
		if err != nil {
			srvErr <- err
			return
		}
		srvErr <- st.SendDatagram(append([]byte("echo:"), d...))
	}()

	st, err := cli.Open("udp:8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Oversized datagram returns ErrDatagramTooLarge and is counted dropped.
	if err := st.SendDatagram(make([]byte, 4096)); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("expected ErrDatagramTooLarge, got %v", err)
	}
	cli.mu.Lock()
	dropped := cli.dgDropped
	cli.mu.Unlock()
	if dropped != 1 {
		t.Fatalf("dgDropped = %d, want 1", dropped)
	}

	if err := st.SendDatagram([]byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	got, err := st.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "echo:dns-query" {
		t.Fatalf("unexpected datagram reply: %q", got)
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
}

func TestResumeLossOnlyPriming(t *testing.T) {
	c := newConn(Config{
		Client: true,
		Resume: &cc.Resume{Seen: 0.16},
	})
	if c.loss.share < 0.15 || c.loss.share > 0.17 {
		t.Fatalf("expected loss primed to ~0.16, got %v", c.loss.share)
	}
	if got := c.path.View().Resume; got != "" {
		t.Fatalf("expected careful resume off when Bandwidth==0, got %q", got)
	}
}
func TestMaxDataDropRecoveryOnLossyLink(t *testing.T) {
	const win = 32 << 10
	droppedMaxData := false
	cli, srv, up, _ := pair(t, pathSpec{delay: 15 * time.Millisecond}, func(c *Config) {
		c.StreamWindow = win
		c.ConnWindow = win * 2
		c.Resume = &cc.Resume{Seen: 0.16}
		c.TailRepair = true
	})
	up.drop = func(p []byte) bool {
		if droppedMaxData {
			return false
		}
		_, _, frames, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range frames {
			if f.typ == fMaxData {
				droppedMaxData = true
				return true
			}
		}
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Transfer 4x StreamWindow so the server relies on fMaxData window updates.
	const totalBytes = 4 * win
	payload := bytes.Repeat([]byte{0x5A}, totalBytes)
	srvErr := make(chan error, 1)
	go func() {
		st, err := srv.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer st.Close()
		if _, err := st.Write(payload); err != nil {
			srvErr <- err
			return
		}
		srvErr <- st.CloseWrite()
	}()

	st, err := cli.Open("download.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("downloaded %d bytes, want %d", len(got), len(payload))
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
}
func TestStreamSegHeadOutOfOrderDelivery(t *testing.T) {
	c := newConn(Config{Client: true})
	s := newStream(c, 1, "seg.test:80", true)
	c.mu.Lock()
	c.streams[1] = s
	c.mu.Unlock()

	const totalSegs = 200
	chunk := []byte("01234567")
	// Push out-of-order segments from index 1..totalSegs-1.
	for i := 1; i < totalSegs; i++ {
		c.onStreamData(s, uint64(i*len(chunk)), chunk, i == totalSegs-1)
	}
	if len(s.segs) != totalSegs-1 || s.segHead != 0 {
		t.Fatalf("unexpected buffered segs=%d head=%d", len(s.segs), s.segHead)
	}

	// Deliver segment 0 to trigger full in-order drain and verify segs resets.
	c.onStreamData(s, 0, chunk, false)
	c.flushWakes()

	if len(s.segs) != 0 || s.segHead != 0 {
		t.Fatalf("expected segs drained cleanly, got len=%d head=%d", len(s.segs), s.segHead)
	}
	out := make([]byte, totalSegs*len(chunk))
	n, err := io.ReadFull(s, out)
	if err != nil || n != len(out) {
		t.Fatalf("ReadFull: n=%d err=%v", n, err)
	}
	want := bytes.Repeat(chunk, totalSegs)
	if !bytes.Equal(out, want) {
		t.Fatal("reordered payload mismatch")
	}
}
