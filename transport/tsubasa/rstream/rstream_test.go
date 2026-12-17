package rstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func newPair(t *testing.T, dropRate float64, tailRepair bool) (cli, srv *Conn) {
	t.Helper()
	rng := rand.New(rand.NewSource(99))
	var rngMu sync.Mutex

	var cRef, sRef *Conn
	sendTo := func(target **Conn) func([]byte) error {
		return func(p []byte) error {
			rngMu.Lock()
			drop := dropRate > 0 && rng.Float64() < dropRate
			rngMu.Unlock()
			if drop {
				return nil
			}
			cp := append([]byte(nil), p...)
			go func() {
				if *target != nil {
					(*target).Receive(cp)
				}
			}()
			return nil
		}
	}

	cli = New(Config{
		Client:     true,
		Send:       sendTo(&sRef),
		MaxPacket:  func() int { return 1200 },
		InitialRTT: 10 * time.Millisecond,
		TailRepair: tailRepair,
	})
	srv = New(Config{
		Client:     false,
		Send:       sendTo(&cRef),
		MaxPacket:  func() int { return 1200 },
		InitialRTT: 10 * time.Millisecond,
		TailRepair: tailRepair,
	})
	cRef = cli
	sRef = srv
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
		cli.Wait()
		srv.Wait()
	})
	return cli, srv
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

	// Oversized datagram returns ErrDatagramTooLarge.
	if err := st.SendDatagram(make([]byte, 4096)); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("expected ErrDatagramTooLarge, got %v", err)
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
