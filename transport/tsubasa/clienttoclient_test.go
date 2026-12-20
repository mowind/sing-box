package tsubasa

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// c2cServerHandler keeps the packets the server writes to the device and
// gives every session an outbound queue the way a real endpoint does.
type c2cServerHandler struct {
	noopServerHandler
	memTun *tun.MemoryTun
	device chan []byte
	mu     sync.Mutex
	queues []*tun.OutboundQueue
}

func newC2CServerHandler(t testing.TB) *c2cServerHandler {
	t.Helper()
	h := &c2cServerHandler{
		memTun: tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 65535}),
		device: make(chan []byte, 64),
	}
	t.Cleanup(func() {
		h.mu.Lock()
		queues := h.queues
		h.queues = nil
		h.mu.Unlock()
		for _, q := range queues {
			_ = q.Close()
		}
	})
	return h
}

func (h *c2cServerHandler) NewOutboundQueue(handler func([]*buf.Buffer)) *tun.OutboundQueue {
	q := h.memTun.NewOutboundQueue(handler)
	h.mu.Lock()
	h.queues = append(h.queues, q)
	h.mu.Unlock()
	return q
}

func (h *c2cServerHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, pb := range packetBuffers {
		h.device <- append([]byte(nil), pb.Bytes()...)
	}
	buf.ReleaseMulti(packetBuffers)
	return nil
}

type c2cClientHandler struct {
	noopClientHandler
	inbound chan []byte
}

func (h *c2cClientHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, pb := range packetBuffers {
		h.inbound <- append([]byte(nil), pb.Bytes()...)
	}
	buf.ReleaseMulti(packetBuffers)
	return nil
}

// TestClientsReachEachOtherOnlyWhenEnabled ports the server-side check of
// client_to_client: a packet from one client for another client's inner
// address is handed to that client when the option is on, and dropped
// without reaching the device when it is off.
func TestClientsReachEachOtherOnlyWhenEnabled(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		reach   bool
		tryWait time.Duration
	}{
		{name: "enabled", reach: true, tryWait: 200 * time.Millisecond},
		{name: "disabled", reach: false, tryWait: 700 * time.Millisecond},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			testClientsReachEachOther(t, testCase.reach, testCase.tryWait)
		})
	}
}

func testClientsReachEachOther(t *testing.T, reach bool, tryWait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk := DerivePSKCached("client to client reach test pre-shared key, long")
	cfg := rc3LookBaseConfig(psk, "")
	cfg.ClientToClient = reach
	srvH := newC2CServerHandler(t)
	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: srvH})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, srvConn) }()

	newClient := func() (*Client, chan []byte) {
		t.Helper()
		inbound := make(chan []byte, 8)
		cli, err := NewClient(ClientOptions{
			Context:   ctx,
			Logger:    logger.NOP(),
			Dialer:    N.SystemDialer,
			Server:    rc3Socksaddr(t, srvConn.LocalAddr().String()),
			Transport: "udp",
			Config:    cfg,
			Keepalive: time.Second,
			Handler:   &c2cClientHandler{inbound: inbound},
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() { _ = cli.Close() })
		cli.Start()
		rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
		err = cli.WaitReady(rctx)
		rcancel()
		if err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
		return cli, inbound
	}
	clientA, inboundA := newClient()
	clientB, inboundB := newClient()

	send := func(cli *Client, pkt []byte) {
		t.Helper()
		if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
			t.Fatalf("WritePacketBuffers: %v", err)
		}
	}
	// Let the server learn both clients by sending from their inner address.
	learnA := makeTestIPv4UDPPacket("10.9.0.2", "192.0.2.1", []byte("learn a"))
	send(clientA, learnA)
	select {
	case got := <-srvH.device:
		if !bytes.Equal(got, learnA) {
			t.Fatalf("the first packet of client A changed: %d bytes", len(got))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first packet of client A did not reach the device")
	}
	learnB := makeTestIPv4UDPPacket("10.9.0.3", "192.0.2.1", []byte("learn b"))
	send(clientB, learnB)
	select {
	case got := <-srvH.device:
		if !bytes.Equal(got, learnB) {
			t.Fatalf("the first packet of client B changed: %d bytes", len(got))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first packet of client B did not reach the device")
	}

	check := func(what string, cli *Client, packet []byte, target chan []byte) {
		t.Helper()
		send(cli, packet)
		if reach {
			select {
			case got := <-target:
				if !bytes.Equal(got, packet) {
					t.Fatalf("%s: the packet delivered to the other client changed: %d bytes", what, len(got))
				}
			case got := <-srvH.device:
				t.Fatalf("%s: the packet for the other client was written to the device (%d bytes)", what, len(got))
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the packet did not reach the other client", what)
			}
			select {
			case got := <-srvH.device:
				t.Fatalf("%s: the packet for the other client was also written to the device (%d bytes)", what, len(got))
			case <-time.After(tryWait):
			}
		} else {
			select {
			case got := <-target:
				t.Fatalf("%s: the packet reached the other client with client_to_client off (%d bytes)", what, len(got))
			case got := <-srvH.device:
				t.Fatalf("%s: the packet for the other client reached the device with client_to_client off (%d bytes)", what, len(got))
			case <-time.After(tryWait):
			}
		}
	}
	check("client A to client B", clientA, makeTestIPv4UDPPacket("10.9.0.2", "10.9.0.3", []byte("a to b")), inboundB)
	check("client B to client A", clientB, makeTestIPv4UDPPacket("10.9.0.3", "10.9.0.2", []byte("b to a")), inboundA)
}
