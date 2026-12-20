package tsubasa

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// TestRelayedClientJoinsClientToClient ports the upstream rule that a client
// which came through a chain of relays is a client like the others: the
// server behind the carry wire shares the client table with the direct server.
func TestRelayedClientJoinsClientToClient(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		reach bool
	}{
		{name: "enabled", reach: true},
		{name: "disabled", reach: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			testRelayedClientJoinsClientToClient(t, testCase.reach)
		})
	}
}

func testRelayedClientJoinsClientToClient(t *testing.T, reach bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endKey := DerivePSKCached("relayed client to client end pre-shared key, long enough")
	chainKey := DerivePSKCached("relayed client to client chain pre-shared key, long enough")
	cfg := rc3CarriedEndConfig(endKey)
	cfg.ClientToClient = reach

	srvH := newC2CServerHandler(t)
	mainConn := udpListen(t)
	t.Cleanup(func() { _ = mainConn.Close() })
	srv, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: cfg, Handler: srvH})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServePacketConn(ctx, mainConn) }()

	carryConn := udpListen(t)
	t.Cleanup(func() { _ = carryConn.Close() })
	hopCfg := rc3CarriedHopConfig(chainKey, false)
	carrier, innerWire := NewCarrier(ctx, carryConn, hopCfg)
	if carrier == nil {
		t.Fatal("NewCarrier: failed to create the carrier")
	}
	t.Cleanup(func() { _ = carrier.Close() })
	innerCfg := CarriedConfig(cfg)
	innerCfg.MaxWire, _ = CarriedSizes(cfg.MaxWire)
	innerServer, err := NewServer(ServerOptions{Context: ctx, Logger: logger.NOP(), Config: innerCfg, Handler: srvH, ShareHub: srv})
	if err != nil {
		t.Fatalf("NewServer on the carried wire: %v", err)
	}
	t.Cleanup(func() { _ = innerServer.Close() })
	go func() { _ = carrier.ServeWires(ctx, carryConn) }()
	go func() { _ = innerServer.ServeWires(ctx, innerWire) }()

	newClient := func(server string, via []byte) (*Client, chan []byte) {
		t.Helper()
		inbound := make(chan []byte, 8)
		cli := startTestClient(t, ctx, server, cfg, via, time.Second, &c2cClientHandler{inbound: inbound})
		return cli, inbound
	}
	clientA, inboundA := newClient(mainConn.LocalAddr().String(), nil)
	clientB, inboundB := newClient(mainConn.LocalAddr().String(), nil)
	clientC, inboundC := newClient(carryConn.LocalAddr().String(), chainKey)

	send := func(cli *Client, pkt []byte) {
		t.Helper()
		if err := cli.WritePacketBuffers([]*buf.Buffer{makeInboundBuffer(pkt, 0)}); err != nil {
			t.Fatalf("WritePacketBuffers: %v", err)
		}
	}
	learn := func(cli *Client, src, label string) {
		t.Helper()
		learnPkt := makeTestIPv4UDPPacket(src, "192.0.2.1", []byte(label))
		send(cli, learnPkt)
		select {
		case got := <-srvH.device:
			if !bytes.Equal(got, learnPkt) {
				t.Fatalf("%s: the learning packet changed: %d bytes", label, len(got))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the learning packet did not reach the device", label)
		}
	}
	learn(clientA, "10.9.0.2", "learn A")
	learn(clientB, "10.9.0.3", "learn B")
	learn(clientC, "10.9.0.4", "learn C")

	tryWait := 200 * time.Millisecond
	if !reach {
		tryWait = 700 * time.Millisecond
	}
	check := func(what string, cli *Client, packet []byte, target chan []byte) {
		t.Helper()
		send(cli, packet)
		if reach {
			select {
			case got := <-target:
				if !bytes.Equal(got, packet) {
					t.Fatalf("%s: the delivered packet changed: %d bytes", what, len(got))
				}
			case got := <-srvH.device:
				t.Fatalf("%s: the packet was written to the device (%d bytes)", what, len(got))
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the packet did not reach the other client", what)
			}
			select {
			case got := <-srvH.device:
				t.Fatalf("%s: the packet was also written to the device (%d bytes)", what, len(got))
			case <-time.After(tryWait):
			}
		} else {
			select {
			case got := <-target:
				t.Fatalf("%s: the packet reached the other client with client_to_client off (%d bytes)", what, len(got))
			case got := <-srvH.device:
				t.Fatalf("%s: the packet reached the device with client_to_client off (%d bytes)", what, len(got))
			case <-time.After(tryWait):
			}
		}
	}
	check("direct to relayed", clientA, makeTestIPv4UDPPacket("10.9.0.2", "10.9.0.4", []byte("a to c")), inboundC)
	check("relayed to direct", clientC, makeTestIPv4UDPPacket("10.9.0.4", "10.9.0.3", []byte("c to b")), inboundB)
	check("direct B to relayed", clientB, makeTestIPv4UDPPacket("10.9.0.3", "10.9.0.4", []byte("b to c")), inboundC)
	_ = inboundA
}
