package tsubasa

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type failingDialer struct{ N.Dialer }

func (failingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("dial not available in test")
}

// The first trial flow makes the explorer close its paths channel; the
// channel is never made, so closing it panicked the session goroutine.
func TestExploreFirstFlowDoesNotPanic(t *testing.T) {
	cli, _ := pairLinks(t)
	cli.ps.lastData.Store(time.Now().UnixNano())
	c := &Client{
		cfg:    Config{Paths: 2, Transport: "udp"},
		dialer: failingDialer{},
	}
	c.exp.l = cli
	c.exp.ports = make(map[uint8]uint16)
	c.exp.dead = make(map[uint16]bool)
	c.exp.said.Store(&portsSaid{l: cli, ports: []uint16{443, 8443}})

	c.explore(cli, nil)
	if c.exp.next.IsZero() {
		t.Fatal("explore did not reach drawing the first flow")
	}
}
