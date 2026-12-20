package tsubasa

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// startTestClient starts a UDP client against server and waits until it is ready.
func startTestClient(t testing.TB, ctx context.Context, server string, cfg Config, viaPSK []byte, keepalive time.Duration, handler ClientHandler) *Client {
	t.Helper()
	cli, err := NewClient(ClientOptions{
		Context:   ctx,
		Logger:    logger.NOP(),
		Dialer:    N.SystemDialer,
		Server:    rc3Socksaddr(t, server),
		Transport: "udp",
		Config:    cfg,
		ViaPSK:    viaPSK,
		Keepalive: keepalive,
		Handler:   handler,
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
	return cli
}
