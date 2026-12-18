package dns

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type prefetchTestTransport struct {
	tag string

	mu    sync.Mutex
	ttl   uint32
	addr  netip.Addr
	count atomic.Int32
}

func (t *prefetchTestTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *prefetchTestTransport) Type() string                                   { return "prefetch-test" }
func (t *prefetchTestTransport) Tag() string                                    { return t.tag }
func (t *prefetchTestTransport) Dependencies() []string                           { return nil }
func (t *prefetchTestTransport) Reset()                                         {}

func (t *prefetchTestTransport) Exchange(_ context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.count.Add(1)
	t.mu.Lock()
	addr := t.addr
	ttl := t.ttl
	t.mu.Unlock()
	return FixedResponse(message.Id, message.Question[0], []netip.Addr{addr}, ttl), nil
}

func (t *prefetchTestTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}

func TestDNSLastTenthPrefetch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := NewClient(ClientOptions{
		Context: ctx,
		Timeout: 2 * time.Second,
		Logger:  logger.NOP(),
	})

	transport := &prefetchTestTransport{
		tag:  "test",
		ttl:  2,
		addr: netip.MustParseAddr("1.1.1.1"),
	}

	req := func() *mDNS.Msg {
		m := new(mDNS.Msg)
		m.SetQuestion("prefetch.example.com.", mDNS.TypeA)
		return m
	}

	// Initial exchange populates cache with TTL=2s.
	resp, err := client.Exchange(ctx, transport, req(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), transport.count.Load())
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, MessageToAddresses(resp))

	// Hit before last 10% (>200ms remaining) must NOT trigger background refresh.
	time.Sleep(100 * time.Millisecond)
	resp, err = client.Exchange(ctx, transport, req(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), transport.count.Load())
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, MessageToAddresses(resp))

	// Update upstream answer, wait until <200ms remains, then hit cache again.
	transport.mu.Lock()
	transport.addr = netip.MustParseAddr("2.2.2.2")
	transport.mu.Unlock()

	time.Sleep(1750 * time.Millisecond)
	// DisableOptimisticCache must suppress prefetch.
	resp, err = client.Exchange(ctx, transport, req(), adapter.DNSQueryOptions{DisableOptimisticCache: true}, nil)
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), transport.count.Load())
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, MessageToAddresses(resp))

	// Concurrent hits in last 10% return stale-free cached entry immediately and trigger 1 deduplicated refresh.
	resp1, err := client.Exchange(ctx, transport, req(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	resp2, err := client.Exchange(ctx, transport, req(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, MessageToAddresses(resp1))
	require.Equal(t, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, MessageToAddresses(resp2))

	require.Eventually(t, func() bool {
		return transport.count.Load() == 2
	}, time.Second, 10*time.Millisecond)

	// Subsequent Lookup via questionCache gets the refreshed address immediately.
	addrs, err := client.Lookup(ctx, transport, "prefetch.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, nil)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("2.2.2.2")}, addrs)
	require.Equal(t, int32(2), transport.count.Load())
}

func TestDNSLastTenthPrefetchLookupAndDisableExpire(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Verify questionCache path triggers prefetch too.
	client := NewClient(ClientOptions{
		Context: ctx,
		Timeout: 2 * time.Second,
		Logger:  logger.NOP(),
	})
	transport := &prefetchTestTransport{
		tag:  "lookup",
		ttl:  2,
		addr: netip.MustParseAddr("3.3.3.3"),
	}
	addrs, err := client.Lookup(ctx, transport, "lookup.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, nil)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("3.3.3.3")}, addrs)
	require.Equal(t, int32(1), transport.count.Load())

	transport.mu.Lock()
	transport.addr = netip.MustParseAddr("4.4.4.4")
	transport.mu.Unlock()

	time.Sleep(1850 * time.Millisecond)
	addrs, err = client.Lookup(ctx, transport, "lookup.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, nil)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("3.3.3.3")}, addrs)
	require.Eventually(t, func() bool {
		return transport.count.Load() == 2
	}, time.Second, 10*time.Millisecond)

	// Verify disableExpire suppresses prefetch.
	noExpClient := NewClient(ClientOptions{
		Context:       ctx,
		Timeout:       2 * time.Second,
		DisableExpire: true,
		Logger:        logger.NOP(),
	})
	noExpTransport := &prefetchTestTransport{
		tag:  "noexp",
		ttl:  1,
		addr: netip.MustParseAddr("5.5.5.5"),
	}
	_, err = noExpClient.Lookup(ctx, noExpTransport, "noexp.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, nil)
	require.NoError(t, err)
	time.Sleep(950 * time.Millisecond)
	_, err = noExpClient.Lookup(ctx, noExpTransport, "noexp.example.com", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}, nil)
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), noExpTransport.count.Load())
}
