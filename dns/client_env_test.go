package dns

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type envTestOutbound struct {
	typ  string
	tag  string
	refs []string
}

func (o *envTestOutbound) Type() string           { return o.typ }
func (o *envTestOutbound) Tag() string            { return o.tag }
func (o *envTestOutbound) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (o *envTestOutbound) Dependencies() []string { return nil }
func (o *envTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}
func (o *envTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}
func (o *envTestOutbound) References() ([]string, []string) { return o.refs, nil }

type envTestGroup struct {
	envTestOutbound
	all      []string
	selected atomic.Pointer[adapter.Outbound]
}

func (g *envTestGroup) All() []string { return g.all }
func (g *envTestGroup) Selected(string) adapter.Outbound {
	if p := g.selected.Load(); p != nil {
		return *p
	}
	return nil
}
func (g *envTestGroup) AttachConnection(io.Closer) func() { return func() {} }
func (g *envTestGroup) setSelected(o adapter.Outbound)    { g.selected.Store(&o) }

type envTestOutboundManager struct {
	outbounds map[string]adapter.Outbound
	def       adapter.Outbound
}

func (m *envTestOutboundManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *envTestOutboundManager) Outbounds() []adapter.Outbound {
	out := make([]adapter.Outbound, 0, len(m.outbounds))
	for _, o := range m.outbounds {
		out = append(out, o)
	}
	return out
}
func (m *envTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.outbounds[tag]
	return o, ok
}
func (m *envTestOutboundManager) Default() adapter.Outbound { return m.def }
func (m *envTestOutboundManager) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}

type envTestTransport struct {
	tag   string
	det   string
	mu    sync.Mutex
	addrs map[string]netip.Addr
	sel   *envTestGroup
	count atomic.Int32
}

func (t *envTestTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *envTestTransport) Type() string                                   { return "env-test" }
func (t *envTestTransport) Tag() string                                    { return t.tag }
func (t *envTestTransport) Dependencies() []string                           { return nil }
func (t *envTestTransport) Reset()                                         {}
func (t *envTestTransport) References() ([]string, []string) {
	if t.det == "" {
		return nil, nil
	}
	return []string{t.det}, nil
}

func (t *envTestTransport) Exchange(_ context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.count.Add(1)
	key := "direct"
	if t.sel != nil {
		if cur := t.sel.Selected(N.NetworkTCP); cur != nil {
			key = cur.Tag()
		}
	}
	t.mu.Lock()
	addr := t.addrs[key]
	t.mu.Unlock()
	return FixedResponse(message.Id, message.Question[0], []netip.Addr{addr}, 60), nil
}

func (t *envTestTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}

func TestDNSSelectorEnvironmentIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitA := &envTestOutbound{typ: "tsubasa-client", tag: "exit-a"}
	exitB := &envTestOutbound{typ: "tsubasa-client", tag: "exit-b"}
	innerGroup := &envTestGroup{
		envTestOutbound: envTestOutbound{typ: "selector", tag: "sub-sel"},
		all:             []string{"exit-a", "exit-b"},
	}
	innerGroup.setSelected(exitA)

	outerGroup := &envTestGroup{
		envTestOutbound: envTestOutbound{typ: "selector", tag: "proxy"},
		all:             []string{"sub-sel"},
	}
	outerGroup.setSelected(innerGroup)

	// Cyclic reference to ensure cycle guard terminates cleanly.
	cyclic := &envTestOutbound{typ: "relay", tag: "cyc-a", refs: []string{"cyc-b"}}
	cyclicB := &envTestOutbound{typ: "relay", tag: "cyc-b", refs: []string{"cyc-a"}}

	outMgr := &envTestOutboundManager{
		outbounds: map[string]adapter.Outbound{
			"proxy":   outerGroup,
			"sub-sel": innerGroup,
			"exit-a":  exitA,
			"exit-b":  exitB,
			"cyc-a":   cyclic,
			"cyc-b":   cyclicB,
		},
		def: outerGroup,
	}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)

	client := NewClient(ClientOptions{
		Context: ctx,
		Timeout: 2 * time.Second,
		Logger:  logger.NOP(),
	})
	client.Start()

	proxyTr := &envTestTransport{
		tag: "remote",
		det: "proxy",
		sel: innerGroup,
		addrs: map[string]netip.Addr{
			"sub-sel": netip.MustParseAddr("10.0.0.1"),
			"exit-a":  netip.MustParseAddr("10.0.0.1"),
			"exit-b":  netip.MustParseAddr("10.0.0.2"),
		},
	}
	directTr := &envTestTransport{
		tag: "local",
		addrs: map[string]netip.Addr{
			"direct": netip.MustParseAddr("192.0.2.1"),
		},
	}
	cyclicTr := &envTestTransport{tag: "cyc", det: "cyc-a"}

	// Direct transport without detour produces zero environment hash.
	require.Equal(t, uint64(0), client.environmentHash(directTr))
	// Cyclic detour chain terminates safely without panicking.
	_ = client.environmentHash(cyclicTr)

	query := func() *mDNS.Msg {
		m := new(mDNS.Msg)
		m.SetQuestion("cdn.example.com.", mDNS.TypeA)
		return m
	}

	// Query under exit-a.
	resp, err := client.Exchange(ctx, proxyTr, query(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), proxyTr.count.Load())

	// Switch nested selector to exit-b -> cache miss (fresh lookup).
	innerGroup.setSelected(exitB)
	resp2, err := client.Exchange(ctx, proxyTr, query(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, int32(2), proxyTr.count.Load())
	require.NotEqual(t, MessageToAddresses(resp), MessageToAddresses(resp2))

	// Switch back to exit-a -> cache hit (no extra upstream call).
	innerGroup.setSelected(exitA)
	_, err = client.Exchange(ctx, proxyTr, query(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, int32(2), proxyTr.count.Load())
}
