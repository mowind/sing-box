package route

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

type routeTestRule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r *routeTestRule) Match(*adapter.InboundContext) bool { return true }
func (r *routeTestRule) Action() adapter.RuleAction         { return r.action }
func (r *routeTestRule) String() string                     { return "route-test-rule" }

type routeTestOutbound struct {
	adapter.Outbound
	tag      string
	networks []string
}

func (o *routeTestOutbound) Tag() string       { return o.tag }
func (o *routeTestOutbound) Network() []string { return o.networks }

type routeTestOutboundManager struct {
	adapter.OutboundManager
	outbound adapter.Outbound
}

func (m *routeTestOutboundManager) Default() adapter.Outbound { return m.outbound }
func (m *routeTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == m.outbound.Tag() {
		return m.outbound, true
	}
	return nil, false
}

type routeTestDNSRouter struct {
	adapter.DNSRouter
	addresses map[string][]netip.Addr
}

func (r *routeTestDNSRouter) Lookup(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses[domain], nil
}
func (r *routeTestDNSRouter) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }
func (r *routeTestDNSRouter) LookupECHPublicName(string) string              { return "" }

type routeTestDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (routeTestDNSTransportManager) FakeIP() adapter.FakeIPTransport { return nil }

type routeTestConnectionManager struct {
	adapter.ConnectionManager
	mu       sync.Mutex
	uploaded []adapter.InboundContext
}

func (m *routeTestConnectionManager) record(metadata adapter.InboundContext) {
	m.mu.Lock()
	m.uploaded = append(m.uploaded, metadata)
	m.mu.Unlock()
}

func (m *routeTestConnectionManager) recorded() []adapter.InboundContext {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]adapter.InboundContext(nil), m.uploaded...)
}

func (m *routeTestConnectionManager) NewConnection(_ context.Context, _ N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	m.record(metadata)
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func (m *routeTestConnectionManager) NewPacketConnection(_ context.Context, _ N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	m.record(metadata)
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func newDestinationCheckRouter(connections *routeTestConnectionManager, dnsRouter *routeTestDNSRouter, rules ...adapter.Rule) *Router {
	return &Router{
		ctx:          context.Background(),
		logger:       log.NewNOPFactory().Logger(),
		outbound:     &routeTestOutboundManager{outbound: &routeTestOutbound{tag: "direct", networks: []string{N.NetworkTCP, N.NetworkUDP}}},
		dns:          dnsRouter,
		dnsTransport: routeTestDNSTransportManager{},
		connection:   connections,
		rules:        rules,
	}
}

func testDestinationCheckMetadata(check func(context.Context, *adapter.InboundContext) error) adapter.InboundContext {
	return adapter.InboundContext{
		Inbound:              "tsubasa-inbound",
		InboundType:          "tsubasa",
		Source:               M.SocksaddrFrom(netip.MustParseAddr("10.9.0.2"), 12345),
		Destination:          M.Socksaddr{Fqdn: "target.example", Port: 80},
		DestinationAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		DestinationCheck:     check,
	}
}

func TestRouteDestinationCheckSeesResolvedAddress(t *testing.T) {
	for _, packet := range []bool{false, true} {
		name := "tcp"
		if packet {
			name = "udp"
		}
		t.Run(name, func(t *testing.T) {
			connections := &routeTestConnectionManager{}
			dnsRouter := &routeTestDNSRouter{addresses: map[string][]netip.Addr{
				"target.example": {netip.MustParseAddr("10.9.0.2")},
			}}
			router := newDestinationCheckRouter(connections, dnsRouter,
				&routeTestRule{action: &R.RuleActionResolve{}},
				&routeTestRule{action: &R.RuleActionRoute{Outbound: "direct"}},
			)
			checkErr := errors.New("destination refused")
			checkCalls := 0
			var checked adapter.InboundContext
			metadata := testDestinationCheckMetadata(func(_ context.Context, current *adapter.InboundContext) error {
				checkCalls++
				checked = *current
				return checkErr
			})
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			var err error
			if packet {
				err = router.routePacketConnection(context.Background(), bufio.NewUnbindPacketConn(serverConn), metadata, nil)
			} else {
				err = router.routeConnection(context.Background(), serverConn, metadata, nil)
			}
			require.ErrorIs(t, err, checkErr)
			require.Equal(t, 1, checkCalls)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("10.9.0.2")}, checked.DestinationAddresses)
			require.Empty(t, connections.recorded())
		})
	}
}

func TestRouteDestinationCheckSeesOverriddenAddress(t *testing.T) {
	for _, packet := range []bool{false, true} {
		name := "tcp"
		if packet {
			name = "udp"
		}
		t.Run(name, func(t *testing.T) {
			connections := &routeTestConnectionManager{}
			dnsRouter := &routeTestDNSRouter{}
			router := newDestinationCheckRouter(connections, dnsRouter,
				&routeTestRule{action: &R.RuleActionRoute{
					Outbound: "direct",
					RuleActionRouteOptions: R.RuleActionRouteOptions{
						OverrideAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
					},
				}},
			)
			checkCalls := 0
			var checked adapter.InboundContext
			metadata := testDestinationCheckMetadata(func(_ context.Context, current *adapter.InboundContext) error {
				checkCalls++
				checked = *current
				return nil
			})
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			var err error
			if packet {
				err = router.routePacketConnection(context.Background(), bufio.NewUnbindPacketConn(serverConn), metadata, nil)
			} else {
				err = router.routeConnection(context.Background(), serverConn, metadata, nil)
			}
			require.NoError(t, err)
			require.Equal(t, 1, checkCalls)
			require.Equal(t, netip.MustParseAddr("127.0.0.1"), checked.Destination.Addr)
			require.Empty(t, checked.DestinationAddresses)
			recorded := connections.recorded()
			require.Len(t, recorded, 1)
			require.Equal(t, netip.MustParseAddr("127.0.0.1"), recorded[0].Destination.Addr)
			require.Empty(t, recorded[0].DestinationAddresses)
		})
	}
}
