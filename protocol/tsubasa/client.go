package tsubasa

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*ClientEndpoint)(nil)
	_ adapter.FlowOutbound                = (*ClientEndpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*ClientEndpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*ClientEndpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*ClientEndpoint)(nil)
	_ tsubasa.ClientHandler               = (*ClientEndpoint)(nil)
)

type ClientEndpoint struct {
	endpointBase
	ctx            context.Context
	dnsRouter      adapter.DNSRouter
	client         *tsubasa.Client
	deviceOptions  *device.Options
	device         device.Device
	localAddresses []netip.Prefix
	servers        []M.Socksaddr
	outboundDialer N.Dialer
	hasDetour      bool
	tunName        string
	wireLoopWarn   atomic.Value
	streamsTCP     bool
	streamsUDP     bool
	onDemand       bool
	deviceStarted  atomic.Bool
}

func NewClientEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaClientEndpointOptions) (adapter.Endpoint, error) {
	if options.Link != "" {
		link, err := ParseLink(options.Link)
		if err != nil {
			return nil, E.Cause(err, "tsubasa-client: link")
		}
		applyTsubasaLink(&options, link)
	}
	psk, err := resolvePSK(options.Password, options.PSK)
	if err != nil {
		return nil, E.Cause(err, "tsubasa-client")
	}
	if psk == nil {
		return nil, E.New("tsubasa-client: missing password or psk")
	}
	serverAddr := options.ServerOptions.Build()
	var servers []M.Socksaddr
	seenServers := make(map[string]struct{})
	addServer := func(addr M.Socksaddr) {
		key := addr.String()
		if _, exists := seenServers[key]; exists {
			return
		}
		seenServers[key] = struct{}{}
		servers = append(servers, addr)
	}
	if options.ServerOptions.Server != "" || options.ServerOptions.ServerPort != 0 {
		if !serverAddr.IsValid() {
			return nil, E.New("tsubasa-client: invalid server address")
		}
		addServer(serverAddr)
	}
	for i, sOpt := range options.Servers {
		addr := sOpt.Build()
		if !addr.IsValid() {
			return nil, E.New("tsubasa-client: invalid servers[", i, "] address")
		}
		addServer(addr)
	}
	if len(servers) == 0 {
		return nil, E.New("tsubasa-client: missing server address")
	}
	primaryServer := servers[0]
	tlsServerName := options.Server
	if tlsServerName == "" && primaryServer.IsDomain() {
		tlsServerName = primaryServer.Fqdn
	}
	localAddresses := []netip.Prefix(options.Address)
	if len(localAddresses) == 0 {
		localAddresses = []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")}
	}
	if err := validateTunnelPrefixes("tsubasa-client", localAddresses); err != nil {
		return nil, err
	}
	transportMode := options.Transport
	if transportMode == "" {
		transportMode = "udp"
	}

	viaPSK, err := resolveViaPSK(options.Via, options.ViaPSK)
	if err != nil {
		return nil, E.Cause(err, "tsubasa-client")
	}
	if options.MTU == 0 {
		options.MTU = defaultClientMTU(viaPSK != nil, options.WireMTU)
	}
	cfg, streamsTCP, streamsUDP, err := buildBaseConfig("client", options.TsubasaEndpointOptions, logger)
	if err != nil {
		return nil, err
	}
	if err = validateClientTransport(transportMode, cfg.Look, viaPSK != nil); err != nil {
		return nil, E.Cause(err, "tsubasa-client")
	}
	if cfg.Look != "" {
		if options.TLS != nil && options.TLS.Enabled {
			return nil, E.New("tsubasa-client: tls wraps the stream in a TLS of its own; with a look, the name to ask for goes in look_name alone")
		}
		if options.LookName == "" {
			return nil, fmt.Errorf("look = %q needs look_name, the server name to ask for", cfg.Look)
		}
		if err = ValidateSNI(options.LookName); err != nil {
			return nil, E.Cause(err, "tsubasa-client: look_name")
		}
	} else if options.LookName != "" {
		return nil, E.New("tsubasa-client: a look's name or target without the look")
	}
	if options.Hop < 0 {
		return nil, E.New("tsubasa-client: hop must not be negative")
	}
	var serverPortRange tsubasa.PortRange
	if options.ServerPortRange != "" {
		serverPortRange, err = tsubasa.ParsePortRange(options.ServerPortRange)
		if err != nil {
			return nil, E.Cause(err, "tsubasa-client: server_port_range")
		}
	}
	cfg.PSK = psk
	cfg.Paths = options.Paths
	cfg.Failover = time.Duration(options.Failover)
	cfg.Autotune = time.Duration(options.Autotune)
	cfg.LookName = options.LookName
	cfg.Hop = time.Duration(options.Hop)
	cfg.ServerPortRange = serverPortRange
	cfg.Transport = clientConfigTransport(transportMode)
	remoteIsDomain := options.ServerIsDomain() || slices.ContainsFunc(servers, func(s M.Socksaddr) bool { return s.IsDomain() })
	obfsPrefix := ""
	if options.Obfs != nil {
		obfsPrefix = options.Obfs.Prefix
	}
	for _, serverAddr := range servers {
		if w := tsubasa.ObfsWarning(cfg.Obfs || cfg.Look != "", serverAddr.String()); w != "" {
			logger.Warn(w)
		}
		if w := tsubasa.FakeTCPWarning(cfg.Transport, cfg.Obfs, obfsPrefix, cfg.Look, serverAddr.String()); w != "" {
			logger.Warn(w)
		}
	}

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteIsDomain,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}

	var tlsConfig tls.Config
	if options.TLS != nil && options.TLS.Enabled {
		tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:       ctx,
			Logger:        logger,
			ServerAddress: tlsServerName,
			Options:       *options.TLS,
		})
		if err != nil {
			return nil, err
		}
	}

	calibrate := options.Window == ""
	if options.Calibrate != nil {
		calibrate = *options.Calibrate
	}
	discoverMTU := true
	if options.DiscoverMTU != nil {
		discoverMTU = *options.DiscoverMTU
	}

	ce := &ClientEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeTsubasaClient, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:            ctx,
		dnsRouter:      service.FromContext[adapter.DNSRouter](ctx),
		localAddresses: localAddresses,
		servers:        servers,
		outboundDialer: outboundDialer,
		hasDetour:      options.Detour != "",
		tunName:        options.Name,
		streamsTCP:     streamsTCP,
		streamsUDP:     streamsUDP,
		onDemand:       options.OnDemand,
	}
	ce.deviceOptions = newDeviceOptions(ctx, logger, ce, options.TsubasaEndpointOptions, time.Duration(options.UDPTimeout), localAddresses)
	ce.client, err = tsubasa.NewClient(tsubasa.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		Dialer:         outboundDialer,
		Server:         primaryServer,
		Servers:        servers,
		TLSConfig:      tlsConfig,
		Transport:      transportMode,
		ViaPSK:         viaPSK,
		Config:         cfg,
		Calibrate:      calibrate,
		DiscoverMTU:    discoverMTU,
		Keepalive:      time.Duration(options.Keepalive),
		ReportInterval: time.Duration(options.ReportInterval),
		Handler:        ce,
	})
	if err != nil {
		return nil, err
	}
	return ce, nil
}

func (c *ClientEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		c.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(c.ctx)
		tunnelDevice, err := device.New(*c.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(c.writePacketBuffers)
		c.device = tunnelDevice
		c.deviceOptions = nil
		scope.Add(c.client.Close)
	case adapter.StartStateStart:
		if err := c.device.Start(); err != nil {
			return E.Cause(err, "start device")
		}
		c.deviceStarted.Store(true)
	case adapter.StartStatePostStart:
		if c.onDemand {
			c.client.Suspend()
		}
		c.client.Start()
	case adapter.StartStateStarted:
		if !c.hasDetour {
			prefixes := append([]netip.Prefix(nil), c.localAddresses...)
			if v4, v6 := c.device.PortAddresses(); v4.IsValid() || v6.IsValid() {
				if v4.IsValid() {
					prefixes = append(prefixes, netip.PrefixFrom(v4, 32))
				}
				if v6.IsValid() {
					prefixes = append(prefixes, netip.PrefixFrom(v6, 128))
				}
			}
			var warnMsg string
			for _, srv := range c.servers {
				if werr := checkWireOutside(c.ctx, c.outboundDialer, srv, prefixes, c.tunName); werr != nil {
					c.logger.Warn("tsubasa-client: ", werr)
					warnMsg = werr.Error()
					break
				}
			}
			c.wireLoopWarn.Store(warnMsg)
		}
	}
	return nil
}

func (c *ClientEndpoint) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	if !c.deviceStarted.Load() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	err := c.device.WriteInboundBuffers(packetBuffers)
	buf.ReleaseMulti(packetBuffers)
	return err
}

func (c *ClientEndpoint) FrontHeadroom() int {
	return c.device.FrontHeadroom()
}

func (c *ClientEndpoint) InterfaceUpdated(_ context.Context) {
	c.client.RestartSession()
}

func (c *ClientEndpoint) OnDemand() bool {
	return c.onDemand
}

func (c *ClientEndpoint) SetKeepIdleConnections(keep bool) {
	if keep {
		c.client.Resume()
	} else {
		c.client.Drain()
	}
}

func (c *ClientEndpoint) waitReady(ctx context.Context) error {
	if !c.onDemand {
		if !c.client.Ready() {
			return E.New("endpoint is not ready yet")
		}
		return nil
	}
	c.client.Resume()
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	return c.client.WaitReady(waitCtx)
}

// onTunnelNetwork reports whether address belongs to the adapter's own tunnel
// network. What is for that network goes as packets, so the tunnel keeps the
// original addresses visible to the server.
func (c *ClientEndpoint) onTunnelNetwork(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	for _, prefix := range c.localAddresses {
		if !prefix.IsValid() || prefix.Addr().Is4() != address.Is4() {
			continue
		}
		if prefix.Masked().Contains(address) {
			return true
		}
	}
	return false
}

// streamsAvailableFor says whether a new connection to destination goes as
// streams. Destinations in the adapter's own network go as packets instead.
func (c *ClientEndpoint) streamsAvailableFor(network string, destination netip.Addr) bool {
	if c.onTunnelNetwork(destination) {
		return false
	}
	switch network {
	case N.NetworkTCP:
		return c.streamsTCP && c.client.StreamsAvailable()
	case N.NetworkUDP:
		return c.streamsUDP && c.client.DatagramsAvailable()
	}
	return false
}

// datagramDispatch reports whether a new UDP connection dispatches each
// target by itself: targets outside the tunnel network may use datagram
// streams, while targets in the tunnel network or of another family fall
// back to device packet connections. A domain first target is dispatched
// only when datagram streams are available, as it cannot be classified
// before it is resolved.
func (c *ClientEndpoint) datagramDispatch(destination M.Socksaddr) bool {
	if !c.streamsUDP {
		return false
	}
	if destination.IsIP() {
		return true
	}
	return c.client.DatagramsAvailable()
}

func (c *ClientEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if c.streamsAvailableFor(network, destination) {
		return adapter.PreMatchContinue
	}
	return adapter.PreMatchFlow
}

func (c *ClientEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return c.device.PortAddresses()
}

func (c *ClientEndpoint) PortMTU() uint32 {
	return c.device.PortMTU()
}

func (c *ClientEndpoint) UpstreamPort() any {
	return c.device
}

func (c *ClientEndpoint) AttachReturn(returnPath tun.Return) error {
	return c.device.AttachReturn(returnPath)
}

func (c *ClientEndpoint) DetachReturn(returnPath tun.Return) error {
	return c.device.DetachReturn(returnPath)
}

func (c *ClientEndpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return c.judgeFlow(c.ctx, "", c.localAddresses, network, source, destination, firstPacket)
}

func (c *ClientEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	c.newDNSPacket(log.ContextWithNewID(c.ctx), "", payload, source, destination, writer)
}

func (c *ClientEndpoint) WritePackets(packets [][]byte) error {
	if c.onDemand {
		c.client.Resume()
	}
	if !c.client.Ready() {
		return E.New("endpoint is not ready yet")
	}
	return c.client.WritePacketBuffers(common.Map(packets, func(packet []byte) *buf.Buffer {
		packetBuffer := buf.NewSize(len(packet))
		common.Must1(packetBuffer.Write(packet))
		return packetBuffer
	}))
}

func (c *ClientEndpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if c.onDemand {
		c.client.Resume()
	}
	return c.client.WritePacketBuffers(packetBuffers)
}

func (c *ClientEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	c.newConnection(ctx, "", c.localAddresses, conn, source, destination, nil, nil, onClose)
}

func (c *ClientEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	c.newPacketConnection(ctx, "", c.localAddresses, conn, source, destination, nil, nil, onClose)
}

func (c *ClientEndpoint) Status() tsubasa.ClientStatus {
	return c.client.Status()
}

func (c *ClientEndpoint) ProxyStatus() any {
	return c.client.Status().Summary()
}

func (c *ClientEndpoint) ProxyDiag(includeDump bool) any {
	out := map[string]any{
		"loss": c.client.Diag(),
	}
	if score, verdict, ok := c.client.ScoreSummary(); ok {
		out["score"] = score
		out["verdict"] = verdict
	}
	if warn, _ := c.wireLoopWarn.Load().(string); warn != "" {
		out["wire_loop_warning"] = warn
	}
	if includeDump {
		if dump := c.client.StreamDump(); dump != "" {
			out["stream_dump"] = dump
		}
	}
	return out
}

func (c *ClientEndpoint) Probe(ctx context.Context) (time.Duration, error) {
	return c.client.Probe(ctx)
}

func (c *ClientEndpoint) RetryUDP() {
	c.client.RetryUDP()
}

func (c *ClientEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		c.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := c.waitReady(ctx); err != nil {
		return nil, err
	}
	if c.streamsAvailableFor(network, destination.Addr) {
		switch network {
		case N.NetworkTCP:
			return c.client.OpenStream(destination.String())
		case N.NetworkUDP:
			stream, err := c.client.OpenUDP(destination.String())
			if err != nil {
				return nil, err
			}
			return newDatagramConn(stream, destination), nil
		}
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := c.dnsRouter.Lookup(ctx, destination.Fqdn, tunnelDNSQueryOptions(c.localAddresses))
		if lookupErr != nil {
			return nil, lookupErr
		}
		return N.DialSerial(ctx, c.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	if !supportsAddressFamily(c.localAddresses, destination.Addr) {
		return nil, E.New("tsubasa: destination address family not configured on tunnel: ", destination)
	}
	return c.device.DialContext(ctx, network, destination)
}

func (c *ClientEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	c.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := c.waitReady(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	if c.datagramDispatch(destination) {
		pc := c.newClientDatagramPacketConn(ctx)
		if destination.IsIP() {
			return pc, destination.Addr, nil
		}
		return pc, netip.Addr{}, nil
	}
	if destination.IsDomain() {
		destinationAddresses, lookupErr := c.dnsRouter.Lookup(ctx, destination.Fqdn, tunnelDNSQueryOptions(c.localAddresses))
		if lookupErr != nil {
			return nil, netip.Addr{}, lookupErr
		}
		packetConn, destinationAddress, listenErr := N.ListenSerial(ctx, c.device, destination, destinationAddresses)
		if listenErr != nil {
			return nil, netip.Addr{}, listenErr
		}
		return iponly.NewPacketConn(c.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := c.listenDevicePacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return packetConn, destination.Addr, nil
	}
	return packetConn, netip.Addr{}, nil
}

func (c *ClientEndpoint) listenDevicePacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.Addr.IsValid() && !supportsAddressFamily(c.localAddresses, destination.Addr) {
		return nil, E.New("tsubasa: destination address family not configured on tunnel: ", destination)
	}
	packetConn, err := c.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return iponly.NewPacketConn(c.logger, packetConn), nil
}

func (c *ClientEndpoint) newClientDatagramPacketConn(ctx context.Context) *datagramPacketConn {
	packetConn := newDatagramPacketConn(func(address string) (*rstream.Stream, error) {
		return c.client.OpenUDP(address)
	})
	packetConn.useStream = func(address netip.Addr) bool {
		return c.streamsAvailableFor(N.NetworkUDP, address)
	}
	packetConn.openPacket = func(destination M.Socksaddr) (net.PacketConn, error) {
		return c.listenDevicePacket(ctx, destination)
	}
	return packetConn
}

func (c *ClientEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := c.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func isLoopbackServer(server M.Socksaddr) bool {
	if server.Addr.IsValid() {
		return server.Addr.Unmap().IsLoopback()
	}
	return strings.EqualFold(server.Fqdn, "localhost")
}

func (c *ClientEndpoint) PreferredDomain(_ *adapter.InboundContext, _ string) bool {
	return false
}

func (c *ClientEndpoint) PreferredAddress(_ *adapter.InboundContext, address netip.Addr) bool {
	if !c.deviceStarted.Load() || !c.client.Ready() {
		return false
	}
	return slices.ContainsFunc(c.localAddresses, func(prefix netip.Prefix) bool {
		return prefix.Contains(address) && address != prefix.Addr()
	})
}
