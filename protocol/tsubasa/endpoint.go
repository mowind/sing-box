package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TsubasaClientEndpointOptions](registry, C.TypeTsubasaClient, NewClientEndpoint)
	endpoint.Register[option.TsubasaServerEndpointOptions](registry, C.TypeTsubasaServer, NewServerEndpoint)
}

type endpointBase struct {
	endpoint.Adapter
	router  adapter.Router
	logger  log.ContextLogger
	system  bool
	network adapter.NetworkManager
}

func newDeviceOptions(ctx context.Context, logger log.ContextLogger, handler tun.Handler, options option.TsubasaEndpointOptions, udpTimeout time.Duration, address []netip.Prefix) *device.Options {
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	return &device.Options{
		Context:             ctx,
		Logger:              logger,
		System:              options.System,
		Handler:             handler,
		UDPTimeout:          udpTimeout,
		ICMPTimeout:         C.ICMPTimeout,
		UDPMapping:          tun.NATMapping(options.UDPMapping),
		UDPFiltering:        tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:           options.UDPNATMax,
		InterfaceFinder:     service.FromContext[adapter.NetworkManager](ctx).InterfaceFinder(),
		Name:                options.Name,
		NamePrefix:          "tsubasa",
		MTU:                 options.MTU,
		PacketFrontHeadroom: 0,
		Configuration: device.Configuration{
			MTU:     options.MTU,
			Address: address,
		},
	}
}

func buildBaseConfig(role string, opts option.TsubasaEndpointOptions, logger log.ContextLogger) (tsubasa.Config, bool, bool, error) {
	rolePrefix := "tsubasa-" + role + ": "
	win, err := tsubasa.ParseWindow(opts.Window)
	if err != nil {
		return tsubasa.Config{}, false, false, err
	}
	policy, err := tsubasa.ParsePolicy(opts.Policy)
	if err != nil {
		return tsubasa.Config{}, false, false, err
	}
	wireMTU := opts.WireMTU
	if wireMTU == 0 {
		wireMTU = tsubasa.DefaultWireMTU
	}

	var obfs bool
	var obfsMode tsubasa.ObfsMode
	if opts.Obfs != nil && opts.Obfs.Enabled {
		obfs = true
		obfsMode, err = tsubasa.ParseObfsMode(opts.Obfs.Prefix)
		if err != nil {
			return tsubasa.Config{}, false, false, err
		}
	}
	look := normalizeLook(opts.Look)
	switch look {
	case "":
	case "quic", "tls":
		if obfs {
			return tsubasa.Config{}, false, false, E.New(rolePrefix, "the ", lookTitle(look), " look takes the obfuscation's place; set one of them")
		}
	default:
		return tsubasa.Config{}, false, false, fmt.Errorf("%sinvalid look %q", rolePrefix, opts.Look)
	}
	maxRate, err := tsubasa.ParseRate(opts.MaxRate)
	if err != nil {
		return tsubasa.Config{}, false, false, fmt.Errorf("%smax_rate: %w", rolePrefix, err)
	}
	connWindow, err := parseConnWindow(opts.ConnWindow)
	if err != nil {
		return tsubasa.Config{}, false, false, fmt.Errorf("%sconn_window: %w", rolePrefix, err)
	}
	if connWindow == 0 {
		connWindow = defaultConnWindow()
	}

	var fecCfg tsubasa.FECConfig
	if opts.FEC != nil && opts.FEC.Enabled {
		fecCfg = tsubasa.FECConfig{
			Enabled:        true,
			MaxGen:         opts.FEC.MaxGen,
			FlushInterval:  time.Duration(opts.FEC.FlushInterval),
			MinRedundancy:  opts.FEC.MinRedundancy,
			MaxRedundancy:  opts.FEC.MaxRedundancy,
			AdaptInterval:  time.Duration(opts.FEC.AdaptInterval),
			ResidualTarget: opts.FEC.ResidualTarget,
			HARQ:           opts.FEC.HARQ == nil || *opts.FEC.HARQ,
		}
	}

	reorder := true
	var reorderDepth int
	var reorderHold time.Duration
	if opts.Reorder != nil {
		if opts.Reorder.Enabled != nil {
			reorder = *opts.Reorder.Enabled
		}
		reorderDepth = opts.Reorder.Depth
		reorderHold = time.Duration(opts.Reorder.Hold)
	}
	if reorderDepth < 0 || reorderDepth > 1<<16 {
		return tsubasa.Config{}, false, false, fmt.Errorf("%sreorder depth %d out of range 0..65536", rolePrefix, reorderDepth)
	}

	streamsTCP := true
	var streamsUDP, noTailRepair bool
	if opts.Streams != nil {
		if opts.Streams.TCP != nil {
			streamsTCP = *opts.Streams.TCP
		}
		streamsUDP = opts.Streams.UDP
		noTailRepair = opts.Streams.NoTailRepair
	}

	var ccEnabled bool
	var ccDelta float64
	if opts.CC != nil && opts.CC.Enabled {
		ccEnabled = true
		ccDelta = opts.CC.Delta
	}

	cfg := tsubasa.Config{
		Win:          win,
		MaxWire:      wireMTU,
		Policy:       policy,
		FEC:          fecCfg,
		Obfs:         obfs,
		ObfsMode:     obfsMode,
		Look:         look,
		MaxRate:      maxRate,
		Reorder:      reorder,
		ReorderDepth: reorderDepth,
		ReorderHold:  reorderHold,
		CC:           ccEnabled,
		CCDelta:      ccDelta,
		DisablePQ:    opts.DisablePQ,
		Streams:      streamsTCP || streamsUDP,
		Datagrams:    streamsUDP,
		NoTailRepair: noTailRepair,
		ConnWindow:   connWindow,
		// A process told how much memory to keep within holds less of what its
		// streams have not sent, as yamabiko does (see sendBufferFor there).
		StreamSendBuffer: defaultStreamSendBuffer(),
		Logger:           logger,
	}
	return cfg, streamsTCP, streamsUDP, nil
}

func normalizeLook(look string) string {
	look = strings.ToLower(strings.TrimSpace(look))
	if look == "none" {
		return ""
	}
	return look
}

func lookForTransport(transport string) string {
	switch transport {
	case "udp", "auto", "faketcp-auto":
		return "quic"
	case "tcp", "faketcp":
		return "tls"
	default:
		return ""
	}
}

func validateLookTransport(look, transport string) error {
	want := lookForTransport(transport)
	if look == want {
		return nil
	}
	if want == "" {
		return fmt.Errorf("look = %q: transport = %q has no look", look, transport)
	}
	return fmt.Errorf("look = %q is not the look of transport = %q, which is %q", look, transport, want)
}

// validateClientTransport checks the transport, look, and relay combination
// shared by link parsing, endpoint creation, and generated configurations.
// hasVia is true when the client has a relay chain (via or via_psk).
func validateClientTransport(transport, look string, hasVia bool) error {
	switch transport {
	case "", "udp":
		transport = "udp"
	case "tcp", "auto", "faketcp", "faketcp-auto":
	default:
		return fmt.Errorf("bad transport %q", transport)
	}
	if hasVia && transport == "tcp" {
		return fmt.Errorf("via is a chain of relays, which carries datagrams: not over transport=tcp")
	}
	look = normalizeLook(look)
	if look == "" {
		return nil
	}
	return validateLookTransport(look, transport)
}

// ValidateClientTransport checks the transport, look, and relay combination
// for a client endpoint. via is non-empty when a relay chain is configured.
func ValidateClientTransport(transport, look, via string) error {
	return validateClientTransport(transport, look, via != "")
}

func clientConfigTransport(transportMode string) string {
	switch transportMode {
	case "faketcp":
		return "faketcp"
	case "faketcp-auto":
		return "auto"
	default:
		return "udp"
	}
}

func serverConfigTransport(serveUDP, serveFakeTCP bool) string {
	if serveUDP && serveFakeTCP {
		return "auto"
	}
	if serveFakeTCP {
		return "faketcp"
	}
	return "udp"
}

func lookTitle(look string) string {
	if look == "quic" {
		return "QUIC"
	}
	return "TLS"
}

func resolvePSK(password, rawPSK string) ([]byte, error) {
	if password != "" && rawPSK != "" {
		return nil, E.New("password and psk are mutually exclusive")
	}
	if rawPSK != "" {
		return tsubasa.ParsePSK(rawPSK)
	}
	if password != "" {
		return tsubasa.DerivePSKCached(password), nil
	}
	return nil, nil
}

func resolveViaPSK(via, rawPSK string) ([]byte, error) {
	if via != "" && rawPSK != "" {
		return nil, E.New("via and via_psk are mutually exclusive")
	}
	if rawPSK != "" {
		return tsubasa.ParsePSK(rawPSK)
	}
	if via != "" {
		return tsubasa.DerivePSKCached(via), nil
	}
	return nil, nil
}

func resolveCarryPSK(password, rawPSK string) ([]byte, error) {
	if password != "" && rawPSK != "" {
		return nil, E.New("carry_password and carry_psk are mutually exclusive")
	}
	if rawPSK != "" {
		return tsubasa.ParsePSK(rawPSK)
	}
	if password != "" {
		return tsubasa.DerivePSKCached(password), nil
	}
	return nil, nil
}

func defaultClientMTU(carried bool, wireMTU int) uint32 {
	if !carried {
		return tsubasa.DefaultMTU
	}
	if wireMTU == 0 {
		wireMTU = tsubasa.DefaultWireMTU
	}
	_, mtu := tsubasa.CarriedSizes(wireMTU)
	return uint32(mtu)
}

func resolveServerListen(options option.TsubasaServerEndpointOptions, serveFakeTCP bool) (listenHost, listenPortRange, fakeTCPHost string, fakeTCPAddr netip.AddrPort, err error) {
	listenHost = options.Listen.Build(netip.AddrFrom4([4]byte{127, 0, 0, 1})).String()
	listenPortRange = options.ListenPortRange
	if listenPortRange != "" {
		if options.ListenPort != 0 {
			return "", "", "", netip.AddrPort{}, E.New("tsubasa-server: listen_port_range and listen_port are mutually exclusive")
		}
		if err = validateListenAddr(net.JoinHostPort(listenHost, listenPortRange)); err != nil {
			return "", "", "", netip.AddrPort{}, E.Cause(err, "tsubasa-server: listen_port_range")
		}
	}
	if serveFakeTCP {
		listenIP := netip.IPv4Unspecified()
		if options.Listen != nil {
			listenIP = netip.Addr(*options.Listen).Unmap()
			if listenIP == netip.IPv6Unspecified() {
				listenIP = netip.IPv4Unspecified()
			}
		}
		if !listenIP.Is4() {
			return "", "", "", netip.AddrPort{}, E.New("tsubasa-server: faketcp transport requires an IPv4 listen address, got ", listenIP)
		}
		if options.ListenPort == 0 && listenPortRange == "" {
			return "", "", "", netip.AddrPort{}, E.New("tsubasa-server: faketcp transport requires a non-zero listen_port")
		}
		fakeTCPHost = listenIP.String()
		if listenPortRange != "" {
			if err = validateListenAddr(net.JoinHostPort(fakeTCPHost, listenPortRange)); err != nil {
				return "", "", "", netip.AddrPort{}, E.Cause(err, "tsubasa-server: listen_port_range")
			}
		} else {
			fakeTCPAddr = netip.AddrPortFrom(listenIP, options.ListenPort)
		}
	}
	return listenHost, listenPortRange, fakeTCPHost, fakeTCPAddr, nil
}

func (e *endpointBase) newConnection(ctx context.Context, user string, localAddresses []netip.Prefix, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, destinationAddresses []netip.Addr, destinationCheck func(context.Context, *adapter.InboundContext) error, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.User = user
	metadata.Source = source
	if isLocalAddress(localAddresses, destination.Addr) {
		metadata.OriginDestination = destination
		destination.Addr = loopbackAddressFor(destination.Addr)
	}
	metadata.Destination = destination
	// Resolved addresses checked by the stream guard keep outbound dialers from
	// resolving the domain again to an address the guard has not seen.
	metadata.DestinationAddresses = destinationAddresses
	metadata.DestinationCheck = destinationCheck
	e.logger.InfoContext(ctx, "inbound connection from ", source)
	e.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	e.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (e *endpointBase) newPacketConnection(ctx context.Context, user string, localAddresses []netip.Prefix, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, destinationAddresses []netip.Addr, destinationCheck func(context.Context, *adapter.InboundContext) error, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.User = user
	metadata.Source = source
	if isLocalAddress(localAddresses, destination.Addr) {
		metadata.OriginDestination = destination
		destination.Addr = loopbackAddressFor(destination.Addr)
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, destination)
	}
	metadata.Destination = destination
	// Resolved addresses checked by the stream guard keep outbound dialers from
	// resolving the domain again to an address the guard has not seen.
	metadata.DestinationAddresses = destinationAddresses
	metadata.DestinationCheck = destinationCheck
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (e *endpointBase) newDNSPacket(ctx context.Context, user string, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.User = user
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	e.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	e.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (e *endpointBase) judgeFlow(ctx context.Context, user string, localAddresses []netip.Prefix, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if isLocalAddress(localAddresses, destination.Addr()) {
		if e.system {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		return adapter.JudgeHostFlow(ctx, e.network, e.logger, network, source, destination)
	}
	return adapter.JudgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type(), User: user}, network, source, destination, firstPacket)
}

func isLocalAddress(localAddresses []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(localAddresses, func(localPrefix netip.Prefix) bool {
		return address == localPrefix.Addr()
	})
}

func loopbackAddressFor(address netip.Addr) netip.Addr {
	if address.Is4() {
		return netip.AddrFrom4([4]uint8{127, 0, 0, 1})
	}
	return netip.IPv6Loopback()
}

func tunnelDNSQueryOptions(localAddresses []netip.Prefix) adapter.DNSQueryOptions {
	var has4, has6 bool
	for _, p := range localAddresses {
		if p.Addr().Is4() {
			has4 = true
		} else if p.Addr().Is6() {
			has6 = true
		}
	}
	switch {
	case has4 && !has6:
		return adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
	case has6 && !has4:
		return adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only}
	default:
		return adapter.DNSQueryOptions{}
	}
}

func supportsAddressFamily(localAddresses []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range localAddresses {
		if p.Addr().Is4() == addr.Is4() {
			return true
		}
	}
	return false
}

type datagramConn struct {
	stream *rstream.Stream
	remote M.Socksaddr
	mu     sync.Mutex
	buf    []byte
}

func newDatagramConn(stream *rstream.Stream, remote M.Socksaddr) *datagramConn {
	return &datagramConn{stream: stream, remote: remote}
}

func (c *datagramConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	dgram, err := c.stream.ReadDatagram()
	if err != nil {
		return 0, err
	}
	n := copy(p, dgram)
	if n < len(dgram) {
		c.mu.Lock()
		c.buf = append(c.buf[:0], dgram[n:]...)
		c.mu.Unlock()
	}
	return n, nil
}

func (c *datagramConn) Write(p []byte) (int, error) {
	if err := c.stream.SendDatagram(p); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
		return 0, err
	}
	return len(p), nil
}

func (c *datagramConn) Close() error                       { return c.stream.Close() }
func (c *datagramConn) LocalAddr() net.Addr                { return c.stream.LocalAddr() }
func (c *datagramConn) RemoteAddr() net.Addr               { return c.remote }
func (c *datagramConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *datagramConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *datagramConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type dgPacket struct {
	data []byte
	addr net.Addr
}

type datagramPacketConn struct {
	openUDP func(addr string) (*rstream.Stream, error)
	// useStream chooses the stream path for a destination; destinations it
	// rejects go through openPacket instead.
	useStream  func(destination netip.Addr) bool
	openPacket func(destination M.Socksaddr) (net.PacketConn, error)

	mu      sync.Mutex
	streams map[string]*rstream.Stream
	packets map[bool]net.PacketConn
	closed  bool
	done    chan struct{}
	recvCh  chan dgPacket
	wg      sync.WaitGroup

	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineWake chan struct{}
}

func newDatagramPacketConn(openUDP func(addr string) (*rstream.Stream, error)) *datagramPacketConn {
	return &datagramPacketConn{
		openUDP:      openUDP,
		streams:      make(map[string]*rstream.Stream),
		packets:      make(map[bool]net.PacketConn),
		done:         make(chan struct{}),
		recvCh:       make(chan dgPacket, 128),
		deadlineWake: make(chan struct{}),
	}
}

func (c *datagramPacketConn) getOrOpen(target string, replyAddr net.Addr) (*rstream.Stream, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if s, ok := c.streams[target]; ok {
		c.mu.Unlock()
		return s, nil
	}
	c.mu.Unlock()

	s, err := c.openUDP(target)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = s.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.streams[target]; ok {
		c.mu.Unlock()
		_ = s.Close()
		return existing, nil
	}
	c.streams[target] = s
	c.wg.Add(1)
	go c.readLoop(target, s, replyAddr)
	c.mu.Unlock()
	return s, nil
}

func (c *datagramPacketConn) readLoop(target string, s *rstream.Stream, replyAddr net.Addr) {
	defer c.wg.Done()
	for {
		data, err := s.ReadDatagram()
		if err != nil {
			c.mu.Lock()
			if c.streams[target] == s {
				delete(c.streams, target)
			}
			c.mu.Unlock()
			return
		}
		select {
		case c.recvCh <- dgPacket{data: data, addr: replyAddr}:
		case <-c.done:
			return
		}
	}
}

func (c *datagramPacketConn) getOrOpenPacket(ipv4 bool, destination M.Socksaddr) (net.PacketConn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if packetConn, ok := c.packets[ipv4]; ok {
		c.mu.Unlock()
		return packetConn, nil
	}
	openPacket := c.openPacket
	c.mu.Unlock()

	if openPacket == nil {
		return nil, E.New("tsubasa: no packet path for ", destination)
	}
	packetConn, err := openPacket(destination)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = packetConn.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.packets[ipv4]; ok {
		c.mu.Unlock()
		_ = packetConn.Close()
		return existing, nil
	}
	c.packets[ipv4] = packetConn
	c.wg.Add(1)
	go c.packetReadLoop(ipv4, packetConn)
	c.mu.Unlock()
	return packetConn, nil
}

func (c *datagramPacketConn) packetReadLoop(ipv4 bool, packetConn net.PacketConn) {
	defer c.wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, addr, err := packetConn.ReadFrom(buffer)
		if err != nil {
			c.mu.Lock()
			removed := false
			if c.packets[ipv4] == packetConn {
				delete(c.packets, ipv4)
				removed = true
			}
			c.mu.Unlock()
			if removed {
				_ = packetConn.Close()
			}
			return
		}
		data := append([]byte(nil), buffer[:n]...)
		select {
		case c.recvCh <- dgPacket{data: data, addr: addr}:
		case <-c.done:
			return
		}
	}
}

func (c *datagramPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.deadlineMu.Lock()
		dl := c.readDeadline
		wake := c.deadlineWake
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case pkt := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *datagramPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, E.New("tsubasa: missing destination address")
	}
	dest := M.SocksaddrFromNet(addr)
	if dest.Addr.IsValid() && c.useStream != nil && !c.useStream(dest.Addr) {
		return c.writePacket(p, dest)
	}
	target := addr.String()
	replyAddr := addr
	if dest.IsValid() {
		target = dest.String()
		replyAddr = dest
	}
	s, err := c.getOrOpen(target, replyAddr)
	if err != nil {
		return 0, err
	}
	if err := s.SendDatagram(p); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
		return 0, err
	}
	return len(p), nil
}

func (c *datagramPacketConn) writePacket(p []byte, destination M.Socksaddr) (int, error) {
	address := destination.Addr.Unmap()
	packetConn, err := c.getOrOpenPacket(address.Is4(), M.SocksaddrFrom(address, destination.Port))
	if err != nil {
		return 0, err
	}
	return packetConn.WriteTo(p, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, destination.Port)))
}

func (c *datagramPacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.done)
	toClose := make([]*rstream.Stream, 0, len(c.streams))
	for _, s := range c.streams {
		toClose = append(toClose, s)
	}
	clear(c.streams)
	toClosePackets := make([]net.PacketConn, 0, len(c.packets))
	for _, packetConn := range c.packets {
		toClosePackets = append(toClosePackets, packetConn)
	}
	clear(c.packets)
	c.mu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	for _, packetConn := range toClosePackets {
		_ = packetConn.Close()
	}
	c.wg.Wait()
	return nil
}

func (c *datagramPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{}
}

func (c *datagramPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *datagramPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineWake)
	c.deadlineWake = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *datagramPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

type serverDatagramPacketConn struct {
	stream      *rstream.Stream
	destination M.Socksaddr
}

func newServerDatagramPacketConn(stream *rstream.Stream, destination M.Socksaddr) *serverDatagramPacketConn {
	return &serverDatagramPacketConn{
		stream:      stream,
		destination: destination,
	}
}

func (c *serverDatagramPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	dgram, err := c.stream.ReadDatagram()
	if err != nil {
		return M.Socksaddr{}, err
	}
	if _, err := buffer.Write(dgram); err != nil {
		return M.Socksaddr{}, err
	}
	return c.destination, nil
}

func (c *serverDatagramPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	if err := c.stream.SendDatagram(buffer.Bytes()); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
		return err
	}
	return nil
}

func (c *serverDatagramPacketConn) Close() error                  { return c.stream.Close() }
func (c *serverDatagramPacketConn) LocalAddr() net.Addr           { return c.stream.LocalAddr() }
func (c *serverDatagramPacketConn) SetDeadline(t time.Time) error { return c.stream.SetDeadline(t) }
func (c *serverDatagramPacketConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}
func (c *serverDatagramPacketConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}
