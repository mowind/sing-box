package tsubasa

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing-box/common/listener"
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
	_ adapter.OutboundWithPreferredRoutes = (*ServerEndpoint)(nil)
	_ adapter.FlowOutbound                = (*ServerEndpoint)(nil)
	_ adapter.ConnectionHandler           = (*serverConnectionHandler)(nil)
	_ dialer.PacketDialerWithDestination  = (*ServerEndpoint)(nil)
	_ tsubasa.ServerHandler               = (*ServerEndpoint)(nil)
)

type ServerEndpoint struct {
	endpointBase
	ctx             context.Context
	dnsRouter       adapter.DNSRouter
	listener        *listener.Listener
	tlsConfig       tls.ServerConfig
	serveUDP        bool
	serveTCP        bool
	serveFakeTCP    bool
	fakeTCPAddr     netip.AddrPort
	fakeTCPHost     string
	listenHost      string
	listenPortRange string
	carryListen     string
	carryPSK        []byte
	cfg             tsubasa.Config
	workers         int
	server          *tsubasa.Server
	deviceOptions   *device.Options
	device          device.Device
	localAddresses  []netip.Prefix
	started         atomic.Bool
	loopGroup       sync.WaitGroup
}

func NewServerEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaServerEndpointOptions) (adapter.Endpoint, error) {
	if len(options.Address) == 0 {
		return nil, E.New("tsubasa-server: missing address")
	}
	if err := validateTunnelPrefixes("tsubasa-server", options.Address); err != nil {
		return nil, err
	}
	if options.Password == "" && options.PSK == "" && len(options.Users) == 0 {
		return nil, E.New("tsubasa-server: missing password, psk, or users")
	}
	if options.MTU == 0 {
		options.MTU = tsubasa.DefaultMTU
	}

	transports := []string(options.Transport)
	if len(transports) == 0 {
		transports = []string{"udp"}
	}
	var serveUDP, serveTCP, serveFakeTCP bool
	for _, tp := range transports {
		switch tp {
		case "udp":
			serveUDP = true
		case "tcp":
			serveTCP = true
		case "faketcp":
			serveFakeTCP = true
		default:
			return nil, E.New("tsubasa-server: unknown transport: ", tp)
		}
	}

	listenHost, listenPortRange, fakeTCPHost, fakeTCPAddr, err := resolveServerListen(options, serveFakeTCP)
	if err != nil {
		return nil, err
	}
	if listenPortRange != "" && !serveUDP && !serveFakeTCP {
		return nil, E.New("tsubasa-server: listen_port_range applies to the udp and faketcp transports")
	}

	cfg, _, _, err := buildBaseConfig("server", options.TsubasaEndpointOptions, logger)
	if err != nil {
		return nil, err
	}
	cfg.ClientToClient = options.ClientToClient
	if cfg.Look != "" {
		if options.TLS != nil && options.TLS.Enabled {
			return nil, E.New("tsubasa-server: tls wraps the stream in a TLS of its own; with a look, the server opens as the look's site does")
		}
		if len(transports) != 1 {
			return nil, fmt.Errorf("look = %q needs a single transport, got %s", cfg.Look, strings.Join(transports, ", "))
		}
		if err = validateLookTransport(cfg.Look, transports[0]); err != nil {
			return nil, err
		}
		if cfg.Look == "tls" && options.CarryListen != "" {
			return nil, E.New("tsubasa-server: carry_listen: look \"tls\" is for the TCP stream transport and for fake-TCP; over UDP the look is \"quic\"")
		}
	} else if options.LookTarget != "" {
		return nil, E.New("tsubasa-server: a look's name or target without the look")
	}
	cfg.LookTarget = options.LookTarget
	cfg.Transport = serverConfigTransport(serveUDP, serveFakeTCP)
	// Batch-derive all unique passwords up front so a server with many users
	// derives them in a single memory-bounded Argon2id pass.
	var pendingPasswords []string
	if options.CarryListen != "" && options.CarryPassword != "" && options.CarryPSK == "" {
		pendingPasswords = append(pendingPasswords, options.CarryPassword)
	}
	if options.Password != "" && options.PSK == "" {
		pendingPasswords = append(pendingPasswords, options.Password)
	}
	for _, user := range options.Users {
		if user.Password != "" && user.PSK == "" {
			pendingPasswords = append(pendingPasswords, user.Password)
		}
	}
	if len(pendingPasswords) > 0 {
		_ = tsubasa.DerivePSKsCached(pendingPasswords...)
	}

	var carryPSK []byte
	if options.CarryListen != "" {
		carryPSK, err = resolveCarryPSK(options.CarryPassword, options.CarryPSK)
		if err != nil {
			return nil, E.Cause(err, "tsubasa-server")
		}
		if carryPSK == nil {
			return nil, E.New("tsubasa-server: carry_listen needs the password of the chain's last hop: carry_password or carry_psk")
		}
		if err = validateListenAddr(options.CarryListen); err != nil {
			return nil, E.Cause(err, "tsubasa-server: carry_listen")
		}
	}
	if options.Password != "" || options.PSK != "" {
		cfg.PSK, err = resolvePSK(options.Password, options.PSK)
		if err != nil {
			return nil, E.Cause(err, "tsubasa-server")
		}
	}
	if options.Workers < 0 {
		return nil, E.New("tsubasa-server: workers must not be negative")
	}
	cfg.Idle = time.Duration(options.IdleTimeout)
	for _, user := range options.Users {
		userPSK, pskErr := resolvePSK(user.Password, user.PSK)
		if pskErr != nil {
			return nil, E.Cause(pskErr, "tsubasa-server: user ", user.Name)
		}
		if userPSK == nil {
			return nil, E.New("tsubasa-server: user ", user.Name, " missing password or psk")
		}
		if user.StreamsOnly && len(user.Address) > 0 {
			return nil, E.New("tsubasa-server: user ", user.Name, " is served streams only and holds inner addresses")
		}
		if user.StreamsOnly && !cfg.Streams {
			return nil, E.New("tsubasa-server: user ", user.Name, " is served streams only, and the server takes no streams: it could do nothing")
		}
		allowed := make([]netip.Prefix, 0, len(user.Address))
		for _, prefix := range user.Address {
			allowed = append(allowed, prefix.Masked())
		}
		cfg.Peers = append(cfg.Peers, tsubasa.Peer{
			Name:        user.Name,
			PSK:         userPSK,
			AllowedIPs:  allowed,
			Refuse:      user.Refuse,
			StreamsOnly: user.StreamsOnly,
		})
	}
	if carryPSK != nil {
		conflict := cfg.PSK != nil && bytes.Equal(cfg.PSK, carryPSK)
		for _, peer := range cfg.Peers {
			if bytes.Equal(peer.PSK, carryPSK) {
				conflict = true
				break
			}
		}
		if conflict {
			return nil, E.New("tsubasa-server: carry password is one of the server's own passwords: a relay that holds it could answer the server's clients in its place. Give the chain another")
		}
	}
	warnPort := int(options.ListenPort)
	if listenPortRange != "" {
		if first, ok := listenPortFirst(listenPortRange); ok {
			warnPort = first
		}
	}
	warnAddrs := make([]string, 0, 2)
	if serveUDP {
		warnAddrs = append(warnAddrs, net.JoinHostPort(listenHost, strconv.Itoa(warnPort)))
	}
	if serveFakeTCP {
		addr := net.JoinHostPort(fakeTCPHost, strconv.Itoa(warnPort))
		if len(warnAddrs) == 0 || warnAddrs[0] != addr {
			warnAddrs = append(warnAddrs, addr)
		}
	}
	if len(warnAddrs) == 0 {
		warnAddrs = append(warnAddrs, net.JoinHostPort(listenHost, strconv.Itoa(warnPort)))
	}
	for _, addr := range warnAddrs {
		if w := tsubasa.ObfsWarning(cfg.Obfs || cfg.Look != "", addr); w != "" {
			logger.Warn(w)
		}
	}

	var tlsConfig tls.ServerConfig
	if options.TLS != nil && options.TLS.Enabled {
		tlsConfig, err = tls.NewServerWithOptions(tls.ServerOptions{
			Context: ctx,
			Logger:  logger,
			Options: *options.TLS,
		})
		if err != nil {
			return nil, err
		}
	}

	se := &ServerEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeTsubasaServer, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:             ctx,
		dnsRouter:       service.FromContext[adapter.DNSRouter](ctx),
		tlsConfig:       tlsConfig,
		serveUDP:        serveUDP,
		serveTCP:        serveTCP,
		serveFakeTCP:    serveFakeTCP,
		fakeTCPAddr:     fakeTCPAddr,
		fakeTCPHost:     fakeTCPHost,
		listenHost:      listenHost,
		listenPortRange: listenPortRange,
		carryListen:     options.CarryListen,
		carryPSK:        carryPSK,
		cfg:             cfg,
		workers:         options.Workers,
		localAddresses:  options.Address,
	}
	se.server, err = tsubasa.NewServer(tsubasa.ServerOptions{
		Context: ctx,
		Logger:  logger,
		Config:  cfg,
		Handler: se,
	})
	if err != nil {
		return nil, err
	}

	var network []string
	if serveTCP {
		network = []string{N.NetworkTCP}
	}
	se.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           network,
		Listen:            options.ListenOptions,
		ConnectionHandler: (*serverConnectionHandler)(se),
	})
	se.deviceOptions = newDeviceOptions(ctx, logger, se, options.TsubasaEndpointOptions, 0, options.Address)
	se.deviceOptions.Route = se.server.RouteOutbound
	return se, nil
}

func (s *ServerEndpoint) waitLoops() error {
	s.loopGroup.Wait()
	return nil
}

func (s *ServerEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		s.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(s.ctx)
		tunnelDevice, err := device.New(*s.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(tunnelDevice.Close)
		tunnelDevice.SetPacketWriter(s.writePacketBuffers)
		s.device = tunnelDevice
		s.deviceOptions = nil
		// LIFO order on shutdown: server.Close() stops sessions, then waitLoops waits for worker goroutines.
		scope.Add(s.waitLoops)
		scope.Add(s.server.Close)
	case adapter.StartStateStart:
		if s.tlsConfig != nil {
			if err := s.tlsConfig.Start(); err != nil {
				return E.Cause(err, "create TLS config")
			}
			scope.Add(s.tlsConfig.Close)
		}
		if err := s.device.Start(); err != nil {
			return E.Cause(err, "start device")
		}
		if err := s.listener.Start(); err != nil {
			return err
		}
		scope.Add(s.listener.Close)
		var wires []tsubasa.PacketWire
		if s.serveUDP {
			if s.listenPortRange != "" {
				wire, werr := tsubasa.ListenWire(net.JoinHostPort(s.listenHost, s.listenPortRange), "udp", false)
				if werr != nil {
					return E.Cause(werr, "tsubasa-server: listen_port_range")
				}
				scope.Add(wire.Close)
				wires = append(wires, wire)
			} else {
				workers := max(s.workers, 1)
				if workers > 1 && !reusePortSupported {
					s.logger.Warn("tsubasa-server: SO_REUSEPORT multi-worker UDP receive is only supported on Linux; falling back to 1 worker")
					workers = 1
				}
				var listenCfg net.ListenConfig
				if workers > 1 && reusePortSupported {
					listenCfg.Control = reusePortControl
				}
				packetConn, err := s.listener.ListenUDPWithConfig(listenCfg)
				if err != nil {
					return err
				}
				scope.Add(packetConn.Close)
				udpConn, ok := packetConn.(*net.UDPConn)
				if !ok {
					return E.New("tsubasa-server: unexpected UDP listener type ", packetConn.LocalAddr())
				}
				wires = append(wires, udpConn)
				if workers > 1 && reusePortSupported {
					localAddr := packetConn.LocalAddr().String()
					udpNetwork := N.NetworkUDP
					if ua, ok := packetConn.LocalAddr().(*net.UDPAddr); ok && ua.IP.To4() != nil {
						udpNetwork = "udp4"
					}
					for i := 1; i < workers; i++ {
						extra, perr := s.listener.ListenPacket(net.ListenConfig{Control: reusePortControl}, scope.Context(), udpNetwork, localAddr)
						if perr != nil {
							s.logger.Warn("tsubasa-server: extra SO_REUSEPORT worker ", i, " failed: ", perr)
							break
						}
						scope.Add(extra.Close)
						extraConn, ok := extra.(*net.UDPConn)
						if !ok {
							return E.New("tsubasa-server: unexpected UDP listener type ", extra.LocalAddr())
						}
						wires = append(wires, extraConn)
					}
				}
			}
		}
		if s.serveFakeTCP {
			addr := s.fakeTCPAddr.String()
			if s.listenPortRange != "" {
				addr = net.JoinHostPort(s.fakeTCPHost, s.listenPortRange)
			}
			wire, werr := tsubasa.ListenWire(addr, "faketcp", false)
			if werr != nil {
				return E.Cause(werr, "tsubasa-server: faketcp listen")
			}
			scope.Add(wire.Close)
			wires = append(wires, wire)
		}
		if len(wires) > 0 {
			s.loopGroup.Add(1)
			go func() {
				defer s.loopGroup.Done()
				_ = s.server.ServeWires(scope.Context(), wires...)
			}()
		}
		if s.carryPSK != nil {
			carryWire, cerr := tsubasa.ListenPorts(s.carryListen, false)
			if cerr != nil {
				return E.Cause(cerr, "tsubasa-server: carry_listen")
			}
			scope.Add(carryWire.Close)
			cfgHop := s.cfg
			cfgHop.PSK = s.carryPSK
			cfgHop.Peers = nil
			cfgHop.Streams = false
			cfgHop.Transport = "udp"
			carrier, innerWire := tsubasa.NewCarrier(scope.Context(), carryWire, cfgHop)
			if carrier == nil {
				return E.New("tsubasa-server: carry_listen: failed to create the carrier")
			}
			innerCfg := tsubasa.CarriedConfig(s.cfg)
			innerCfg.MaxWire, _ = tsubasa.CarriedSizes(s.cfg.MaxWire)
			innerServer, serr := tsubasa.NewServer(tsubasa.ServerOptions{
				Context:  scope.Context(),
				Logger:   s.logger,
				Config:   innerCfg,
				Handler:  s,
				ShareHub: s.server,
			})
			if serr != nil {
				return serr
			}
			scope.Add(carrier.Close)
			scope.Add(innerServer.Close)
			s.loopGroup.Add(2)
			go func() {
				defer s.loopGroup.Done()
				_ = carrier.ServeWires(scope.Context(), carryWire)
			}()
			go func() {
				defer s.loopGroup.Done()
				_ = innerServer.ServeWires(scope.Context(), innerWire)
			}()
		}
		s.started.Store(true)
		scope.Add(func() error {
			s.started.Store(false)
			return nil
		})
	}
	return nil
}

type serverConnectionHandler ServerEndpoint

func (h *serverConnectionHandler) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if h.tlsConfig != nil {
		tlsConn, err := tls.ServerHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
			return
		}
		conn = tlsConn
	}
	h.server.ServeStreamConn(ctx, conn)
	if onClose != nil {
		onClose(nil)
	}
}

func (s *ServerEndpoint) NewStreamConnection(ctx context.Context, user string, conn net.Conn, source M.Socksaddr, destination M.Socksaddr) {
	s.loopGroup.Add(1)
	go func() {
		defer s.loopGroup.Done()
		destinationAddresses, err := s.refuseStreamDestination(ctx, destination)
		if err != nil {
			s.logger.WarnContext(ctx, err)
			if st, ok := conn.(*rstream.Stream); ok {
				st.Reset(3)
			}
			_ = conn.Close()
			return
		}
		s.newConnection(log.ContextWithNewID(ctx), user, s.localAddresses, conn, source, destination, destinationAddresses, s.checkStreamDestination, N.OnceClose(func(closeErr error) {
			if closeErr != nil && !E.IsClosedOrCanceled(closeErr) {
				if st, ok := conn.(*rstream.Stream); ok {
					st.Reset(3)
				}
			}
			_ = conn.Close()
		}))
	}()
}

func (s *ServerEndpoint) NewDatagramFlow(ctx context.Context, user string, stream *rstream.Stream, source M.Socksaddr, destination M.Socksaddr) {
	s.loopGroup.Add(1)
	go func() {
		defer s.loopGroup.Done()
		destinationAddresses, err := s.refuseStreamDestination(ctx, destination)
		if err != nil {
			s.logger.WarnContext(ctx, err)
			stream.Reset(3)
			_ = stream.Close()
			return
		}
		pc := newServerDatagramPacketConn(stream, destination)
		s.newPacketConnection(log.ContextWithNewID(ctx), user, s.localAddresses, pc, source, destination, destinationAddresses, s.checkStreamDestination, N.OnceClose(func(closeErr error) {
			if closeErr != nil && !E.IsClosedOrCanceled(closeErr) {
				stream.Reset(3)
			}
			_ = pc.Close()
		}))
	}()
}

func (s *ServerEndpoint) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	err := s.device.WriteInboundBuffers(packetBuffers)
	buf.ReleaseMulti(packetBuffers)
	return err
}

func (s *ServerEndpoint) FrontHeadroom() int {
	return s.device.FrontHeadroom()
}

func (s *ServerEndpoint) NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
	return s.device.NewOutboundQueue(handler)
}

func (s *ServerEndpoint) PreMatchFlow(_ string, _ netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (s *ServerEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return s.device.PortAddresses()
}

func (s *ServerEndpoint) PortMTU() uint32 {
	return s.device.PortMTU()
}

func (s *ServerEndpoint) UpstreamPort() any {
	return s.device
}

func (s *ServerEndpoint) AttachReturn(returnPath tun.Return) error {
	return s.device.AttachReturn(returnPath)
}

func (s *ServerEndpoint) DetachReturn(returnPath tun.Return) error {
	return s.device.DetachReturn(returnPath)
}

func (s *ServerEndpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return s.judgeFlow(s.ctx, s.server.AuthenticatedUsername(source.Addr()), s.localAddresses, network, source, destination, firstPacket)
}

func (s *ServerEndpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	s.newDNSPacket(log.ContextWithNewID(s.ctx), s.server.AuthenticatedUsername(source.Addr), payload, source, destination, writer)
}

func (s *ServerEndpoint) WritePackets(packets [][]byte) error {
	if !s.started.Load() {
		return E.New("endpoint is not ready yet")
	}
	return s.server.WritePacketBuffers(common.Map(packets, func(packet []byte) *buf.Buffer {
		packetBuffer := buf.NewSize(len(packet))
		common.Must1(packetBuffer.Write(packet))
		return packetBuffer
	}), true)
}

func (s *ServerEndpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	return s.server.WritePacketBuffers(packetBuffers, false)
}

func (s *ServerEndpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.newConnection(ctx, s.server.AuthenticatedUsername(source.Addr), s.localAddresses, conn, source, destination, nil, nil, onClose)
}

func (s *ServerEndpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	s.newPacketConnection(ctx, s.server.AuthenticatedUsername(source.Addr), s.localAddresses, conn, source, destination, nil, nil, onClose)
}

func (s *ServerEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		s.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		s.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if !s.started.Load() {
		return nil, E.New("endpoint is not ready yet")
	}
	if destination.IsDomain() {
		destinationAddresses, err := s.dnsRouter.Lookup(ctx, destination.Fqdn, tunnelDNSQueryOptions(s.localAddresses))
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, s.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	if !supportsAddressFamily(s.localAddresses, destination.Addr) {
		return nil, E.New("tsubasa: destination address family not configured on tunnel: ", destination)
	}
	return s.device.DialContext(ctx, network, destination)
}

func (s *ServerEndpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	s.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if !s.started.Load() {
		return nil, netip.Addr{}, E.New("endpoint is not ready yet")
	}
	if destination.IsDomain() {
		destinationAddresses, err := s.dnsRouter.Lookup(ctx, destination.Fqdn, tunnelDNSQueryOptions(s.localAddresses))
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, s.device, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(s.logger, packetConn), destinationAddress, nil
	}
	if destination.Addr.IsValid() && !supportsAddressFamily(s.localAddresses, destination.Addr) {
		return nil, netip.Addr{}, E.New("tsubasa: destination address family not configured on tunnel: ", destination)
	}
	packetConn, err := s.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(s.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(s.logger, packetConn), netip.Addr{}, nil
}

func (s *ServerEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := s.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (s *ServerEndpoint) PreferredDomain(_ *adapter.InboundContext, _ string) bool {
	return false
}

func (s *ServerEndpoint) PreferredAddress(_ *adapter.InboundContext, address netip.Addr) bool {
	return s.started.Load() && s.server.Contains(address)
}

func (s *ServerEndpoint) refuseStreamDestination(ctx context.Context, destination M.Socksaddr) ([]netip.Addr, error) {
	if destination.Addr.IsValid() {
		return nil, s.refuseStreamAddress(destination.Addr)
	}
	if !destination.IsDomain() {
		return nil, nil
	}
	addresses, err := s.resolveStreamTargets(ctx, destination)
	if err != nil {
		return nil, err
	}
	if err = s.refuseStreamAddresses(addresses); err != nil {
		return nil, err
	}
	return addresses, nil
}

func (s *ServerEndpoint) resolveStreamTargets(ctx context.Context, destination M.Socksaddr) ([]netip.Addr, error) {
	if s.dnsRouter == nil {
		return nil, E.New("tsubasa: refusing a stream to ", destination, ": cannot resolve the target")
	}
	addresses, err := s.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, E.Cause(err, "refusing a stream to ", destination, ": cannot resolve the target")
	}
	if len(addresses) == 0 {
		return nil, E.New("tsubasa: refusing a stream to ", destination, ": the target resolved to no address")
	}
	return addresses, nil
}

func (s *ServerEndpoint) refuseStreamAddresses(addresses []netip.Addr) error {
	for _, address := range addresses {
		if err := s.refuseStreamAddress(address); err != nil {
			return err
		}
	}
	return nil
}

func (s *ServerEndpoint) checkStreamDestination(ctx context.Context, metadata *adapter.InboundContext) error {
	destination := metadata.Destination
	if destination.Addr.IsValid() {
		return s.refuseStreamAddress(destination.Addr)
	}
	if !destination.IsDomain() {
		return nil
	}
	addresses := metadata.DestinationAddresses
	if len(addresses) == 0 {
		var err error
		addresses, err = s.resolveStreamTargets(adapter.WithContext(ctx, metadata), destination)
		if err != nil {
			return err
		}
		metadata.DestinationAddresses = addresses
	}
	return s.refuseStreamAddresses(addresses)
}

func (s *ServerEndpoint) refuseStreamAddress(address netip.Addr) error {
	address = address.Unmap()
	if address.IsLoopback() || address.IsUnspecified() || address.IsLinkLocalUnicast() || address.IsMulticast() {
		return fmt.Errorf("tsubasa: refusing a stream to %v", address)
	}
	if s.cfg.ClientToClient || s.server == nil || !s.server.Holds(address) {
		return nil
	}
	return fmt.Errorf("tsubasa: refusing a stream to %v, a client's address: client_to_client lets them through", address)
}
