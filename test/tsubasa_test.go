package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

func waitForTsubasaReady(t *testing.T, proxyPort uint16, tunnelAddr string, timeout time.Duration) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	probePort := uint16(ln.Addr().(*net.TCPAddr).Port)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var buf [4]byte
				if _, err := io.ReadFull(conn, buf[:]); err == nil {
					_, _ = conn.Write([]byte("pong"))
				}
			}(c)
		}
	}()

	dialer := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", proxyPort), socks.Version5, "", "")
	dest := M.ParseSocksaddrHostPort(tunnelAddr, probePort)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := dialer.DialContext(ctx, N.NetworkTCP, dest)
		cancel()
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := c.Write([]byte("ping")); werr == nil {
				var buf [4]byte
				if _, rerr := io.ReadFull(c, buf[:]); rerr == nil && string(buf[:]) == "pong" {
					_ = c.Close()
					_ = ln.Close()
					<-srvDone
					return
				}
			}
			_ = c.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = ln.Close()
	<-srvDone
	t.Fatalf("tsubasa tunnel not ready within %s", timeout)
}

func startTsubasaServer(t *testing.T, serverPort uint16, serverOpts option.TsubasaServerEndpointOptions) {
	t.Helper()
	serverOpts.ListenOptions = option.ListenOptions{
		Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
		ListenPort: serverPort,
	}
	startInstance(t, option.Options{
		Endpoints: []option.Endpoint{
			{
				Type:    C.TypeTsubasaServer,
				Tag:     "tsubasa-in",
				Options: &serverOpts,
			},
		},
		Outbounds: []option.Outbound{
			{
				Type: C.TypeDirect,
				Tag:  "direct",
			},
		},
		Route: &option.RouteOptions{
			Final: "direct",
		},
	})
}

func startTsubasaClient(t *testing.T, clientPort uint16, serverPort uint16, clientOpts option.TsubasaClientEndpointOptions) {
	t.Helper()
	clientOpts.ServerOptions = option.ServerOptions{
		Server:     "127.0.0.1",
		ServerPort: serverPort,
	}
	startInstance(t, option.Options{
		Inbounds: []option.Inbound{
			{
				Type: C.TypeSOCKS,
				Tag:  "socks-in",
				Options: &option.SocksInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort: clientPort,
					},
				},
			},
		},
		Endpoints: []option.Endpoint{
			{
				Type:    C.TypeTsubasaClient,
				Tag:     "tsubasa-out",
				Options: &clientOpts,
			},
		},
		Route: &option.RouteOptions{
			Final: "tsubasa-out",
		},
	})
}

func TestTsubasaUDPStreams(t *testing.T) {
	serverPort := reserveOpenVPNUDPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	obfs := &option.TsubasaObfsOptions{Enabled: true, Prefix: "tls"}
	fec := &option.TsubasaFECOptions{Enabled: true}
	calFalse := false

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-udp-streams-pw",
		Transport: []string{"udp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Obfs: obfs,
			FEC:  fec,
		},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-udp-streams-pw",
		Transport: "udp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		Calibrate: &calFalse,
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Obfs: obfs,
			FEC:  fec,
		},
	})

	waitForTsubasaReady(t, clientPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaUDPDatagrams(t *testing.T) {
	serverPort := reserveOpenVPNUDPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	calFalse := false
	streams := &option.TsubasaStreamsOptions{UDP: true}

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-udp-dgram-pw",
		Transport: []string{"udp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Streams: streams,
		},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-udp-dgram-pw",
		Transport: "udp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		Calibrate: &calFalse,
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Streams: streams,
		},
	})

	waitForTsubasaReady(t, clientPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaUDPPacketOnly(t *testing.T) {
	serverPort := reserveOpenVPNUDPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	calFalse := false
	tcpFalse := false
	streams := &option.TsubasaStreamsOptions{TCP: &tcpFalse}

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-pkt-only-pw",
		Transport: []string{"udp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Streams: streams,
		},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-pkt-only-pw",
		Transport: "udp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		Calibrate: &calFalse,
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Streams: streams,
		},
	})

	waitForTsubasaReady(t, clientPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaUDPMultipath(t *testing.T) {
	serverPort := reserveOpenVPNUDPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	calFalse := false

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-multipath-pw",
		Transport: []string{"udp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-multipath-pw",
		Transport: "udp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		Paths:     3,
		Calibrate: &calFalse,
	})

	waitForTsubasaReady(t, clientPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaTCPTLS(t *testing.T) {
	serverPort := reserveOpenVPNTCPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	caPem, certPem, keyPem := createSelfSignedCertificate(t, "tsubasa.test")

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-tcptls-pw",
		Transport: []string{"tcp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				CertificatePath: certPem,
				KeyPath:         keyPem,
			},
		},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-tcptls-pw",
		Transport: "tcp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:         true,
				ServerName:      "tsubasa.test",
				CertificatePath: caPem,
			},
		},
	})

	waitForTsubasaReady(t, clientPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaAutoFallback(t *testing.T) {
	serverPort := reserveOpenVPNTCPPort(t)
	clientPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	caPem, certPem, keyPem := createSelfSignedCertificate(t, "tsubasa.fallback.test")
	calFalse := false

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Password:  "tsubasa-auto-fallback-pw",
		Transport: []string{"tcp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				CertificatePath: certPem,
				KeyPath:         keyPem,
			},
		},
	})
	startTsubasaClient(t, clientPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "tsubasa-auto-fallback-pw",
		Transport: "auto",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")},
		Calibrate: &calFalse,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:         true,
				ServerName:      "tsubasa.fallback.test",
				CertificatePath: caPem,
			},
		},
	})

	// autoUDPTimeout is 8s; allow 20s for fallback + handshake.
	waitForTsubasaReady(t, clientPort, "10.9.0.1", 20*time.Second)
	testSuitOpenVPN(t, clientPort, echoPort, "10.9.0.1")
}

func TestTsubasaDualServerMultiUser(t *testing.T) {
	serverPort := reserveOpenVPNEchoPort(t)
	alicePort := reserveOpenVPNTCPPort(t)
	bobPort := reserveOpenVPNTCPPort(t)
	echoPort := reserveOpenVPNEchoPort(t)

	caPem, certPem, keyPem := createSelfSignedCertificate(t, "tsubasa.dual.test")
	calFalse := false

	startTsubasaServer(t, serverPort, option.TsubasaServerEndpointOptions{
		Transport: []string{"udp", "tcp"},
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		Users: []option.TsubasaServerUser{
			{
				Name:     "alice",
				Password: "alice-password",
				Address:  []netip.Prefix{netip.MustParsePrefix("10.9.0.10/32")},
			},
			{
				Name:     "bob",
				Password: "bob-password",
				Address:  []netip.Prefix{netip.MustParsePrefix("10.9.0.11/32")},
			},
		},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				CertificatePath: certPem,
				KeyPath:         keyPem,
			},
		},
	})
	startTsubasaClient(t, alicePort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "alice-password",
		Transport: "udp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.10/24")},
		Calibrate: &calFalse,
	})
	startTsubasaClient(t, bobPort, serverPort, option.TsubasaClientEndpointOptions{
		Password:  "bob-password",
		Transport: "tcp",
		Address:   []netip.Prefix{netip.MustParsePrefix("10.9.0.11/24")},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:         true,
				ServerName:      "tsubasa.dual.test",
				CertificatePath: caPem,
			},
		},
	})

	waitForTsubasaReady(t, alicePort, "10.9.0.1", 10*time.Second)
	waitForTsubasaReady(t, bobPort, "10.9.0.1", 10*time.Second)
	testSuitOpenVPN(t, alicePort, echoPort, "10.9.0.1")
	testSuitOpenVPN(t, bobPort, echoPort, "10.9.0.1")
}
