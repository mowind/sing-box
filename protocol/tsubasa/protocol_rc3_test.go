package tsubasa

import (
	"bytes"
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stretchr/testify/require"
)

func TestNormalizeLookAndTransportHelpers(t *testing.T) {
	require.Equal(t, "", normalizeLook(""))
	require.Equal(t, "", normalizeLook("none"))
	require.Equal(t, "", normalizeLook(" NONE "))
	require.Equal(t, "quic", normalizeLook("QUIC"))
	require.Equal(t, "tls", normalizeLook("Tls"))

	require.Equal(t, "quic", lookForTransport("udp"))
	require.Equal(t, "quic", lookForTransport("auto"))
	require.Equal(t, "quic", lookForTransport("faketcp-auto"))
	require.Equal(t, "tls", lookForTransport("tcp"))
	require.Equal(t, "tls", lookForTransport("faketcp"))
	require.Equal(t, "", lookForTransport("carrier"))

	require.Equal(t, "udp", clientConfigTransport(""))
	require.Equal(t, "udp", clientConfigTransport("udp"))
	require.Equal(t, "udp", clientConfigTransport("tcp"))
	require.Equal(t, "udp", clientConfigTransport("auto"))
	require.Equal(t, "faketcp", clientConfigTransport("faketcp"))
	require.Equal(t, "auto", clientConfigTransport("faketcp-auto"))

	require.Equal(t, "auto", serverConfigTransport(true, true))
	require.Equal(t, "faketcp", serverConfigTransport(false, true))
	require.Equal(t, "udp", serverConfigTransport(true, false))
	require.Equal(t, "udp", serverConfigTransport(false, false))
}

func TestValidateLookTransport(t *testing.T) {
	for _, transport := range []string{"udp", "auto", "faketcp-auto"} {
		require.NoError(t, validateLookTransport("quic", transport), transport)
	}
	for _, transport := range []string{"tcp", "faketcp"} {
		require.NoError(t, validateLookTransport("tls", transport), transport)
	}
	require.EqualError(t, validateLookTransport("quic", "tcp"), `look = "quic" is not the look of transport = "tcp", which is "tls"`)
	require.EqualError(t, validateLookTransport("tls", "udp"), `look = "tls" is not the look of transport = "udp", which is "quic"`)
	require.EqualError(t, validateLookTransport("quic", "carrier"), `look = "quic": transport = "carrier" has no look`)
}

func TestValidateListenAddr(t *testing.T) {
	require.NoError(t, validateListenAddr(":15300"))
	require.NoError(t, validateListenAddr("0.0.0.0:0"))
	require.NoError(t, validateListenAddr("127.0.0.1:15300-15363"))
	require.NoError(t, validateListenAddr(":1-64"))
	require.ErrorContains(t, validateListenAddr(":0-1"), "a range of ports is FIRST-LAST, each from 1 to 65535")
	require.ErrorContains(t, validateListenAddr(":15300-15364"), "65 ports, and a client is told of 64 at most")
	require.ErrorContains(t, validateListenAddr(":200-100"), "a range of ports is FIRST-LAST, each from 1 to 65535")
	require.ErrorContains(t, validateListenAddr(":abc"), "port must be 0 to 65535")
	require.ErrorContains(t, validateListenAddr(":70000"), "port must be 0 to 65535")
	require.Error(t, validateListenAddr("nohost"))

	first, ok := listenPortFirst("15300-15363")
	require.True(t, ok)
	require.Equal(t, 15300, first)
	_, ok = listenPortFirst("15300")
	require.False(t, ok)
}

func TestBuildBaseConfigLookAndMaxRate(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	cfg, _, _, err := buildBaseConfig("client", option.TsubasaEndpointOptions{Look: "QUIC", MaxRate: "100M"}, logger)
	require.NoError(t, err)
	require.Equal(t, "quic", cfg.Look)
	require.Equal(t, int64(100_000_000), cfg.MaxRate)
	require.Equal(t, tsubasa.DefaultWireMTU, cfg.MaxWire)

	cfg, _, _, err = buildBaseConfig("server", option.TsubasaEndpointOptions{Look: "none", MaxRate: "0"}, logger)
	require.NoError(t, err)
	require.Equal(t, "", cfg.Look)
	require.Equal(t, int64(0), cfg.MaxRate)

	for _, tc := range []struct {
		prefix string
		mode   tsubasa.ObfsMode
	}{
		{"quic", tsubasa.ObfsModeQUIC},
		{"dtls", tsubasa.ObfsModeDTLS},
	} {
		cfg, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{
			Obfs: &option.TsubasaObfsOptions{Enabled: true, Prefix: tc.prefix},
		}, logger)
		require.NoError(t, err, tc.prefix)
		require.Equal(t, tc.mode, cfg.ObfsMode, tc.prefix)
	}
	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{
		Obfs: &option.TsubasaObfsOptions{Enabled: true, Prefix: "bogus"},
	}, logger)
	require.EqualError(t, err, "tsubasa: invalid obfs prefix: bogus")

	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{Look: "quic", Obfs: &option.TsubasaObfsOptions{Enabled: true}}, logger)
	require.EqualError(t, err, "tsubasa-client: the QUIC look takes the obfuscation's place; set one of them")

	_, _, _, err = buildBaseConfig("server", option.TsubasaEndpointOptions{Look: "tls", Obfs: &option.TsubasaObfsOptions{Enabled: true}}, logger)
	require.EqualError(t, err, "tsubasa-server: the TLS look takes the obfuscation's place; set one of them")

	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{Look: "bogus"}, logger)
	require.EqualError(t, err, `tsubasa-client: invalid look "bogus"`)

	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{MaxRate: "fast"}, logger)
	require.ErrorContains(t, err, "tsubasa-client: max_rate: ")
	require.ErrorContains(t, err, `rate "fast"`)
}

func TestBuildBaseConfigConnWindow(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	cfg, _, _, err := buildBaseConfig("client", option.TsubasaEndpointOptions{ConnWindow: "32M"}, logger)
	require.NoError(t, err)
	require.Equal(t, uint64(32<<20), cfg.ConnWindow)

	cfg, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{}, logger)
	require.NoError(t, err)
	require.Equal(t, defaultConnWindow(), cfg.ConnWindow)

	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{ConnWindow: "128K"}, logger)
	require.ErrorContains(t, err, "client: conn_window: ")
	require.ErrorContains(t, err, `"128k": 256K at the least`)

	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{ConnWindow: "1T"}, logger)
	require.ErrorContains(t, err, "client: conn_window: ")
}

func TestBuildBaseConfigReorderDepth(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	for _, depth := range []int{0, 1 << 16} {
		_, _, _, err := buildBaseConfig("client", option.TsubasaEndpointOptions{
			Reorder: &option.TsubasaReorderOptions{Depth: depth},
		}, logger)
		require.NoError(t, err, depth)
	}
	_, _, _, err := buildBaseConfig("client", option.TsubasaEndpointOptions{
		Reorder: &option.TsubasaReorderOptions{Depth: -1},
	}, logger)
	require.ErrorContains(t, err, "reorder depth -1 out of range 0..65536")
	_, _, _, err = buildBaseConfig("client", option.TsubasaEndpointOptions{
		Reorder: &option.TsubasaReorderOptions{Depth: 1<<16 + 1},
	}, logger)
	require.ErrorContains(t, err, "reorder depth 65537 out of range 0..65536")
}

func TestResolveViaAndCarryPSK(t *testing.T) {
	key, err := resolveViaPSK("via-pass", "")
	require.NoError(t, err)
	require.True(t, bytes.Equal(key, tsubasa.DerivePSKCached("via-pass")))
	key2, err := resolveViaPSK("", tsubasa.FormatPSK(key))
	require.NoError(t, err)
	require.True(t, bytes.Equal(key, key2))
	_, err = resolveViaPSK("via-pass", tsubasa.FormatPSK(key))
	require.EqualError(t, err, "via and via_psk are mutually exclusive")
	_, err = resolveViaPSK("", "not-a-key")
	require.ErrorContains(t, err, "tsubasa: psk must be a 32-byte base64 or 64-char hex string")
	nilKey, err := resolveViaPSK("", "")
	require.NoError(t, err)
	require.Nil(t, nilKey)

	carryKey, err := resolveCarryPSK("carry-pass", "")
	require.NoError(t, err)
	require.True(t, bytes.Equal(carryKey, tsubasa.DerivePSKCached("carry-pass")))
	carryKey2, err := resolveCarryPSK("", tsubasa.FormatPSK(carryKey))
	require.NoError(t, err)
	require.True(t, bytes.Equal(carryKey, carryKey2))
	_, err = resolveCarryPSK("carry-pass", tsubasa.FormatPSK(carryKey))
	require.EqualError(t, err, "carry_password and carry_psk are mutually exclusive")
	nilKey, err = resolveCarryPSK("", "")
	require.NoError(t, err)
	require.Nil(t, nilKey)
}

func TestDefaultClientMTU(t *testing.T) {
	require.Equal(t, uint32(tsubasa.DefaultMTU), defaultClientMTU(false, 0))
	require.Equal(t, uint32(1343), defaultClientMTU(true, 0))
	require.Equal(t, uint32(1343), defaultClientMTU(true, tsubasa.DefaultWireMTU))
	_, mtu := tsubasa.CarriedSizes(1400)
	require.Equal(t, uint32(mtu), defaultClientMTU(true, 1400))
}

func newTestClientOptions() option.TsubasaClientEndpointOptions {
	return option.TsubasaClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		Password:      "client-test-password",
	}
}

func TestNewClientEndpointValidation(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	cases := []struct {
		name    string
		apply   func(*option.TsubasaClientEndpointOptions)
		wantErr string
	}{
		{
			name: "look with tls",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Look = "quic"
				o.LookName = "example.com"
				o.TLS = &option.OutboundTLSOptions{Enabled: true}
			},
			wantErr: "tsubasa-client: tls wraps the stream in a TLS of its own; with a look, the name to ask for goes in look_name alone",
		},
		{
			name:    "look missing look_name",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.Look = "quic" },
			wantErr: `look = "quic" needs look_name, the server name to ask for`,
		},
		{
			name: "look quic over tcp",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Look = "quic"
				o.LookName = "example.com"
				o.Transport = "tcp"
			},
			wantErr: `look = "quic" is not the look of transport = "tcp", which is "tls"`,
		},
		{
			name: "look tls over udp",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Look = "tls"
				o.LookName = "example.com"
				o.Transport = "udp"
			},
			wantErr: `look = "tls" is not the look of transport = "udp", which is "quic"`,
		},
		{
			name:    "invalid look",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.Look = "bogus" },
			wantErr: `tsubasa-client: invalid look "bogus"`,
		},
		{
			name: "look with obfs",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Look = "quic"
				o.Obfs = &option.TsubasaObfsOptions{Enabled: true}
			},
			wantErr: "tsubasa-client: the QUIC look takes the obfuscation's place; set one of them",
		},
		{
			name: "tls look with obfs",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Look = "tls"
				o.Obfs = &option.TsubasaObfsOptions{Enabled: true}
			},
			wantErr: "tsubasa-client: the TLS look takes the obfuscation's place; set one of them",
		},
		{
			name:    "look_name without look",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.LookName = "example.com" },
			wantErr: "tsubasa-client: a look's name or target without the look",
		},
		{
			name:    "invalid max_rate",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.MaxRate = "fast" },
			wantErr: `tsubasa-client: max_rate: rate "fast"`,
		},
		{
			name:    "negative hop",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.Hop = badoption.Duration(-time.Second) },
			wantErr: "tsubasa-client: hop must not be negative",
		},
		{
			name:    "invalid server_port_range",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.ServerPortRange = "200-100" },
			wantErr: `tsubasa-client: server_port_range: port range "200-100": want FIRST-LAST, each from 1 to 65535`,
		},
		{
			name:    "server_port_range not a range",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.ServerPortRange = "off" },
			wantErr: `tsubasa-client: server_port_range: port range "off": want FIRST-LAST, each from 1 to 65535`,
		},
		{
			name: "via over tcp",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Transport = "tcp"
				o.Via = "via-pass"
			},
			wantErr: "tsubasa-client: via is a chain of relays, which carries datagrams: not over transport=tcp",
		},
		{
			name: "via and via_psk",
			apply: func(o *option.TsubasaClientEndpointOptions) {
				o.Via = "via-pass"
				o.ViaPSK = tsubasa.FormatPSK(tsubasa.DerivePSKCached("via-pass"))
			},
			wantErr: "tsubasa-client: via and via_psk are mutually exclusive",
		},
		{
			name:    "invalid via_psk",
			apply:   func(o *option.TsubasaClientEndpointOptions) { o.ViaPSK = "not-a-key" },
			wantErr: "tsubasa-client: tsubasa: psk must be a 32-byte base64 or 64-char hex string",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := newTestClientOptions()
			tc.apply(&options)
			_, err := NewClientEndpoint(context.Background(), nil, logger, "test", options)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func newTestServerOptions() option.TsubasaServerEndpointOptions {
	return option.TsubasaServerEndpointOptions{
		ListenOptions: option.ListenOptions{ListenPort: 15300},
		Password:      "server-test-password",
		Address:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.9.0.2/24")},
	}
}

func TestNewServerEndpointValidation(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	loopback := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	v6Loopback := badoption.Addr(netip.MustParseAddr("::1"))
	cases := []struct {
		name    string
		apply   func(*option.TsubasaServerEndpointOptions)
		wantErr string
	}{
		{
			name: "look with tls",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Look = "quic"
				o.TLS = &option.InboundTLSOptions{Enabled: true}
			},
			wantErr: "tsubasa-server: tls wraps the stream in a TLS of its own; with a look, the server opens as the look's site does",
		},
		{
			name: "look needs single transport",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Look = "quic"
				o.Transport = badoption.Listable[string]{"udp", "faketcp"}
			},
			wantErr: `look = "quic" needs a single transport, got udp, faketcp`,
		},
		{
			name: "look quic over tcp",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Look = "quic"
				o.Transport = badoption.Listable[string]{"tcp"}
			},
			wantErr: `look = "quic" is not the look of transport = "tcp", which is "tls"`,
		},
		{
			name:    "look tls over udp",
			apply:   func(o *option.TsubasaServerEndpointOptions) { o.Look = "tls" },
			wantErr: `look = "tls" is not the look of transport = "udp", which is "quic"`,
		},
		{
			name: "look with obfs",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Look = "quic"
				o.Obfs = &option.TsubasaObfsOptions{Enabled: true}
			},
			wantErr: "tsubasa-server: the QUIC look takes the obfuscation's place; set one of them",
		},
		{
			name:    "invalid max_rate",
			apply:   func(o *option.TsubasaServerEndpointOptions) { o.MaxRate = "fast" },
			wantErr: `tsubasa-server: max_rate: rate "fast"`,
		},
		{
			name:    "carry_listen without password",
			apply:   func(o *option.TsubasaServerEndpointOptions) { o.CarryListen = ":15310-15313" },
			wantErr: "tsubasa-server: carry_listen needs the password of the chain's last hop: carry_password or carry_psk",
		},
		{
			name: "carry password and psk",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.CarryListen = ":15310-15313"
				o.CarryPassword = "carry-pass"
				o.CarryPSK = tsubasa.FormatPSK(tsubasa.DerivePSKCached("carry-pass"))
			},
			wantErr: "tsubasa-server: carry_password and carry_psk are mutually exclusive",
		},
		{
			name: "carry invalid range",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.CarryListen = ":15310-15375"
				o.CarryPassword = "carry-pass"
			},
			wantErr: `tsubasa-server: carry_listen: tsubasa: listen ":15310-15375": 66 ports, and a client is told of 64 at most`,
		},
		{
			name: "carry equals server password",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.CarryListen = ":15310-15313"
				o.CarryPassword = "server-test-password"
			},
			wantErr: "tsubasa-server: carry password is one of the server's own passwords",
		},
		{
			name: "carry equals user password",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.CarryListen = ":15310-15313"
				o.CarryPassword = "user-pass"
				o.Users = []option.TsubasaServerUser{{Name: "alice", Password: "user-pass"}}
			},
			wantErr: "tsubasa-server: carry password is one of the server's own passwords",
		},
		{
			name:    "listen_port_range with listen_port",
			apply:   func(o *option.TsubasaServerEndpointOptions) { o.ListenPortRange = "15300-15303" },
			wantErr: "tsubasa-server: listen_port_range and listen_port are mutually exclusive",
		},
		{
			name: "listen_port_range invalid",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.ListenPort = 0
				o.ListenPortRange = "200-100"
			},
			wantErr: `tsubasa-server: listen_port_range: tsubasa: listen "127.0.0.1:200-100": a range of ports is FIRST-LAST, each from 1 to 65535`,
		},
		{
			name: "listen_port_range too many ports",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.ListenPort = 0
				o.ListenPortRange = "15300-15364"
			},
			wantErr: `tsubasa-server: listen_port_range: tsubasa: listen "127.0.0.1:15300-15364": 65 ports, and a client is told of 64 at most`,
		},
		{
			name: "faketcp requires non-zero port",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Transport = badoption.Listable[string]{"faketcp"}
				o.ListenPort = 0
			},
			wantErr: "tsubasa-server: faketcp transport requires a non-zero listen_port",
		},
		{
			name: "faketcp requires IPv4 listen",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Transport = badoption.Listable[string]{"faketcp"}
				o.Listen = &v6Loopback
			},
			wantErr: "tsubasa-server: faketcp transport requires an IPv4 listen address, got ::1",
		},
		{
			name: "faketcp invalid range",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Transport = badoption.Listable[string]{"faketcp"}
				o.Listen = &loopback
				o.ListenPort = 0
				o.ListenPortRange = "200-100"
			},
			wantErr: `tsubasa-server: listen_port_range: tsubasa: listen "127.0.0.1:200-100": a range of ports is FIRST-LAST, each from 1 to 65535`,
		},
		{
			name:    "look_target without look",
			apply:   func(o *option.TsubasaServerEndpointOptions) { o.LookTarget = "example.com:443" },
			wantErr: "tsubasa-server: a look's name or target without the look",
		},
		{
			name: "listen_port_range with tcp only",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Transport = badoption.Listable[string]{"tcp"}
				o.ListenPort = 0
				o.ListenPortRange = "15300-15303"
			},
			wantErr: "tsubasa-server: listen_port_range applies to the udp and faketcp transports",
		},
		{
			name: "carry_listen with tls look",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Transport = badoption.Listable[string]{"tcp"}
				o.Look = "tls"
				o.LookTarget = "example.com:443"
				o.CarryListen = ":15310-15313"
				o.CarryPassword = "carry-pass"
			},
			wantErr: `tsubasa-server: carry_listen: look "tls" is for the TCP stream transport and for fake-TCP; over UDP the look is "quic"`,
		},
		{
			name: "streams only user with address",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				o.Users = []option.TsubasaServerUser{{
					Name:        "alice",
					Password:    "alice-pass",
					Address:     badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.9.0.5/32")},
					StreamsOnly: true,
				}}
			},
			wantErr: "is served streams only and holds inner addresses",
		},
		{
			name: "streams only user without streams",
			apply: func(o *option.TsubasaServerEndpointOptions) {
				tcpDisabled := false
				o.Streams = &option.TsubasaStreamsOptions{TCP: &tcpDisabled}
				o.Users = []option.TsubasaServerUser{{
					Name:        "alice",
					Password:    "alice-pass",
					StreamsOnly: true,
				}}
			},
			wantErr: "is served streams only, and the server takes no streams: it could do nothing",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := newTestServerOptions()
			tc.apply(&options)
			_, err := NewServerEndpoint(context.Background(), nil, logger, "test", options)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestResolveServerListen(t *testing.T) {
	loopback := badoption.Addr(netip.MustParseAddr("127.0.0.1"))

	options := option.TsubasaServerEndpointOptions{
		ListenOptions:   option.ListenOptions{Listen: &loopback},
		ListenPortRange: "15300-15307",
	}
	host, portRange, fakeHost, fakeAddr, err := resolveServerListen(options, false)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	require.Equal(t, "15300-15307", portRange)
	require.Equal(t, "", fakeHost)
	require.False(t, fakeAddr.IsValid())

	options = option.TsubasaServerEndpointOptions{ListenPortRange: "15300-15307"}
	host, portRange, _, _, err = resolveServerListen(options, false)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	require.Equal(t, "15300-15307", portRange)

	options = option.TsubasaServerEndpointOptions{
		ListenOptions:   option.ListenOptions{Listen: &loopback},
		ListenPortRange: "15300-15303",
	}
	host, portRange, fakeHost, fakeAddr, err = resolveServerListen(options, true)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	require.Equal(t, "15300-15303", portRange)
	require.Equal(t, "127.0.0.1", fakeHost)
	require.False(t, fakeAddr.IsValid())

	options = option.TsubasaServerEndpointOptions{
		ListenOptions: option.ListenOptions{Listen: &loopback, ListenPort: 15300},
	}
	_, portRange, fakeHost, fakeAddr, err = resolveServerListen(options, true)
	require.NoError(t, err)
	require.Equal(t, "", portRange)
	require.Equal(t, "127.0.0.1", fakeHost)
	require.Equal(t, netip.MustParseAddrPort("127.0.0.1:15300"), fakeAddr)

	v6Any := badoption.Addr(netip.IPv6Unspecified())
	options = option.TsubasaServerEndpointOptions{
		ListenOptions: option.ListenOptions{Listen: &v6Any, ListenPort: 15300},
	}
	_, _, fakeHost, fakeAddr, err = resolveServerListen(options, true)
	require.NoError(t, err)
	require.Equal(t, "0.0.0.0", fakeHost)
	require.Equal(t, netip.MustParseAddrPort("0.0.0.0:15300"), fakeAddr)
}

func TestOptionJSONTags(t *testing.T) {
	check := func(v any, field, want string) {
		t.Helper()
		f, ok := reflect.TypeOf(v).FieldByName(field)
		require.True(t, ok, "missing field %s", field)
		require.Equal(t, want, f.Tag.Get("json"), "field %s", field)
	}
	check(option.TsubasaEndpointOptions{}, "MaxRate", "max_rate,omitempty")
	check(option.TsubasaEndpointOptions{}, "Look", "look,omitempty")
	check(option.TsubasaEndpointOptions{}, "ConnWindow", "conn_window,omitempty")
	check(option.TsubasaClientEndpointOptions{}, "LookName", "look_name,omitempty")
	check(option.TsubasaClientEndpointOptions{}, "Hop", "hop,omitempty")
	check(option.TsubasaClientEndpointOptions{}, "ServerPortRange", "server_port_range,omitempty")
	check(option.TsubasaClientEndpointOptions{}, "Via", "via,omitempty")
	check(option.TsubasaClientEndpointOptions{}, "ViaPSK", "via_psk,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "LookTarget", "look_target,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "CarryListen", "carry_listen,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "CarryPassword", "carry_password,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "CarryPSK", "carry_psk,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "ListenPortRange", "listen_port_range,omitempty")
	check(option.TsubasaServerEndpointOptions{}, "ClientToClient", "client_to_client,omitempty")
	check(option.TsubasaServerUser{}, "StreamsOnly", "streams_only,omitempty")
}
