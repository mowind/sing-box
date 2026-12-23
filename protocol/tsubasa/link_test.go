package tsubasa

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func TestParseLinkInstallerSelfSigned(t *testing.T) {
	for _, obfs := range []string{"quic", "dtls"} {
		link, err := ParseLink("tsubasa://secret@203.0.113.10:15300?obfs=" + obfs + "&hop=15000-15999#my-node")
		require.NoError(t, err, obfs)
		require.Equal(t, "my-node", link.Name)
		opts := link.Options
		require.Equal(t, "203.0.113.10", opts.Server)
		require.Equal(t, uint16(15300), opts.ServerPort)
		require.Equal(t, "secret", opts.Password)
		require.Equal(t, "udp", opts.Transport)
		require.NotNil(t, opts.Obfs)
		require.True(t, opts.Obfs.Enabled)
		require.Equal(t, obfs, opts.Obfs.Prefix)
		require.Equal(t, "15000-15999", opts.ServerPortRange)
		require.NotNil(t, opts.TLS)
		require.True(t, opts.TLS.Enabled)
		require.True(t, opts.TLS.Insecure)
		require.Empty(t, opts.TLS.ServerName)
		require.Empty(t, opts.Look)
		require.Empty(t, opts.LookName)
		require.Empty(t, opts.Via)
	}
}

func TestParseLinkWithSNI(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@example.com:8443?obfs=quic&hop=15000&sni=edge.example.com#node")
	require.NoError(t, err)
	require.Equal(t, "node", link.Name)
	require.Equal(t, "example.com", link.Options.Server)
	require.Equal(t, uint16(8443), link.Options.ServerPort)
	require.Equal(t, "15000", link.Options.ServerPortRange)
	require.Equal(t, "quic", link.Options.Obfs.Prefix)
	require.NotNil(t, link.Options.TLS)
	require.True(t, link.Options.TLS.Enabled)
	require.Equal(t, "edge.example.com", link.Options.TLS.ServerName)
	require.False(t, link.Options.TLS.Insecure)
}

func TestParseLinkTransportAndTLS(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		transport string
		sni       string
		insecure  bool
		hasTLS    bool
		hasObfs   bool
	}{
		{
			name:      "tcp without sni",
			raw:       "tsubasa://secret@host:15300?transport=tcp#name",
			transport: "tcp",
		},
		{
			name:      "tcp with sni",
			raw:       "tsubasa://secret@host:15300?transport=tcp&sni=example.com",
			transport: "tcp",
			sni:       "example.com",
			hasTLS:    true,
		},
		{
			name:      "faketcp-auto quic",
			raw:       "tsubasa://secret@host:15300?transport=faketcp-auto&obfs=quic",
			transport: "faketcp-auto",
			hasTLS:    true,
			insecure:  true,
			hasObfs:   true,
		},
		{
			name:      "auto without obfs",
			raw:       "tsubasa://secret@host:15300?transport=auto",
			transport: "auto",
		},
		{
			name:      "obfs none",
			raw:       "tsubasa://secret@host:15300?obfs=none",
			transport: "udp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link, err := ParseLink(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.transport, link.Options.Transport)
			if tc.hasTLS {
				require.NotNil(t, link.Options.TLS)
				require.True(t, link.Options.TLS.Enabled)
				require.Equal(t, tc.sni, link.Options.TLS.ServerName)
				require.Equal(t, tc.insecure, link.Options.TLS.Insecure)
			} else {
				require.Nil(t, link.Options.TLS)
			}
			if tc.hasObfs {
				require.NotNil(t, link.Options.Obfs)
				require.True(t, link.Options.Obfs.Enabled)
			} else {
				require.Nil(t, link.Options.Obfs)
			}
		})
	}
}

func TestParseLinkLook(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@host:15300?look=quic&sni=example.com")
	require.NoError(t, err)
	require.Equal(t, "quic", link.Options.Look)
	require.Equal(t, "example.com", link.Options.LookName)
	require.Nil(t, link.Options.Obfs)
	require.Nil(t, link.Options.TLS)
	require.Equal(t, "udp", link.Options.Transport)

	link, err = ParseLink("tsubasa://secret@host:15300?look=tls&sni=example.com&transport=tcp")
	require.NoError(t, err)
	require.Equal(t, "tls", link.Options.Look)
	require.Equal(t, "example.com", link.Options.LookName)
	require.Nil(t, link.Options.Obfs)
	require.Nil(t, link.Options.TLS)
	require.Equal(t, "tcp", link.Options.Transport)

	link, err = ParseLink("tsubasa://secret@host:15300?look=QUIC&sni=example.com")
	require.NoError(t, err)
	require.Equal(t, "quic", link.Options.Look)

	link, err = ParseLink("tsubasa://secret@host:15300?look=none&obfs=quic&sni=example.com")
	require.NoError(t, err)
	require.Empty(t, link.Options.Look)
	require.Empty(t, link.Options.LookName)
	require.Equal(t, "quic", link.Options.Obfs.Prefix)
	require.Equal(t, "example.com", link.Options.TLS.ServerName)
}

func TestParseLinkVia(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@host:15300?via=relaypass#name")
	require.NoError(t, err)
	require.Equal(t, "relaypass", link.Options.Via)
	require.Equal(t, "udp", link.Options.Transport)

	link, err = ParseLink("tsubasa://secret@host:15300?transport=faketcp-auto&via=relaypass")
	require.NoError(t, err)
	require.Equal(t, "relaypass", link.Options.Via)
	require.Equal(t, "faketcp-auto", link.Options.Transport)

	_, err = ParseLink("tsubasa://secret@host:15300?transport=tcp&via=relaypass")
	require.EqualError(t, err, "via is a chain of relays, which carries datagrams: not over transport=tcp")
}

func TestParseLinkUserInfoAndName(t *testing.T) {
	link, err := ParseLink("tsubasa://host:15300")
	require.NoError(t, err)
	require.Empty(t, link.Options.Password)
	require.Equal(t, "host:15300", link.Name)

	link, err = ParseLink("tsubasa://secret@host:15300")
	require.NoError(t, err)
	require.Equal(t, "secret", link.Options.Password)

	link, err = ParseLink("tsubasa://secret:extra@host:15300")
	require.NoError(t, err)
	require.Equal(t, "secret:extra", link.Options.Password)

	link, err = ParseLink("tsubasa://secret@[2001:db8::1]:15300#v6")
	require.NoError(t, err)
	require.Equal(t, "2001:db8::1", link.Options.Server)
	require.Equal(t, uint16(15300), link.Options.ServerPort)
	require.Equal(t, "v6", link.Name)

	link, err = ParseLink("tsubasa://secret@[2001:db8::1]:15300")
	require.NoError(t, err)
	require.Equal(t, "[2001:db8::1]:15300", link.Name)

	link, err = ParseLink("  tsubasa://secret@example.com:15300#spaced  ")
	require.NoError(t, err)
	require.Equal(t, "spaced", link.Name)
}

func TestParseLinkHop(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@host:15300?hop=off")
	require.NoError(t, err)
	require.Empty(t, link.Options.ServerPortRange)

	link, err = ParseLink("tsubasa://secret@host:15300?hop=OFF")
	require.NoError(t, err)
	require.Empty(t, link.Options.ServerPortRange)

	link, err = ParseLink("tsubasa://secret@host:15300?hop=15000")
	require.NoError(t, err)
	require.Equal(t, "15000", link.Options.ServerPortRange)

	_, err = ParseLink("tsubasa://secret@host:15300?hop=200-100")
	require.EqualError(t, err, `hop: port range "200-100": want FIRST-LAST, each from 1 to 65535`)

	_, err = ParseLink("tsubasa://secret@host:15300?hop=abc")
	require.EqualError(t, err, `hop: port range "abc": want FIRST-LAST, each from 1 to 65535`)
}

func TestParseLinkErrors(t *testing.T) {
	cases := []struct {
		raw string
		err string
	}{
		{"http://host:15300", `not a tsubasa:// link (scheme "http")`},
		{"tsubasa://", `missing host in tsubasa:// link`},
		{"tsubasa://host", `server must be host:port, got "host"`},
		{"tsubasa://host:0", `bad port "0" in "host:0"`},
		{"tsubasa://host:70000", `bad port "70000" in "host:70000"`},
		{"tsubasa://host:abc", `invalid port ":abc" after host`},
		{"tsubasa://host:15300?transport=carrier", `bad transport "carrier"`},
		{"tsubasa://host:15300?obfs=bogus", "obfs: tsubasa: invalid obfs prefix: bogus"},
		{"tsubasa://host:15300?look=quic", "look=quic needs sni, the server name to ask for"},
		{"tsubasa://host:15300?look=quic&sni=x&obfs=quic", "look=quic takes the obfuscation's place; the link has both"},
		{"tsubasa://host:15300?look=quic&sni=x&transport=tcp", `look = "quic" is not the look of transport = "tcp", which is "tls"`},
		{"tsubasa://host:15300?look=bogus", `bad look "bogus"`},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			_, err := ParseLink(tc.raw)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.err)
		})
	}
}

func TestParseLinkRejectsMalformedQuery(t *testing.T) {
	cases := []string{
		"tsubasa://demo-pass@localhost:443?transport=auto&obfs=quic&sni=bad%XY",
		"tsubasa://demo-pass@localhost:443?hop=15000-15999&hop=bad%XY",
		"tsubasa://demo-pass@localhost:443?via=demo-relay&x=%ZZ",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseLink(raw)
			require.Error(t, err)
			require.Contains(t, err.Error(), "malformed query in tsubasa:// link")
			require.NotContains(t, err.Error(), "demo-pass")
			require.NotContains(t, err.Error(), "demo-relay")
		})
	}
}

func TestParseLinkErrorsDoNotLeakCredentials(t *testing.T) {
	cases := []string{
		"tsubasa://demo-pass@localhost:bad?via=demo-relay",
		"tsubasa://demo-pass@[bad?via=demo-relay",
		"tsubasa://demo-pass@?via=demo-relay",
		"tsubasa://demo-pass@localhost:443?via=demo-relay&x=%ZZ",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseLink(raw)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "demo-pass")
			require.NotContains(t, err.Error(), "demo-relay")
		})
	}
}

func TestValidateClientTransport(t *testing.T) {
	require.NoError(t, ValidateClientTransport("", "", ""))
	require.NoError(t, ValidateClientTransport("udp", "quic", "relay"))
	require.NoError(t, ValidateClientTransport("tcp", "tls", ""))
	require.ErrorContains(t, ValidateClientTransport("tcp", "", "relay"), "via is a chain of relays")
	require.ErrorContains(t, ValidateClientTransport("bogus", "", ""), `bad transport "bogus"`)
}

func TestValidateLookTransportHelper(t *testing.T) {
	require.NoError(t, ValidateLookTransport("QUIC", "udp"))
	require.NoError(t, ValidateLookTransport("tls", "faketcp"))
	require.ErrorContains(t, ValidateLookTransport("quic", "tcp"), `look = "quic" is not the look of transport = "tcp"`)
}

func TestApplyTsubasaLink(t *testing.T) {
	link, err := ParseLink("tsubasa://linkpass@link.example.com:15301?transport=faketcp-auto&obfs=quic&sni=edge.example.com&hop=16000-16010&via=relaypass")
	require.NoError(t, err)

	var options option.TsubasaClientEndpointOptions
	options.Link = "tsubasa://linkpass@link.example.com:15301"
	applyTsubasaLink(&options, link)
	require.Empty(t, options.Link)
	require.Equal(t, "link.example.com", options.Server)
	require.Equal(t, uint16(15301), options.ServerPort)
	require.Equal(t, "linkpass", options.Password)
	require.Equal(t, "faketcp-auto", options.Transport)
	require.Equal(t, "quic", options.Obfs.Prefix)
	require.Equal(t, "edge.example.com", options.TLS.ServerName)
	require.Equal(t, "16000-16010", options.ServerPortRange)
	require.Equal(t, "relaypass", options.Via)
}

func TestApplyTsubasaLinkExplicitWins(t *testing.T) {
	link, err := ParseLink("tsubasa://linkpass@link.example.com:15301?transport=udp&obfs=quic&hop=16000-16010&via=relaypass")
	require.NoError(t, err)

	options := option.TsubasaClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: "explicit.example.com", ServerPort: 443},
		Password:      "explicit-pass",
		Transport:     "tcp",
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{
			Obfs: &option.TsubasaObfsOptions{Enabled: true, Prefix: "tls"},
		},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "explicit.example.com"},
		},
		ServerPortRange: "17000-17001",
		Via:             "explicit-via",
		Link:            "tsubasa://linkpass@link.example.com:15301",
	}
	applyTsubasaLink(&options, link)
	require.Empty(t, options.Link)
	require.Equal(t, "explicit.example.com", options.Server)
	require.Equal(t, uint16(443), options.ServerPort)
	require.Equal(t, "explicit-pass", options.Password)
	require.Equal(t, "tcp", options.Transport)
	require.Equal(t, "tls", options.Obfs.Prefix)
	require.Equal(t, "explicit.example.com", options.TLS.ServerName)
	require.Equal(t, "17000-17001", options.ServerPortRange)
	require.Equal(t, "explicit-via", options.Via)
}

func TestApplyTsubasaLinkServersAndPSK(t *testing.T) {
	link, err := ParseLink("tsubasa://linkpass@link.example.com:15301?obfs=quic")
	require.NoError(t, err)

	options := option.TsubasaClientEndpointOptions{
		Servers: []option.ServerOptions{{Server: "one.example.com", ServerPort: 15300}},
		PSK:     "some-psk",
	}
	applyTsubasaLink(&options, link)
	require.Empty(t, options.Server)
	require.Zero(t, options.ServerPort)
	require.Empty(t, options.Password)
	require.Equal(t, "some-psk", options.PSK)
	require.NotNil(t, options.Obfs)
	require.NotNil(t, options.TLS)
	require.True(t, options.TLS.Insecure)
}

func TestApplyTsubasaLinkLookMerge(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@host:15300?look=quic&sni=link.example.com")
	require.NoError(t, err)

	options := option.TsubasaClientEndpointOptions{}
	applyTsubasaLink(&options, link)
	require.Equal(t, "quic", options.Look)
	require.Equal(t, "link.example.com", options.LookName)

	options = option.TsubasaClientEndpointOptions{
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{Look: "tls"},
	}
	applyTsubasaLink(&options, link)
	require.Equal(t, "tls", options.Look)
	require.Equal(t, "link.example.com", options.LookName)

	options = option.TsubasaClientEndpointOptions{
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{Look: "none"},
	}
	applyTsubasaLink(&options, link)
	require.Equal(t, "none", options.Look)
	require.Empty(t, options.LookName)

	options = option.TsubasaClientEndpointOptions{LookName: "explicit.example.com"}
	applyTsubasaLink(&options, link)
	require.Equal(t, "quic", options.Look)
	require.Equal(t, "explicit.example.com", options.LookName)

	plainLink, err := ParseLink("tsubasa://secret@host:15300")
	require.NoError(t, err)
	options = option.TsubasaClientEndpointOptions{
		TsubasaEndpointOptions: option.TsubasaEndpointOptions{Look: "quic"},
	}
	applyTsubasaLink(&options, plainLink)
	require.Equal(t, "quic", options.Look)
	require.Empty(t, options.LookName)
}

func TestNewClientEndpointLinkErrors(t *testing.T) {
	logger := log.NewNOPFactory().Logger()

	options := option.TsubasaClientEndpointOptions{Link: "http://host:15300"}
	_, err := NewClientEndpoint(context.Background(), nil, logger, "test", options)
	require.ErrorContains(t, err, `client: link: not a tsubasa:// link (scheme "http")`)

	options = option.TsubasaClientEndpointOptions{Link: "tsubasa://host:15300"}
	_, err = NewClientEndpoint(context.Background(), nil, logger, "test", options)
	require.ErrorContains(t, err, "client: missing password or psk")
}

func TestValidateSNI(t *testing.T) {
	valid := []string{
		"example.com",
		"edge.example.com",
		"a",
		"localhost",
		"xn--bcher-kva.example",
		"A.Example.COM",
		"a-b.c",
		"123.example.com",
		"3com.com",
	}
	for _, name := range valid {
		require.NoError(t, ValidateSNI(name), name)
	}
	longLabel := strings.Repeat("a", 64)
	longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)
	invalid := []string{
		"",
		" ",
		"example.com.",
		".example.com",
		"example..com",
		"-example.com",
		"example-.com",
		"exa_mple.com",
		"exa mple.com",
		"exa\tmple.com",
		"192.0.2.1",
		"2001:db8::1",
		"[2001:db8::1]",
		"*.example.com",
		"example.com/path",
		"例え.com",
		longLabel,
		longName,
		"123",
	}
	for _, name := range invalid {
		require.Error(t, ValidateSNI(name), name)
	}
}

func TestParseLinkRejectsInvalidSNI(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"tsubasa://secret@host:15300?obfs=quic&sni=bad%20name", "sni \"bad name\": invalid character"},
		{"tsubasa://secret@host:15300?sni=192.0.2.1", "sni \"192.0.2.1\": must be a DNS name, not an IP address"},
		{"tsubasa://secret@host:15300?look=quic&sni=-bad.example.com", "starts or ends with a hyphen"},
		{"tsubasa://secret@host:15300?sni=example.com.", "empty label"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			_, err := ParseLink(tc.raw)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestNewClientEndpointRejectsInvalidLookName(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	options := option.TsubasaClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: "example.com", ServerPort: 15300},
		Password:      "secret",
		LookName:      "bad name",
	}
	options.Look = "quic"
	_, err := NewClientEndpoint(context.Background(), nil, logger, "test", options)
	require.ErrorContains(t, err, "client: look_name")
	require.ErrorContains(t, err, "invalid character")
}

func TestParseLinkIP(t *testing.T) {
	link, err := ParseLink("tsubasa://secret@host:15300?ip=10.9.0.5/24,fd00::5/64#node")
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.9.0.5/24"),
		netip.MustParsePrefix("fd00::5/64"),
	}, []netip.Prefix(link.Options.Address))

	// Masked IPv4 network (as produced by tsubasa-tun -multi -link) draws a
	// usable host address inside the subnet.
	link, err = ParseLink("tsubasa://secret@host:15300?ip=10.9.0.0/24")
	require.NoError(t, err)
	require.Len(t, link.Options.Address, 1)
	p := link.Options.Address[0]
	require.Equal(t, 24, p.Bits())
	require.True(t, netip.MustParsePrefix("10.9.0.0/24").Contains(p.Addr()))
	require.NotEqual(t, netip.MustParseAddr("10.9.0.0"), p.Addr())
	require.NotEqual(t, netip.MustParseAddr("10.9.0.255"), p.Addr())
	require.NoError(t, usableIPv4Host(p))

	// Explicit address overrides link ip=.
	opts := option.TsubasaClientEndpointOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")},
	}
	applyTsubasaLink(&opts, link)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}, []netip.Prefix(opts.Address))

	// Empty address inherits link ip=.
	var inherited option.TsubasaClientEndpointOptions
	applyTsubasaLink(&inherited, link)
	require.Equal(t, []netip.Prefix{p}, []netip.Prefix(inherited.Address))

	// Invalid / broadcast ip= rejected.
	_, err = ParseLink("tsubasa://secret@host:15300?ip=10.9.0.255/24")
	require.ErrorContains(t, err, "broadcast")
	_, err = ParseLink("tsubasa://secret@host:15300?ip=not-a-prefix")
	require.ErrorContains(t, err, "invalid prefix")
}
