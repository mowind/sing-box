package tsubasa

import (
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/tsubasa"
	"github.com/sagernet/sing/common/json/badoption"
)

// Link is a parsed tsubasa:// share link. Name is the link's fragment, or its
// host:port when the fragment is empty. Options holds the client endpoint
// fields the link describes.
type Link struct {
	Name    string
	Options option.TsubasaClientEndpointOptions
}

// ParseLink parses a tsubasa:// share link, including the Yamabiko/Tsubasa
// installer's extensions: obfs=quic|dtls and hop=FIRST-LAST (or off).
func ParseLink(raw string) (Link, error) {
	u, err := parseLinkURL(raw)
	if err != nil {
		return Link{}, err
	}
	if !strings.EqualFold(u.Scheme, "tsubasa") {
		return Link{}, fmt.Errorf("not a tsubasa:// link (scheme %q)", u.Scheme)
	}
	if u.Host == "" {
		return Link{}, fmt.Errorf("missing host in tsubasa:// link")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return Link{}, fmt.Errorf("server must be host:port, got %q", u.Host)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return Link{}, fmt.Errorf("bad port %q in %q", port, u.Host)
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Link{}, fmt.Errorf("malformed query in tsubasa:// link: %w", err)
	}
	transport := strings.TrimSpace(q.Get("transport"))
	if transport == "" {
		transport = "udp"
	}

	obfsPrefix := strings.TrimSpace(q.Get("obfs"))
	obfsMode, err := tsubasa.ParseObfsMode(obfsPrefix)
	if err != nil {
		return Link{}, fmt.Errorf("obfs: %w", err)
	}
	obfsEnabled := obfsMode != tsubasa.ObfsModePlain

	look := normalizeLook(q.Get("look"))
	sni := q.Get("sni")
	if sni != "" {
		if err = ValidateSNI(sni); err != nil {
			return Link{}, err
		}
	}
	via := q.Get("via")
	switch look {
	case "":
	case "quic", "tls":
		if sni == "" {
			return Link{}, fmt.Errorf("look=%s needs sni, the server name to ask for", look)
		}
		if obfsEnabled {
			return Link{}, fmt.Errorf("look=%s takes the obfuscation's place; the link has both", look)
		}
	default:
		return Link{}, fmt.Errorf("bad look %q", q.Get("look"))
	}
	if err = validateClientTransport(transport, look, via != ""); err != nil {
		return Link{}, err
	}

	var portRange tsubasa.PortRange
	hop := strings.TrimSpace(q.Get("hop"))
	if hop != "" && !strings.EqualFold(hop, "off") {
		portRange, err = tsubasa.ParsePortRange(hop)
		if err != nil {
			return Link{}, fmt.Errorf("hop: %w", err)
		}
	}

	var addresses badoption.Listable[netip.Prefix]
	if rawIP := strings.TrimSpace(q.Get("ip")); rawIP != "" {
		addresses, err = parseLinkAddresses(rawIP)
		if err != nil {
			return Link{}, fmt.Errorf("ip: %w", err)
		}
	}

	options := option.TsubasaClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     host,
			ServerPort: uint16(portNumber),
		},
		Transport: transport,
		Via:       via,
		Address:   addresses,
	}
	if u.User != nil {
		passphrase := u.User.Username()
		if suffix, ok := u.User.Password(); ok {
			passphrase += ":" + suffix
		}
		options.Password = passphrase
	}
	if look != "" {
		options.Look = look
		options.LookName = sni
	} else {
		if obfsEnabled {
			options.Obfs = &option.TsubasaObfsOptions{
				Enabled: true,
				Prefix:  obfsPrefix,
			}
		}
		switch {
		case sni != "":
			options.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: sni}
		case obfsMode == tsubasa.ObfsModeQUIC || obfsMode == tsubasa.ObfsModeDTLS:
			// The installer's self-signed links carry no SNI. Its server still
			// serves TLS on the TCP side, so leave a fallback ready.
			options.TLS = &option.OutboundTLSOptions{Enabled: true, Insecure: true}
		}
	}
	if portRange.IsSet() {
		options.ServerPortRange = portRange.String()
	}
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	return Link{Name: name, Options: options}, nil
}

// parseLinkURL parses raw without echoing the link back in errors: the
// password lives in the userinfo and relay passphrases live in the query.
func parseLinkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("malformed tsubasa:// link: %v", urlErr.Err)
		}
		return nil, errors.New("malformed tsubasa:// link")
	}
	return u, nil
}

// ValidateLookTransport reports whether look is the look of transport.
func ValidateLookTransport(look, transport string) error {
	return validateLookTransport(normalizeLook(look), transport)
}

// ValidateSNI checks that name is a DNS hostname suitable for TLS SNI: ASCII
// labels of letters, digits, and inner hyphens, at most 63 bytes per label and
// 253 bytes in all, and not an IP address.
func ValidateSNI(name string) error {
	if name == "" {
		return errors.New("sni is empty")
	}
	if len(name) > 253 {
		return fmt.Errorf("sni %q: longer than 253 bytes", name)
	}
	hasNonDigit := false
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return fmt.Errorf("sni %q: empty label", name)
		}
		if len(label) > 63 {
			return fmt.Errorf("sni %q: label %q is longer than 63 bytes", name, label)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			switch {
			case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z':
				hasNonDigit = true
			case ch >= '0' && ch <= '9':
			case ch == '-':
				if i == 0 || i == len(label)-1 {
					return fmt.Errorf("sni %q: label %q starts or ends with a hyphen", name, label)
				}
			default:
				return fmt.Errorf("sni %q: invalid character %q", name, ch)
			}
		}
	}
	if !hasNonDigit {
		return fmt.Errorf("sni %q: must be a DNS name, not an IP address", name)
	}
	return nil
}

// parseLinkAddresses parses the comma-separated CIDR list carried in a
// tsubasa:// link's ip= query parameter. When an entry is a masked IPv4
// network prefix (e.g. 10.9.0.0/24 from tsubasa-tun -multi -link), a usable
// host address is drawn from the upper part of the subnet, matching yamabiko's
// firstTunAddr.
func parseLinkAddresses(raw string) ([]netip.Prefix, error) {
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty prefix in %q", raw)
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q: %w", part, err)
		}
		if p == p.Masked() && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 29 {
			size := 1 << (32 - p.Bits())
			from := min(64, size/2)
			a := p.Addr().As4()
			binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])+uint32(from+mrand.IntN(size-1-from)))
			p = netip.PrefixFrom(netip.AddrFrom4(a), p.Bits())
		}
		if err := usableIPv4Host(p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ValidateLinkIP validates the comma-separated tunnel prefix list for a
// tsubasa:// link's ip= query parameter and returns the normalized string.
func ValidateLinkIP(raw string) (string, error) {
	parts := strings.Split(raw, ",")
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return "", fmt.Errorf("empty prefix in %q", raw)
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return "", fmt.Errorf("invalid prefix %q: %w", part, err)
		}
		if !(p == p.Masked() && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 29) {
			if err := usableIPv4Host(p); err != nil {
				return "", err
			}
		}
		normalized = append(normalized, p.String())
	}
	return strings.Join(normalized, ","), nil
}

// applyTsubasaLink fills link-derived fields in options. Non-empty fields
// already set in options take precedence; servers replaces the link's server.
func applyTsubasaLink(options *option.TsubasaClientEndpointOptions, link Link) {
	linkOptions := link.Options
	if len(options.Servers) == 0 {
		if options.Server == "" {
			options.Server = linkOptions.Server
		}
		if options.ServerPort == 0 {
			options.ServerPort = linkOptions.ServerPort
		}
	}
	if options.Password == "" && options.PSK == "" {
		options.Password = linkOptions.Password
	}
	if options.Transport == "" {
		options.Transport = linkOptions.Transport
	}
	if options.Obfs == nil {
		options.Obfs = linkOptions.Obfs
	}
	if options.TLS == nil {
		options.TLS = linkOptions.TLS
	}
	switch {
	case options.Look == "" && options.LookName == "":
		options.Look = linkOptions.Look
		options.LookName = linkOptions.LookName
	case options.Look == "":
		options.Look = linkOptions.Look
	case options.LookName == "" && normalizeLook(options.Look) != "":
		options.LookName = linkOptions.LookName
	}
	if options.ServerPortRange == "" {
		options.ServerPortRange = linkOptions.ServerPortRange
	}
	if options.Via == "" && options.ViaPSK == "" {
		options.Via = linkOptions.Via
	}
	if len(options.Address) == 0 {
		options.Address = linkOptions.Address
	}
	options.Link = ""
}
