package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	protocoltsubasa "github.com/sagernet/sing-box/protocol/tsubasa"
	"github.com/sagernet/sing-box/transport/tsubasa"

	"github.com/spf13/cobra"
)

var tsubasaOutputHex bool

var (
	tsubasaLinkServer      string
	tsubasaLinkPassword    string
	tsubasaLinkTransport   string
	tsubasaLinkObfs        string
	tsubasaLinkSNI         string
	tsubasaLinkLook        string
	tsubasaLinkVia         string
	tsubasaLinkName        string
	tsubasaLinkHop         string
	tsubasaLinkIP          string
	tsubasaConfigTag       string
	tsubasaConfigTransport string
)

var commandGenerateTsubasaPSK = &cobra.Command{
	Use:   "tsubasa-psk [password]",
	Short: "Generate or derive Tsubasa pre-shared key",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTsubasaPSK(args)
		if err != nil {
			log.Fatal(err)
		}
	},
}

var commandGenerateTsubasaLink = &cobra.Command{
	Use:   "tsubasa-link",
	Short: "Generate a Tsubasa share link",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTsubasaLink()
		if err != nil {
			log.Fatal(err)
		}
	},
}

var commandGenerateTsubasaConfig = &cobra.Command{
	Use:   "tsubasa-config [link]",
	Short: "Generate a Tsubasa client endpoint configuration from a share link",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		err := generateTsubasaConfig(args[0])
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandGenerateTsubasaPSK.Flags().BoolVar(&tsubasaOutputHex, "hex", false, "Output hex string instead of base64")
	commandGenerate.AddCommand(commandGenerateTsubasaPSK)

	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkServer, "server", "", "Server address, host:port")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkPassword, "password", "", "Pre-shared passphrase")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkTransport, "transport", "udp", "Transport: udp, tcp, auto, faketcp, or faketcp-auto")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkObfs, "obfs", "none", "Outer obfuscation prefix: none, tls, quic, or dtls")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkSNI, "sni", "", "Server name asked for by the look (or TLS)")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkLook, "look", "", "Browser handshake a session opens as: quic or tls")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkVia, "via", "", "Password of the chain of relays that carries the session")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkName, "name", "", "Link name; defaults to server")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkHop, "hop", "", "UDP port range for port hopping, e.g. 15000-15999, or off")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkIP, "ip", "", "Tunnel address(es), e.g. 10.9.0.5/24 or 10.9.0.5/24,fd00::5/64")
	commandGenerate.AddCommand(commandGenerateTsubasaLink)

	commandGenerateTsubasaConfig.Flags().StringVar(&tsubasaConfigTag, "tag", "", "Endpoint tag; defaults to the link name")
	commandGenerateTsubasaConfig.Flags().StringVar(&tsubasaConfigTransport, "transport", "", "Override the transport: udp, tcp, auto, faketcp, or faketcp-auto")
	commandGenerate.AddCommand(commandGenerateTsubasaConfig)
}

func generateTsubasaPSK(args []string) error {
	var psk []byte
	if len(args) == 1 {
		psk = tsubasa.DerivePSK(args[0])
	} else {
		psk = make([]byte, tsubasa.PSKSize)
		if _, err := rand.Read(psk); err != nil {
			return err
		}
	}
	if tsubasaOutputHex {
		_, err := os.Stdout.WriteString(hex.EncodeToString(psk) + "\n")
		return err
	}
	_, err := os.Stdout.WriteString(tsubasa.FormatPSK(psk) + "\n")
	return err
}

// generateTsubasaLink renders a tsubasa:// share link in the format of
// yamabiko's Node.URI, plus the installer's obfs and hop extensions and
// sing-box's auto transport, validating the transport, obfuscation, and look
// rules.
func generateTsubasaLink() error {
	server := strings.TrimSpace(tsubasaLinkServer)
	password := tsubasaLinkPassword
	transport := strings.ToLower(strings.TrimSpace(tsubasaLinkTransport))
	obfsPrefix := strings.ToLower(strings.TrimSpace(tsubasaLinkObfs))
	sni := tsubasaLinkSNI
	look := strings.ToLower(strings.TrimSpace(tsubasaLinkLook))
	via := tsubasaLinkVia
	name := tsubasaLinkName

	host, port, err := net.SplitHostPort(server)
	if err != nil || host == "" {
		return fmt.Errorf("tsubasa-link: server must be host:port, got %q", server)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber <= 0 || portNumber > 0xFFFF {
		return fmt.Errorf("tsubasa-link: bad port %q in %q", port, server)
	}
	if transport == "" {
		transport = "udp"
	}
	if look == "none" {
		look = ""
	}
	if err = protocoltsubasa.ValidateClientTransport(transport, look, via); err != nil {
		return fmt.Errorf("tsubasa-link: %w", err)
	}
	switch obfsPrefix {
	case "", "none", "tls", "quic", "dtls":
	default:
		return fmt.Errorf("tsubasa-link: bad obfs %q", obfsPrefix)
	}
	obfs := obfsPrefix != "" && obfsPrefix != "none"
	hop := strings.TrimSpace(tsubasaLinkHop)
	var hopRange tsubasa.PortRange
	if hop != "" && !strings.EqualFold(hop, "off") {
		hopRange, err = tsubasa.ParsePortRange(hop)
		if err != nil {
			return fmt.Errorf("tsubasa-link: hop: %w", err)
		}
	}
	if sni != "" {
		if err = protocoltsubasa.ValidateSNI(sni); err != nil {
			return fmt.Errorf("tsubasa-link: %w", err)
		}
	}
	linkIP := strings.TrimSpace(tsubasaLinkIP)
	if linkIP != "" {
		linkIP, err = protocoltsubasa.ValidateLinkIP(linkIP)
		if err != nil {
			return fmt.Errorf("tsubasa-link: ip: %w", err)
		}
	}
	if look != "" {
		switch {
		case sni == "":
			return fmt.Errorf("tsubasa-link: look=%s needs sni, the server name to ask for", look)
		case obfs:
			return fmt.Errorf("tsubasa-link: look=%s takes the obfuscation's place; the link has both", look)
		}
	}
	if name == "" {
		name = server
	}
	u := url.URL{Scheme: "tsubasa", Host: server, Fragment: name}
	if password != "" {
		u.User = url.User(password)
	}
	q := url.Values{}
	if transport != "" && transport != "udp" {
		q.Set("transport", transport)
	}
	if obfs {
		p := obfsPrefix
		if p == "" {
			p = "tls"
		}
		q.Set("obfs", p)
	}
	if hopRange.IsSet() {
		q.Set("hop", hopRange.String())
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	if look != "" {
		q.Set("look", look)
	}
	if via != "" {
		q.Set("via", via)
	}
	if linkIP != "" {
		q.Set("ip", linkIP)
	}
	u.RawQuery = q.Encode()
	_, err = os.Stdout.WriteString(u.String() + "\n")
	return err
}

type tsubasaConfigOutput struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
	option.TsubasaClientEndpointOptions
}

// generateTsubasaConfig turns a tsubasa:// share link into a client endpoint
// configuration, letting explicit flags override the link's fields.
func generateTsubasaConfig(rawLink string) error {
	link, err := protocoltsubasa.ParseLink(rawLink)
	if err != nil {
		return fmt.Errorf("tsubasa-config: %w", err)
	}
	if link.Options.Password == "" && link.Options.PSK == "" {
		return fmt.Errorf("tsubasa-config: link has no password")
	}
	if tsubasaConfigTransport != "" {
		link.Options.Transport = strings.TrimSpace(tsubasaConfigTransport)
	}
	if err = protocoltsubasa.ValidateClientTransport(link.Options.Transport, link.Options.Look, link.Options.Via); err != nil {
		return fmt.Errorf("tsubasa-config: %w", err)
	}
	tag := tsubasaConfigTag
	if tag == "" {
		tag = link.Name
	}
	if tag == "" {
		tag = "tsubasa-out"
	}
	output := tsubasaConfigOutput{
		Type:                         C.TypeTsubasaClient,
		Tag:                          tag,
		TsubasaClientEndpointOptions: link.Options,
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(data, '\n'))
	return err
}
