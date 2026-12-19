package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/tsubasa"

	"github.com/spf13/cobra"
)

var tsubasaOutputHex bool

var (
	tsubasaLinkServer    string
	tsubasaLinkPassword  string
	tsubasaLinkTransport string
	tsubasaLinkObfs      string
	tsubasaLinkSNI       string
	tsubasaLinkLook      string
	tsubasaLinkVia       string
	tsubasaLinkName      string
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

func init() {
	commandGenerateTsubasaPSK.Flags().BoolVar(&tsubasaOutputHex, "hex", false, "Output hex string instead of base64")
	commandGenerate.AddCommand(commandGenerateTsubasaPSK)

	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkServer, "server", "", "Server address, host:port")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkPassword, "password", "", "Pre-shared passphrase")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkTransport, "transport", "udp", "Transport: udp, tcp, faketcp, or faketcp-auto")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkObfs, "obfs", "none", "Outer obfuscation prefix: none or tls")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkSNI, "sni", "", "Server name asked for by the look (or TLS)")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkLook, "look", "", "Browser handshake a session opens as: quic or tls")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkVia, "via", "", "Password of the chain of relays that carries the session")
	commandGenerateTsubasaLink.Flags().StringVar(&tsubasaLinkName, "name", "", "Link name; defaults to server")
	commandGenerate.AddCommand(commandGenerateTsubasaLink)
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
// yamabiko's Node.URI, validating the transport, obfuscation, and look rules.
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
	switch transport {
	case "udp", "tcp", "faketcp", "faketcp-auto":
	default:
		return fmt.Errorf("tsubasa-link: bad transport %q", transport)
	}
	if via != "" && transport == "tcp" {
		return fmt.Errorf("tsubasa-link: via is a chain of relays, which carries datagrams: not over transport=tcp")
	}
	switch obfsPrefix {
	case "", "none", "tls":
	default:
		return fmt.Errorf("tsubasa-link: bad obfs %q", obfsPrefix)
	}
	obfs := obfsPrefix != "" && obfsPrefix != "none"
	if look == "none" {
		look = ""
	}
	switch look {
	case "":
	case "quic", "tls":
		transports := map[string][]string{"quic": {"udp", "faketcp-auto"}, "tls": {"tcp", "faketcp"}}[look]
		switch {
		case sni == "":
			return fmt.Errorf("tsubasa-link: look=%s needs sni, the server name to ask for", look)
		case !slices.Contains(transports, transport):
			return fmt.Errorf("tsubasa-link: look=%s is for the transports %v, not %q", look, transports, transport)
		case obfs:
			return fmt.Errorf("tsubasa-link: look=%s takes the obfuscation's place; the link has both", look)
		}
	default:
		return fmt.Errorf("tsubasa-link: bad look %q", look)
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
	if sni != "" {
		q.Set("sni", sni)
	}
	if look != "" {
		q.Set("look", look)
	}
	if via != "" {
		q.Set("via", via)
	}
	u.RawQuery = q.Encode()
	_, err = os.Stdout.WriteString(u.String() + "\n")
	return err
}
