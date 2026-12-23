package main

import (
	"encoding/json"
	"os"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/stretchr/testify/require"
)

func captureTsubasaStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = old }()
	fnErr := fn()
	require.NoError(t, f.Close())
	data, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	return string(data), fnErr
}

func saveTsubasaLinkGlobals(t *testing.T) {
	t.Helper()
	oldServer := tsubasaLinkServer
	oldPassword := tsubasaLinkPassword
	oldTransport := tsubasaLinkTransport
	oldObfs := tsubasaLinkObfs
	oldSNI := tsubasaLinkSNI
	oldLook := tsubasaLinkLook
	oldVia := tsubasaLinkVia
	oldName := tsubasaLinkName
	oldHop := tsubasaLinkHop
	oldIP := tsubasaLinkIP
	oldTag := tsubasaConfigTag
	oldConfigTransport := tsubasaConfigTransport
	t.Cleanup(func() {
		tsubasaLinkServer = oldServer
		tsubasaLinkPassword = oldPassword
		tsubasaLinkTransport = oldTransport
		tsubasaLinkObfs = oldObfs
		tsubasaLinkSNI = oldSNI
		tsubasaLinkLook = oldLook
		tsubasaLinkVia = oldVia
		tsubasaLinkName = oldName
		tsubasaLinkHop = oldHop
		tsubasaLinkIP = oldIP
		tsubasaConfigTag = oldTag
		tsubasaConfigTransport = oldConfigTransport
	})
}

func TestGenerateTsubasaConfig(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaConfigTag = ""
	tsubasaConfigTransport = ""

	out, err := captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@example.com:15300?obfs=quic&hop=15000-15999&sni=edge.example.com#node")
	})
	require.NoError(t, err)
	require.True(t, len(out) > 0 && out[len(out)-1] == '\n')

	var config map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &config))
	require.Equal(t, C.TypeTsubasaClient, config["type"])
	require.Equal(t, "node", config["tag"])
	require.Equal(t, "example.com", config["server"])
	require.Equal(t, float64(15300), config["server_port"])
	require.Equal(t, "secret", config["password"])
	require.Equal(t, "udp", config["transport"])
	require.Equal(t, "15000-15999", config["server_port_range"])
	obfs, ok := config["obfs"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, obfs["enabled"])
	require.Equal(t, "quic", obfs["prefix"])
	tls, ok := config["tls"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, tls["enabled"])
	require.Equal(t, "edge.example.com", tls["server_name"])
	_, hasInsecure := tls["insecure"]
	require.False(t, hasInsecure)
}

func TestGenerateTsubasaConfigOverrides(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaConfigTag = "my-tag"
	tsubasaConfigTransport = "auto"

	out, err := captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@203.0.113.10:15300?obfs=quic&hop=15000-15999")
	})
	require.NoError(t, err)

	var config map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &config))
	require.Equal(t, "my-tag", config["tag"])
	require.Equal(t, "auto", config["transport"])
	tls, ok := config["tls"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, tls["insecure"])
	_, hasServerName := tls["server_name"]
	require.False(t, hasServerName)
}

func TestGenerateTsubasaConfigErrors(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaConfigTag = ""
	tsubasaConfigTransport = ""

	_, err := captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("http://host:15300")
	})
	require.ErrorContains(t, err, `config: not a tsubasa:// link (scheme "http")`)

	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://host:15300")
	})
	require.ErrorContains(t, err, "config: link has no password")

	tsubasaConfigTransport = "bogus"
	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@host:15300")
	})
	require.ErrorContains(t, err, `config: bad transport "bogus"`)

	tsubasaConfigTransport = "tcp"
	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@host:15300?look=quic&sni=example.com")
	})
	require.ErrorContains(t, err, `config: look = "quic" is not the look of transport = "tcp", which is "tls"`)

	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@host:15300?via=relaypass")
	})
	require.ErrorContains(t, err, "config: via is a chain of relays, which carries datagrams: not over transport=tcp")

	tsubasaConfigTransport = ""
	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@host:15300?sni=bad%XY")
	})
	require.ErrorContains(t, err, "config: malformed query in tsubasa:// link")
	require.NotContains(t, err.Error(), "secret")

	_, err = captureTsubasaStdout(t, func() error {
		return generateTsubasaConfig("tsubasa://secret@host:15300?sni=bad%20name")
	})
	require.ErrorContains(t, err, `config: sni "bad name": invalid character`)
	require.NotContains(t, err.Error(), "secret")
}

func TestGenerateTsubasaLinkHop(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaLinkServer = "example.com:15300"
	tsubasaLinkPassword = "secret"
	tsubasaLinkTransport = "udp"
	tsubasaLinkObfs = "quic"
	tsubasaLinkSNI = "edge.example.com"
	tsubasaLinkLook = ""
	tsubasaLinkVia = ""
	tsubasaLinkName = "node"

	tsubasaLinkHop = "15000-15999"
	out, err := captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Equal(t, "tsubasa://secret@example.com:15300?hop=15000-15999&obfs=quic&sni=edge.example.com#node\n", out)

	tsubasaLinkHop = "15300"
	out, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Equal(t, "tsubasa://secret@example.com:15300?hop=15300&obfs=quic&sni=edge.example.com#node\n", out)

	tsubasaLinkHop = "off"
	out, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Equal(t, "tsubasa://secret@example.com:15300?obfs=quic&sni=edge.example.com#node\n", out)

	tsubasaLinkHop = "200-100"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, `link: hop: port range "200-100": want FIRST-LAST, each from 1 to 65535`)
}

func TestGenerateTsubasaLinkAutoTransport(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaLinkServer = "example.com:15300"
	tsubasaLinkPassword = "secret"
	tsubasaLinkTransport = "auto"
	tsubasaLinkObfs = "quic"
	tsubasaLinkSNI = "edge.example.com"
	tsubasaLinkLook = ""
	tsubasaLinkVia = ""
	tsubasaLinkName = "node"
	tsubasaLinkHop = ""

	out, err := captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Equal(t, "tsubasa://secret@example.com:15300?obfs=quic&sni=edge.example.com&transport=auto#node\n", out)

	tsubasaLinkLook = "quic"
	tsubasaLinkObfs = "none"
	out, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Equal(t, "tsubasa://secret@example.com:15300?look=quic&sni=edge.example.com&transport=auto#node\n", out)
}

func TestGenerateTsubasaLinkValidation(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaLinkServer = "example.com:15300"
	tsubasaLinkPassword = "secret"
	tsubasaLinkObfs = "none"
	tsubasaLinkSNI = "edge.example.com"
	tsubasaLinkLook = ""
	tsubasaLinkVia = ""
	tsubasaLinkName = ""
	tsubasaLinkHop = ""

	tsubasaLinkTransport = "bogus"
	_, err := captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, `link: bad transport "bogus"`)

	tsubasaLinkTransport = "auto"
	tsubasaLinkLook = "tls"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, `link: look = "tls" is not the look of transport = "auto", which is "quic"`)

	tsubasaLinkTransport = "tcp"
	tsubasaLinkLook = ""
	tsubasaLinkVia = "relaypass"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, "link: via is a chain of relays, which carries datagrams: not over transport=tcp")

	tsubasaLinkTransport = "auto"
	tsubasaLinkVia = ""
	tsubasaLinkLook = "quic"
	tsubasaLinkSNI = "bad name"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, `link: sni "bad name": invalid character`)

	tsubasaLinkLook = "quic"
	tsubasaLinkSNI = ""
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, "link: look=quic needs sni, the server name to ask for")

	tsubasaLinkLook = "quic"
	tsubasaLinkSNI = "edge.example.com"
	tsubasaLinkObfs = "quic"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, "link: look=quic takes the obfuscation's place; the link has both")
}

func TestGenerateTsubasaLinkIP(t *testing.T) {
	saveTsubasaLinkGlobals(t)
	tsubasaLinkServer = "example.com:15300"
	tsubasaLinkPassword = "secret"
	tsubasaLinkTransport = "udp"
	tsubasaLinkObfs = "tls"
	tsubasaLinkSNI = ""
	tsubasaLinkLook = ""
	tsubasaLinkVia = ""
	tsubasaLinkName = "node"
	tsubasaLinkHop = ""

	tsubasaLinkIP = "10.9.0.5/24,fd00::5/64"
	out, err := captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Contains(t, out, "ip=10.9.0.5%2F24%2Cfd00%3A%3A5%2F64")

	tsubasaLinkIP = "10.9.0.0/24"
	out, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.NoError(t, err)
	require.Contains(t, out, "ip=10.9.0.0%2F24")

	tsubasaLinkIP = "10.9.0.255/24"
	_, err = captureTsubasaStdout(t, generateTsubasaLink)
	require.ErrorContains(t, err, "broadcast")
}
