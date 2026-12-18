package faketcp

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEndpointHandshakeDataAndReset(t *testing.T) {
	lip := [4]byte{10, 0, 0, 2}
	rip := [4]byte{203, 0, 113, 5}
	cli := NewEndpoint(lip, 40000, rip, 443, 1000, false)
	srv := NewEndpoint(rip, 443, lip, 40000, 9000, true)

	syn := cli.Open()
	require.NotNil(t, syn)
	require.False(t, cli.Established())

	send, deliver := srv.OnPacket(syn)
	require.Len(t, send, 1)
	require.Empty(t, deliver)

	send2, deliver2 := cli.OnPacket(send[0])
	require.Len(t, send2, 1)
	require.Empty(t, deliver2)
	require.True(t, cli.Established())

	_, _ = srv.OnPacket(send2[0])
	require.True(t, srv.Established())

	payload := []byte("hello-tsubasa-faketcp")
	pkt := cli.Seal(payload)
	require.NotNil(t, pkt)
	_, recv := srv.OnPacket(pkt)
	require.Len(t, recv, 1)
	require.True(t, bytes.Equal(payload, recv[0]))

	// Corrupt checksum must be dropped.
	corrupt := append([]byte(nil), pkt...)
	corrupt[len(corrupt)-1] ^= 0xFF
	_, recvBad := srv.OnPacket(corrupt)
	require.Empty(t, recvBad)

	// Oversized payload is refused.
	require.Nil(t, cli.Seal(make([]byte, MaxPayload+1)))

	// RST closes endpoint.
	rst := cli.Reset()
	require.NotNil(t, rst)
	_, _ = srv.OnPacket(rst)
	require.False(t, srv.Established())
}

func TestIPTablesRSTOwnership(t *testing.T) {
	origExec := iptablesExec
	defer func() { iptablesExec = origExec }()

	var calls [][]string
	hasRule := true
	iptablesExec = func(args ...string) ([]byte, error) {
		cp := append([]string(nil), args...)
		calls = append(calls, cp)
		if len(args) > 1 && args[1] == "-C" {
			if hasRule {
				return nil, nil
			}
			return nil, errors.New("no matching rule")
		}
		return nil, nil
	}

	// Pre-existing rule: owned=false (should not insert or delete on Close).
	owned, err := addRSTDrop(8443)
	require.NoError(t, err)
	require.False(t, owned)
	require.Len(t, calls, 1)
	require.Equal(t, "-C", calls[0][1])

	// Missing rule: owned=true (-C miss -> -I insert -> -D cleanup).
	calls = nil
	hasRule = false
	owned, err = addRSTDrop(8443)
	require.NoError(t, err)
	require.True(t, owned)
	require.Len(t, calls, 2)
	require.Equal(t, "-C", calls[0][1])
	require.Equal(t, "-I", calls[1][1])
	require.Contains(t, calls[1], rstDropComment)

	require.NoError(t, delRSTDrop(8443))
	require.Len(t, calls, 3)
	require.Equal(t, "-D", calls[2][1])
}
