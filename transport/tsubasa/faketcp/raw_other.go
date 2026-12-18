//go:build !linux

package faketcp

import (
	"net/netip"
	"time"
)

func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

func Listen(port uint16, baseISN uint32) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
