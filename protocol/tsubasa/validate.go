package tsubasa

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func usableIPv4Host(p netip.Prefix) error {
	if !p.IsValid() {
		return E.New("invalid IP prefix: ", p)
	}
	if !p.Addr().Is4() || p.Bits() > 30 {
		return nil
	}
	a := p.Addr().As4()
	hostU32 := binary.BigEndian.Uint32(a[:])
	mask := ^uint32(0) << (32 - p.Bits())
	netU32 := hostU32 & mask
	bcastU32 := netU32 | ^mask
	if hostU32 == netU32 {
		return E.New("IPv4 address ", p.String(), " is the subnet network address, not a usable host")
	}
	if hostU32 == bcastU32 {
		return E.New("IPv4 address ", p.String(), " is the subnet broadcast address, not a usable host")
	}
	return nil
}

func validateTunnelPrefixes(role string, prefixes []netip.Prefix) error {
	for _, p := range prefixes {
		if err := usableIPv4Host(p); err != nil {
			return E.Cause(err, role)
		}
	}
	return nil
}

func checkWireOutside(ctx context.Context, d N.Dialer, server M.Socksaddr, localPrefixes []netip.Prefix, tunName string) error {
	if d == nil || !server.IsValid() {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := d.DialContext(probeCtx, N.NetworkUDP, server)
	if err != nil {
		return nil
	}
	defer conn.Close()

	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	local, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return nil
	}
	local = local.Unmap().WithZone("")
	for _, p := range localPrefixes {
		if p.Addr().Unmap().WithZone("") == local {
			return E.New("wire to ", server, " would route back into the tunnel via ", local)
		}
	}
	if tunName != "" && addrOnInterface(tunName, local) {
		return E.New("wire to ", server, " would route back into tunnel interface ", tunName, " via ", local)
	}
	return nil
}

func addrOnInterface(name string, target netip.Addr) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		switch ipn := a.(type) {
		case *net.IPNet:
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().WithZone("") == target {
				return true
			}
		case *net.IPAddr:
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().WithZone("") == target {
				return true
			}
		}
	}
	return false
}

// validateListenAddr mirrors tsubasa's listen address parsing without binding sockets.
func validateListenAddr(addr string) error {
	_, ports, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	a, b, ranged := strings.Cut(ports, "-")
	if !ranged {
		port, portErr := strconv.Atoi(ports)
		if portErr != nil || port < 0 || port > 65535 {
			return fmt.Errorf("tsubasa: listen %q: port must be 0 to 65535", addr)
		}
		return nil
	}
	first, err1 := strconv.Atoi(a)
	last, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {
		return fmt.Errorf("tsubasa: listen %q: a range of ports is FIRST-LAST, each from 1 to 65535", addr)
	}
	if last-first+1 > tsubasa.MaxPorts {
		return fmt.Errorf("tsubasa: listen %q: %d ports, and a client is told of %d at most", addr, last-first+1, tsubasa.MaxPorts)
	}
	return nil
}

// listenPortFirst returns the first port of a FIRST-LAST range string.
func listenPortFirst(ports string) (int, bool) {
	a, _, ranged := strings.Cut(ports, "-")
	if !ranged {
		return 0, false
	}
	first, err := strconv.Atoi(a)
	if err != nil {
		return 0, false
	}
	return first, true
}
