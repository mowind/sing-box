//go:build !linux

package tsubasa

import "net"

// sharedBind: off Linux a server left open to every address has the one
// socket, and answers from the address its routes choose.
const sharedBind = false

func letShare(*net.UDPConn) {}

// setUDPBuffers enlarges a wire socket's send/receive buffers. Off Linux there is
// no privileged override, so this is the largest the system will give (Windows
// honours large UDP buffers without a low default cap). udpSocketBuffer and
// growSocketBuffer live in sockbuf.go / sockbuf_other.go.
func setUDPBuffers(c *net.UDPConn) {
	growSocketBuffer(c.SetReadBuffer)
	growSocketBuffer(c.SetWriteBuffer)
}

// ListenUDP opens a UDP socket on addr. SO_REUSEPORT multi-worker receive is
// Linux-only, so reusePort is ignored here (the relay runs single-worker).
func ListenUDP(addr string, _ bool) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	setUDPBuffers(c)
	return c, nil
}

// reusePortConns returns just the base socket; SO_REUSEPORT is Linux-only.
func reusePortConns(base packetWire, _ int) []packetWire {
	return []packetWire{base}
}
