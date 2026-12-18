package faketcp

import (
	"errors"
	"net/netip"
	"time"
)

var ErrUnsupported = errors.New("faketcp: unsupported on this platform")

type WireConn interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

type WirePacketConn interface {
	ReadFrom(b []byte) (int, netip.AddrPort, error)
	WriteTo(b []byte, peer netip.AddrPort) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}
