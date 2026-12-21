package tsubasa

import (
	"fmt"
	"strconv"
	"strings"
)

// PortRange is a range of UDP ports a client may send handshakes to, used
// with servers that redirect a range of ports to their listening port (port
// hopping). The zero value means unset.
type PortRange struct {
	First uint16
	Last  uint16
}

// IsSet reports whether the range is configured.
func (r PortRange) IsSet() bool { return r.First != 0 || r.Last != 0 }

// Contains reports whether port is in the range.
func (r PortRange) Contains(port uint16) bool {
	return r.IsSet() && port >= r.First && port <= r.Last
}

// Count is the number of ports in the range.
func (r PortRange) Count() int {
	if !r.IsSet() {
		return 0
	}
	return int(r.Last) - int(r.First) + 1
}

// String renders the range as FIRST-LAST, or a single port when both ends are
// equal. The zero value renders as the empty string.
func (r PortRange) String() string {
	if !r.IsSet() {
		return ""
	}
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

// Validate checks that a set range is FIRST-LAST with both ends from 1 to
// 65535. The zero value is valid and means unset.
func (r PortRange) Validate() error {
	if !r.IsSet() {
		return nil
	}
	if r.First < 1 || r.Last < r.First {
		return fmt.Errorf("tsubasa: server_port_range %d-%d: want FIRST-LAST, each from 1 to 65535", r.First, r.Last)
	}
	return nil
}

// ParsePortRange reads a server port range as FIRST-LAST, or a single port.
// An empty string means unset. Unlike a server's listen_port_range, a client
// range is not capped: port hopping commonly forwards a thousand ports.
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortRange{}, nil
	}
	firstStr, lastStr, ranged := strings.Cut(s, "-")
	first, err := strconv.ParseUint(strings.TrimSpace(firstStr), 10, 16)
	if err != nil {
		return PortRange{}, fmt.Errorf("port range %q: want FIRST-LAST, each from 1 to 65535", s)
	}
	last := first
	if ranged {
		last, err = strconv.ParseUint(strings.TrimSpace(lastStr), 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("port range %q: want FIRST-LAST, each from 1 to 65535", s)
		}
	}
	if first < 1 || first > last {
		return PortRange{}, fmt.Errorf("port range %q: want FIRST-LAST, each from 1 to 65535", s)
	}
	return PortRange{First: uint16(first), Last: uint16(last)}, nil
}
