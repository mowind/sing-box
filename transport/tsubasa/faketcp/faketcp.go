package faketcp

import (
	"encoding/binary"
	"errors"
)

const (
	flagFIN = 1 << 0
	flagSYN = 1 << 1
	flagRST = 1 << 2
	flagPSH = 1 << 3
	flagACK = 1 << 4
)

const (
	ipv4HdrLen  = 20
	tcpHdrLen   = 20
	HdrOverhead = ipv4HdrLen + tcpHdrLen
	MaxPayload  = 0xFFFF - ipv4HdrLen - tcpHdrLen
	maxPayload  = MaxPayload
)

var (
	errShort    = errors.New("faketcp: packet too short")
	errNotTCP   = errors.New("faketcp: not an IPv4/TCP packet")
	errChecksum = errors.New("faketcp: bad TCP checksum")
)

type segment struct {
	srcIP, dstIP     [4]byte
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            uint8
	payload          []byte
}

func buildPacket(s segment) []byte {
	total := ipv4HdrLen + tcpHdrLen + len(s.payload)
	if total > 0xFFFF {
		return nil
	}
	b := make([]byte, total)

	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[6] = 0x40
	b[8] = 64
	b[9] = 6
	copy(b[12:16], s.srcIP[:])
	copy(b[16:20], s.dstIP[:])
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:ipv4HdrLen]))

	t := b[ipv4HdrLen:]
	binary.BigEndian.PutUint16(t[0:2], s.srcPort)
	binary.BigEndian.PutUint16(t[2:4], s.dstPort)
	binary.BigEndian.PutUint32(t[4:8], s.seq)
	binary.BigEndian.PutUint32(t[8:12], s.ack)
	t[12] = 5 << 4
	t[13] = s.flags
	binary.BigEndian.PutUint16(t[14:16], 0xFFFF)
	copy(b[ipv4HdrLen+tcpHdrLen:], s.payload)
	binary.BigEndian.PutUint16(t[16:18], tcpChecksum(s.srcIP, s.dstIP, t[:tcpHdrLen], s.payload))
	return b
}

func parsePacket(b []byte) (segment, error) {
	var s segment
	if len(b) < ipv4HdrLen {
		return s, errShort
	}
	if b[0]>>4 != 4 || b[9] != 6 {
		return s, errNotTCP
	}
	ihl := int(b[0]&0x0F) * 4
	if ihl < ipv4HdrLen || len(b) < ihl+tcpHdrLen {
		return s, errShort
	}
	copy(s.srcIP[:], b[12:16])
	copy(s.dstIP[:], b[16:20])
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total < ihl+tcpHdrLen || total > len(b) {
		return s, errShort
	}
	t := b[ihl:total]
	dataOff := int(t[12]>>4) * 4
	if dataOff < tcpHdrLen || dataOff > len(t) {
		return s, errShort
	}
	s.srcPort = binary.BigEndian.Uint16(t[0:2])
	s.dstPort = binary.BigEndian.Uint16(t[2:4])
	s.seq = binary.BigEndian.Uint32(t[4:8])
	s.ack = binary.BigEndian.Uint32(t[8:12])
	s.flags = t[13]
	s.payload = t[dataOff:]
	if tcpChecksum(s.srcIP, s.dstIP, t, nil) != 0 {
		return s, errChecksum
	}
	return s, nil
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum(src, dst [4]byte, tcp, payload []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	tcpLen := len(tcp)
	if len(payload) > 0 {
		tcpLen = len(tcp) + len(payload)
	}
	var pseudo [12]byte
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	add(pseudo[:])
	if len(payload) > 0 {
		add(tcp)
		add(payload)
	} else {
		add(tcp)
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
