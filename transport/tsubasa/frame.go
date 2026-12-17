package tsubasa

import (
	"encoding/binary"
	"errors"
)

type FrameType byte

const (
	TypeData      FrameType = 0x01
	TypeFrag      FrameType = 0x02
	TypeKeepalive FrameType = 0x03
	TypeProbeReq  FrameType = 0x04
	TypeProbe     FrameType = 0x05
	TypeShapeCfg  FrameType = 0x06
	TypeFecData   FrameType = 0x07
	TypeFecRepair FrameType = 0x08
	TypeFecCfg    FrameType = 0x09
	TypeAck       FrameType = 0x0A
	TypeStatus    FrameType = 0x0B
	TypeFecDataR  FrameType = 0x0C
	TypeNack      FrameType = 0x0D
	TypeKEM       FrameType = 0x0E
	TypeStream    FrameType = 0x0F
)

const (
	DataHdr        = 7
	FragHdr        = 13
	probeReqHdr    = 6
	probeHdr       = 7
	shapeCfgLen    = 7
	FecDataHdr     = 7
	FecRepairHdr   = 13
	fecCfgLen      = 5
	ackLen         = 38
	statusLen      = 14
	FecDataRHdr    = 9
	EmbRepairHdr   = 12
	fecCfgFlagsLen = 6
	NackHdr        = 2
	NackEntryLen   = 7
	KEMHdr         = 9
	StreamHdr      = 7
)

const FecCfgHARQ uint8 = 1 << 0

const (
	KEMKeySource    uint8 = 1
	KEMKeyRepair    uint8 = 2
	KEMCipherSource uint8 = 3
	KEMCipherRepair uint8 = 4
	KEMHave         uint8 = 5
)

type NackEntry struct {
	Gen  uint32
	Have uint16
	Try  uint8
}

type ProbeSpec struct {
	Size  uint16
	Count uint8
}

type FrameAck struct {
	Path    uint8
	Ctr     uint64
	Packets uint64
	Bytes   uint64
	RecvAt  uint64
	Hold    uint32
}

var (
	ErrFrameShort  = errors.New("tsubasa: frame truncated")
	ErrFrameType   = errors.New("tsubasa: unknown frame type")
	ErrFrameBounds = errors.New("tsubasa: frame field out of bounds")
)

type Frame struct {
	Type                  FrameType
	Data                  []byte
	Seq                   uint32
	MsgID, Off, Total     uint16
	Gen                   uint32
	ProbeSize             uint16
	Specs                 []ProbeSpec
	WinLo, WinHi, MaxWire uint16
	FecGen                uint32
	FecIdx                uint16
	FecK, FecE            uint16
	FecSeed               uint32
	FecRGen               uint32
	Repair                []byte
	Redundancy            uint16
	FecLossQ16            uint16
	FecFlags              uint8
	Nacks                 []NackEntry
	KEMKind, KEMN, KEMIdx uint8
	KEMSeed               uint32
	Token                 uint32
	Ack                   FrameAck
	Hop                   uint8
	MinRTTms              uint16
	LossQ16               uint16
	BtlBwKbps             uint32
}

func zeroPad(b []byte, padTo int) []byte {
	for len(b) < padTo {
		b = append(b, 0)
	}
	return b
}

func BuildDataFrame(data []byte, seq uint32, padTo int) ([]byte, error) {
	need := DataHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF {
		return nil, ErrFrameBounds
	}
	b := make([]byte, DataHdr, padTo)
	b[0] = byte(TypeData)
	binary.BigEndian.PutUint16(b[1:3], uint16(len(data)))
	binary.BigEndian.PutUint32(b[3:7], seq)
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

func BuildFragFrame(msgID uint16, seq uint32, off, total uint16, data []byte, padTo int) ([]byte, error) {
	need := FragHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF || int(off)+len(data) > int(total) {
		return nil, ErrFrameBounds
	}
	b := make([]byte, FragHdr, padTo)
	b[0] = byte(TypeFrag)
	binary.BigEndian.PutUint16(b[1:3], msgID)
	binary.BigEndian.PutUint32(b[3:7], seq)
	binary.BigEndian.PutUint16(b[7:9], off)
	binary.BigEndian.PutUint16(b[9:11], total)
	binary.BigEndian.PutUint16(b[11:13], uint16(len(data)))
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

func BuildKeepaliveFrame(padTo int) []byte {
	if padTo < 1 {
		padTo = 1
	}
	b := make([]byte, 1, padTo)
	b[0] = byte(TypeKeepalive)
	return zeroPad(b, padTo)
}

func BuildProbeReqFrame(gen uint32, specs []ProbeSpec, padTo int) ([]byte, error) {
	if len(specs) > 255 {
		return nil, ErrFrameBounds
	}
	need := probeReqHdr + 3*len(specs)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, probeReqHdr, padTo)
	b[0] = byte(TypeProbeReq)
	binary.BigEndian.PutUint32(b[1:5], gen)
	b[5] = byte(len(specs))
	for _, s := range specs {
		b = binary.BigEndian.AppendUint16(b, s.Size)
		b = append(b, s.Count)
	}
	return zeroPad(b, padTo), nil
}

func BuildProbeFrame(gen uint32, size uint16, padTo int) []byte {
	if padTo < probeHdr {
		padTo = probeHdr
	}
	b := make([]byte, probeHdr, padTo)
	b[0] = byte(TypeProbe)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], size)
	return zeroPad(b, padTo)
}

func BuildShapeCfgFrame(winLo, winHi, maxWire uint16, padTo int) []byte {
	if padTo < shapeCfgLen {
		padTo = shapeCfgLen
	}
	b := make([]byte, shapeCfgLen, padTo)
	b[0] = byte(TypeShapeCfg)
	binary.BigEndian.PutUint16(b[1:3], winLo)
	binary.BigEndian.PutUint16(b[3:5], winHi)
	binary.BigEndian.PutUint16(b[5:7], maxWire)
	return zeroPad(b, padTo)
}

func BuildFecDataFrame(gen uint32, idx uint16, inner []byte) []byte {
	b := make([]byte, FecDataHdr, FecDataHdr+len(inner))
	b[0] = byte(TypeFecData)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], idx)
	return append(b, inner...)
}

func BuildFecRepairFrame(gen uint32, k, e uint16, seed uint32, coded []byte, padTo int) []byte {
	need := FecRepairHdr + len(coded)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, FecRepairHdr, padTo)
	b[0] = byte(TypeFecRepair)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], k)
	binary.BigEndian.PutUint16(b[7:9], e)
	binary.BigEndian.PutUint32(b[9:13], seed)
	b = append(b, coded...)
	return zeroPad(b, padTo)
}

func BuildFecDataRFrame(gen uint32, idx uint16, inner []byte, rGen uint32, rK, rE uint16, rSeed uint32, coded []byte, padTo int) ([]byte, error) {
	if len(inner) > 0xFFFF || len(coded) != int(rE) {
		return nil, ErrFrameBounds
	}
	need := FecDataRHdr + len(inner) + EmbRepairHdr + len(coded)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, FecDataRHdr, padTo)
	b[0] = byte(TypeFecDataR)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], idx)
	binary.BigEndian.PutUint16(b[7:9], uint16(len(inner)))
	b = append(b, inner...)
	b = binary.BigEndian.AppendUint32(b, rGen)
	b = binary.BigEndian.AppendUint16(b, rK)
	b = binary.BigEndian.AppendUint16(b, rE)
	b = binary.BigEndian.AppendUint32(b, rSeed)
	b = append(b, coded...)
	return zeroPad(b, padTo), nil
}

func BuildAckFrame(a FrameAck, padTo int) []byte {
	if padTo < ackLen {
		padTo = ackLen
	}
	b := make([]byte, 0, padTo)
	b = append(b, byte(TypeAck), a.Path)
	b = binary.BigEndian.AppendUint64(b, a.Ctr)
	b = binary.BigEndian.AppendUint64(b, a.Packets)
	b = binary.BigEndian.AppendUint64(b, a.Bytes)
	b = binary.BigEndian.AppendUint64(b, a.RecvAt)
	b = binary.BigEndian.AppendUint32(b, a.Hold)
	return zeroPad(b, padTo)
}

func BuildFecCfgFrame(redundancy, lossQ16 uint16, flags uint8, padTo int) []byte {
	if padTo < fecCfgFlagsLen {
		padTo = fecCfgFlagsLen
	}
	b := make([]byte, fecCfgFlagsLen, padTo)
	b[0] = byte(TypeFecCfg)
	binary.BigEndian.PutUint16(b[1:3], redundancy)
	binary.BigEndian.PutUint16(b[3:5], lossQ16)
	b[5] = flags
	return zeroPad(b, padTo)
}

func BuildStreamFrame(token uint32, data []byte, padTo int) ([]byte, error) {
	need := StreamHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF {
		return nil, ErrFrameBounds
	}
	b := make([]byte, StreamHdr, padTo)
	b[0] = byte(TypeStream)
	binary.BigEndian.PutUint16(b[1:3], uint16(len(data)))
	binary.BigEndian.PutUint32(b[3:7], token)
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

func BuildKEMFrame(kind, n, idx uint8, seed uint32, data []byte, padTo int) ([]byte, error) {
	if len(data) > 255 {
		return nil, ErrFrameBounds
	}
	need := KEMHdr + len(data)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, 0, padTo)
	b = append(b, byte(TypeKEM), kind, n, idx)
	b = binary.BigEndian.AppendUint32(b, seed)
	b = append(b, byte(len(data)))
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

func BuildNackFrame(entries []NackEntry, padTo int) ([]byte, error) {
	if len(entries) > 255 {
		return nil, ErrFrameBounds
	}
	need := NackHdr + NackEntryLen*len(entries)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, NackHdr, padTo)
	b[0] = byte(TypeNack)
	b[1] = byte(len(entries))
	for _, e := range entries {
		b = binary.BigEndian.AppendUint32(b, e.Gen)
		b = binary.BigEndian.AppendUint16(b, e.Have)
		b = append(b, e.Try)
	}
	return zeroPad(b, padTo), nil
}

func BuildStatusFrame(hop uint8, minRTTms, lossQ16 uint16, btlBwKbps uint32, winLo, winHi uint16, padTo int) []byte {
	if padTo < statusLen {
		padTo = statusLen
	}
	b := make([]byte, statusLen, padTo)
	b[0] = byte(TypeStatus)
	b[1] = hop
	binary.BigEndian.PutUint16(b[2:4], minRTTms)
	binary.BigEndian.PutUint16(b[4:6], lossQ16)
	binary.BigEndian.PutUint32(b[6:10], btlBwKbps)
	binary.BigEndian.PutUint16(b[10:12], winLo)
	binary.BigEndian.PutUint16(b[12:14], winHi)
	return zeroPad(b, padTo)
}

func ParseFrame(plain []byte) (Frame, error) {
	if len(plain) < 1 {
		return Frame{}, ErrFrameShort
	}
	switch FrameType(plain[0]) {
	case TypeData:
		if len(plain) < DataHdr {
			return Frame{}, ErrFrameShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if DataHdr+n > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{Type: TypeData, Seq: binary.BigEndian.Uint32(plain[3:7]), Data: plain[DataHdr : DataHdr+n]}, nil
	case TypeFrag:
		if len(plain) < FragHdr {
			return Frame{}, ErrFrameShort
		}
		msgID := binary.BigEndian.Uint16(plain[1:3])
		seq := binary.BigEndian.Uint32(plain[3:7])
		off := binary.BigEndian.Uint16(plain[7:9])
		total := binary.BigEndian.Uint16(plain[9:11])
		n := int(binary.BigEndian.Uint16(plain[11:13]))
		if FragHdr+n > len(plain) || int(off)+n > int(total) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{Type: TypeFrag, Seq: seq, Data: plain[FragHdr : FragHdr+n], MsgID: msgID, Off: off, Total: total}, nil
	case TypeKeepalive:
		return Frame{Type: TypeKeepalive}, nil
	case TypeProbeReq:
		if len(plain) < probeReqHdr {
			return Frame{}, ErrFrameShort
		}
		gen := binary.BigEndian.Uint32(plain[1:5])
		n := int(plain[5])
		if probeReqHdr+3*n > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		specs := make([]ProbeSpec, n)
		for i := range specs {
			off := probeReqHdr + 3*i
			specs[i] = ProbeSpec{
				Size:  binary.BigEndian.Uint16(plain[off : off+2]),
				Count: plain[off+2],
			}
		}
		return Frame{Type: TypeProbeReq, Gen: gen, Specs: specs}, nil
	case TypeProbe:
		if len(plain) < probeHdr {
			return Frame{}, ErrFrameShort
		}
		return Frame{
			Type:      TypeProbe,
			Gen:       binary.BigEndian.Uint32(plain[1:5]),
			ProbeSize: binary.BigEndian.Uint16(plain[5:7]),
		}, nil
	case TypeShapeCfg:
		if len(plain) < shapeCfgLen {
			return Frame{}, ErrFrameShort
		}
		return Frame{
			Type:    TypeShapeCfg,
			WinLo:   binary.BigEndian.Uint16(plain[1:3]),
			WinHi:   binary.BigEndian.Uint16(plain[3:5]),
			MaxWire: binary.BigEndian.Uint16(plain[5:7]),
		}, nil
	case TypeFecData:
		if len(plain) < FecDataHdr {
			return Frame{}, ErrFrameShort
		}
		return Frame{
			Type:   TypeFecData,
			FecGen: binary.BigEndian.Uint32(plain[1:5]),
			FecIdx: binary.BigEndian.Uint16(plain[5:7]),
			Data:   plain[FecDataHdr:],
		}, nil
	case TypeFecDataR:
		if len(plain) < FecDataRHdr {
			return Frame{}, ErrFrameShort
		}
		innerLen := int(binary.BigEndian.Uint16(plain[7:9]))
		off := FecDataRHdr + innerLen
		if off+EmbRepairHdr > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		rE := int(binary.BigEndian.Uint16(plain[off+6 : off+8]))
		if off+EmbRepairHdr+rE > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{
			Type:    TypeFecDataR,
			FecGen:  binary.BigEndian.Uint32(plain[1:5]),
			FecIdx:  binary.BigEndian.Uint16(plain[5:7]),
			Data:    plain[FecDataRHdr : FecDataRHdr+innerLen],
			FecRGen: binary.BigEndian.Uint32(plain[off : off+4]),
			FecK:    binary.BigEndian.Uint16(plain[off+4 : off+6]),
			FecE:    uint16(rE),
			FecSeed: binary.BigEndian.Uint32(plain[off+8 : off+12]),
			Repair:  plain[off+EmbRepairHdr : off+EmbRepairHdr+rE],
		}, nil
	case TypeFecRepair:
		if len(plain) < FecRepairHdr {
			return Frame{}, ErrFrameShort
		}
		e := int(binary.BigEndian.Uint16(plain[7:9]))
		if FecRepairHdr+e > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{
			Type:    TypeFecRepair,
			FecGen:  binary.BigEndian.Uint32(plain[1:5]),
			FecK:    binary.BigEndian.Uint16(plain[5:7]),
			FecE:    uint16(e),
			FecSeed: binary.BigEndian.Uint32(plain[9:13]),
			Data:    plain[FecRepairHdr : FecRepairHdr+e],
		}, nil
	case TypeFecCfg:
		if len(plain) < fecCfgLen {
			return Frame{}, ErrFrameShort
		}
		f := Frame{
			Type:       TypeFecCfg,
			Redundancy: binary.BigEndian.Uint16(plain[1:3]),
			FecLossQ16: binary.BigEndian.Uint16(plain[3:5]),
		}
		if len(plain) >= fecCfgFlagsLen {
			f.FecFlags = plain[5]
		}
		return f, nil
	case TypeNack:
		if len(plain) < NackHdr {
			return Frame{}, ErrFrameShort
		}
		n := int(plain[1])
		if NackHdr+NackEntryLen*n > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		nacks := make([]NackEntry, n)
		for i := range nacks {
			off := NackHdr + NackEntryLen*i
			nacks[i] = NackEntry{
				Gen:  binary.BigEndian.Uint32(plain[off : off+4]),
				Have: binary.BigEndian.Uint16(plain[off+4 : off+6]),
				Try:  plain[off+6],
			}
		}
		return Frame{Type: TypeNack, Nacks: nacks}, nil
	case TypeKEM:
		if len(plain) < KEMHdr {
			return Frame{}, ErrFrameShort
		}
		n := int(plain[8])
		if KEMHdr+n > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{
			Type:    TypeKEM,
			KEMKind: plain[1],
			KEMN:    plain[2],
			KEMIdx:  plain[3],
			KEMSeed: binary.BigEndian.Uint32(plain[4:8]),
			Data:    plain[KEMHdr : KEMHdr+n],
		}, nil
	case TypeStream:
		if len(plain) < StreamHdr {
			return Frame{}, ErrFrameShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if StreamHdr+n > len(plain) {
			return Frame{}, ErrFrameBounds
		}
		return Frame{Type: TypeStream, Token: binary.BigEndian.Uint32(plain[3:7]), Data: plain[StreamHdr : StreamHdr+n]}, nil
	case TypeAck:
		if len(plain) < ackLen {
			return Frame{}, ErrFrameShort
		}
		return Frame{Type: TypeAck, Ack: FrameAck{
			Path:    plain[1],
			Ctr:     binary.BigEndian.Uint64(plain[2:10]),
			Packets: binary.BigEndian.Uint64(plain[10:18]),
			Bytes:   binary.BigEndian.Uint64(plain[18:26]),
			RecvAt:  binary.BigEndian.Uint64(plain[26:34]),
			Hold:    binary.BigEndian.Uint32(plain[34:38]),
		}}, nil
	case TypeStatus:
		if len(plain) < statusLen {
			return Frame{}, ErrFrameShort
		}
		return Frame{
			Type:      TypeStatus,
			Hop:       plain[1],
			MinRTTms:  binary.BigEndian.Uint16(plain[2:4]),
			LossQ16:   binary.BigEndian.Uint16(plain[4:6]),
			BtlBwKbps: binary.BigEndian.Uint32(plain[6:10]),
			WinLo:     binary.BigEndian.Uint16(plain[10:12]),
			WinHi:     binary.BigEndian.Uint16(plain[12:14]),
		}, nil
	default:
		return Frame{}, ErrFrameType
	}
}
