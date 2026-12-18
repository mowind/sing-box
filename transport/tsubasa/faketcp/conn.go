package faketcp

import "sync"

type state int

const (
	stateInit state = iota
	stateSynSent
	stateSynRcvd
	stateEstab
	stateClosed
)

type Endpoint struct {
	localIP, remoteIP     [4]byte
	localPort, remotePort uint16
	isServer              bool

	mu     sync.Mutex
	st     state
	sndSeq uint32
	rcvSeq uint32
	synSeq uint32
}

func NewEndpoint(localIP [4]byte, localPort uint16, remoteIP [4]byte, remotePort uint16, isn uint32, isServer bool) *Endpoint {
	e := &Endpoint{
		localIP:    localIP,
		localPort:  localPort,
		remoteIP:   remoteIP,
		remotePort: remotePort,
		isServer:   isServer,
		synSeq:     isn,
		sndSeq:     isn,
	}
	if isServer {
		e.st = stateInit
	}
	return e
}

func (e *Endpoint) seg(flags uint8, payload []byte) []byte {
	return buildPacket(segment{
		srcIP:   e.localIP,
		dstIP:   e.remoteIP,
		srcPort: e.localPort,
		dstPort: e.remotePort,
		seq:     e.sndSeq,
		ack:     e.rcvSeq,
		flags:   flags,
		payload: payload,
	})
}

func (e *Endpoint) Open() []byte {
	if e.isServer {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st == stateEstab || e.st == stateClosed {
		return nil
	}
	e.st = stateSynSent
	e.sndSeq = e.synSeq
	return e.seg(flagSYN, nil)
}

func (e *Endpoint) Established() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st == stateEstab
}

func (e *Endpoint) Seal(data []byte) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab || len(data) > maxPayload {
		return nil
	}
	pkt := e.seg(flagPSH|flagACK, data)
	e.sndSeq += uint32(len(data))
	return pkt
}

func (e *Endpoint) OnPacket(raw []byte) (send [][]byte, deliver [][]byte) {
	s, err := parsePacket(raw)
	if err != nil {
		return nil, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if s.flags&flagRST != 0 {
		e.st = stateClosed
		return nil, nil
	}

	switch {
	case e.isServer && (e.st == stateInit || e.st == stateSynRcvd) && s.flags&flagSYN != 0:
		e.rcvSeq = s.seq + 1
		e.sndSeq = e.synSeq
		e.st = stateSynRcvd
		synack := e.seg(flagSYN|flagACK, nil)
		e.sndSeq++
		return [][]byte{synack}, nil

	case !e.isServer && e.st == stateSynSent && s.flags&flagSYN != 0 && s.flags&flagACK != 0:
		e.rcvSeq = s.seq + 1
		e.sndSeq = e.synSeq + 1
		e.st = stateEstab
		return [][]byte{e.seg(flagACK, nil)}, nil
	}

	if e.isServer && e.st == stateSynRcvd && s.flags&flagACK != 0 {
		e.st = stateEstab
	}
	if e.st != stateEstab {
		return nil, nil
	}
	if len(s.payload) > 0 {
		e.rcvSeq = s.seq + uint32(len(s.payload))
		deliver = [][]byte{append([]byte(nil), s.payload...)}
	}
	return nil, deliver
}

func (e *Endpoint) Reset() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seg(flagRST|flagACK, nil)
}
