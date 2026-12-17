package rstream

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

var ErrDatagramTooLarge = errors.New("rstream: datagram too large for a packet")

const (
	maxDatagramsOut  = 64
	maxDatagramsIn   = 64
	datagramMaxAge   = 50 * time.Millisecond
	datagramOverhead = 64
)

type outDatagram struct {
	s  *Stream
	b  []byte
	at time.Time
}

func (c *Conn) MaxDatagram() int { return c.cfg.MaxPacket() - datagramOverhead }

func (s *Stream) SendDatagram(p []byte) error {
	c := s.c
	if len(p) > c.MaxDatagram() {
		c.mu.Lock()
		c.dgDropped++
		c.mu.Unlock()
		return ErrDatagramTooLarge
	}
	s.mu.Lock()
	err := s.err
	gone := s.resetSent || s.resetRecv || s.writeClosed
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if gone {
		return net.ErrClosed
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if len(c.dgOut) >= maxDatagramsOut {
		c.dgOut[0] = outDatagram{}
		c.dgOut = c.dgOut[1:]
		c.dgDropped++
	}
	c.dgOut = append(c.dgOut, outDatagram{s, append([]byte(nil), p...), time.Now()})
	c.mu.Unlock()
	c.signal()
	return nil
}

func (s *Stream) ReadDatagram() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if len(s.dgIn) > 0 {
			p := s.dgIn[0]
			s.dgIn[0] = nil
			s.dgIn = s.dgIn[1:]
			return p, nil
		}
		if s.finRecv {
			return nil, io.EOF
		}
		if s.err != nil {
			return nil, s.err
		}
		if s.readClosed {
			return nil, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return nil, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
}

func (s *Stream) pushDatagram(p []byte) (overrun bool) {
	s.mu.Lock()
	if !s.resetRecv && !s.resetSent && !s.readClosed {
		if len(s.dgIn) >= maxDatagramsIn {
			s.dgIn[0] = nil
			s.dgIn = s.dgIn[1:]
			overrun = true
		}
		s.dgIn = append(s.dgIn, p)
		s.cond.Broadcast()
	}
	s.mu.Unlock()
	return overrun
}

func (c *Conn) fillDatagrams(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for len(c.dgOut) > 0 {
		d := c.dgOut[0]
		if now.Sub(d.at) > datagramMaxAge {
			c.dgOut[0] = outDatagram{}
			c.dgOut = c.dgOut[1:]
			c.dgDropped++
			continue
		}
		nb := appendDatagram(b, d.s.id, d.b)
		if len(nb) > maxPacket {
			if len(frames) == 0 && len(b) <= datagramOverhead {
				c.dgOut[0] = outDatagram{}
				c.dgOut = c.dgOut[1:]
				c.dgDropped++
				continue
			}
			break
		}
		b = nb
		frames = append(frames, sentFrame{typ: fDatagram, id: d.s.id})
		c.dgOut[0] = outDatagram{}
		c.dgOut = c.dgOut[1:]
		c.dgSent++
		c.newData = true
	}
	return b, frames
}
