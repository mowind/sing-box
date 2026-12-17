package tsubasa

import (
	"fmt"
	"strconv"
	"strings"
)

const MaxUDPPayload = 65507

const ipUDPHeader = 28

type Policy int

const (
	PolicyAuto Policy = iota
	PolicyPadUp
	PolicySplit
)

func (p Policy) String() string {
	switch p {
	case PolicyPadUp:
		return "padup"
	case PolicySplit:
		return "split"
	default:
		return "auto"
	}
}

func ParsePolicy(s string) (Policy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return PolicyAuto, nil
	case "padup", "pad-up", "pad":
		return PolicyPadUp, nil
	case "split":
		return PolicySplit, nil
	default:
		return PolicyAuto, fmt.Errorf("tsubasa: policy %q: want auto|padup|split", s)
	}
}

type Window struct{ Lo, Hi int }

func (w Window) active() bool { return w.Hi >= w.Lo && w.Hi > 0 }

// ParseWindow parses "", "auto", "none", "0", or "lo-hi" (IPv4 total length)
// into a wire/UDP-payload drop window.
func ParseWindow(s string) (Window, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "none" || s == "0" || s == "auto" {
		return Window{}, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return Window{}, fmt.Errorf("tsubasa: window %q: want LO-HI (IP total length)", s)
	}
	loN, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return Window{}, fmt.Errorf("tsubasa: window low %q: %w", lo, err)
	}
	hiN, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil {
		return Window{}, fmt.Errorf("tsubasa: window high %q: %w", hi, err)
	}
	if hiN < loN {
		return Window{}, fmt.Errorf("tsubasa: window %q: high < low", s)
	}
	w := Window{Lo: loN - ipUDPHeader, Hi: hiN - ipUDPHeader}
	if w.Lo < 0 {
		w.Lo = 0
	}
	if w.Hi < 0 {
		w.Hi = 0
	}
	return w, nil
}

type SizingParams struct {
	Overhead int
	DataHdr  int
	FragHdr  int
	MaxWire  int
	Win      Window
	Policy   Policy
}

type Chunk struct {
	Off, Len int
	Frag     bool
	PadTo    int
}

func (p SizingParams) Wire(plaintext int) int { return p.Overhead + plaintext }

func (p SizingParams) inWin(wire int) bool {
	return p.Win.active() && wire >= p.Win.Lo && wire <= p.Win.Hi
}

func (p SizingParams) Validate() error {
	if p.MaxWire > MaxUDPPayload {
		return fmt.Errorf("tsubasa: wire_mtu %d exceeds max IPv4 UDP payload %d", p.MaxWire, MaxUDPPayload)
	}
	if p.MaxWire <= p.Overhead+p.FragHdr {
		return fmt.Errorf("tsubasa: wire_mtu %d too small for overhead %d + frag header %d",
			p.MaxWire, p.Overhead, p.FragHdr)
	}
	if p.Win.active() && p.Win.Lo <= p.Overhead+p.FragHdr && p.Win.Hi >= p.MaxWire {
		return fmt.Errorf("tsubasa: window [%d,%d] swallows every legal size up to wire_mtu %d",
			p.Win.Lo, p.Win.Hi, p.MaxWire)
	}
	return nil
}

func (p SizingParams) PlanSingle(app int) (padTo int, ok bool) {
	if app < 0 {
		return 0, false
	}
	plain := p.DataHdr + app
	wire := p.Wire(plain)
	if wire <= p.MaxWire && !p.inWin(wire) {
		return plain, true
	}
	padTargetWire := p.Win.Hi + 1
	canPadUp := p.Win.active() && padTargetWire <= p.MaxWire
	if p.inWin(wire) && wire <= p.MaxWire && p.Policy != PolicySplit && canPadUp {
		padPlain := padTargetWire - p.Overhead
		if padPlain < plain {
			padPlain = plain
		}
		return padPlain, true
	}
	return 0, false
}

func (p SizingParams) Plan(app int) ([]Chunk, error) {
	if app < 0 {
		return nil, fmt.Errorf("tsubasa: negative app length %d", app)
	}
	plain := p.DataHdr + app
	wire := p.Wire(plain)
	if wire <= p.MaxWire && !p.inWin(wire) {
		return []Chunk{{Off: 0, Len: app, Frag: false, PadTo: plain}}, nil
	}

	padTargetWire := p.Win.Hi + 1
	canPadUp := p.Win.active() && padTargetWire <= p.MaxWire

	if p.inWin(wire) && wire <= p.MaxWire {
		switch {
		case p.Policy == PolicySplit:
			return p.split(app)
		case p.Policy == PolicyPadUp && !canPadUp:
			return nil, fmt.Errorf("tsubasa: pad-up impossible, window [%d,%d] reaches wire_mtu %d",
				p.Win.Lo, p.Win.Hi, p.MaxWire)
		case canPadUp:
			padPlain := padTargetWire - p.Overhead
			if padPlain < plain {
				padPlain = plain
			}
			return []Chunk{{Off: 0, Len: app, Frag: false, PadTo: padPlain}}, nil
		default:
			return p.split(app)
		}
	}

	return p.split(app)
}

func (p SizingParams) split(app int) ([]Chunk, error) {
	var target int
	switch {
	case p.Win.active() && p.Win.Hi < p.MaxWire:
		target = p.MaxWire
	case p.Win.active():
		target = p.Win.Lo - 1
	default:
		target = p.MaxWire
	}
	perChunk := target - p.Overhead - p.FragHdr
	if perChunk <= 0 {
		return nil, fmt.Errorf("tsubasa: no legal chunk size (target=%d overhead=%d fraghdr=%d)",
			target, p.Overhead, p.FragHdr)
	}

	var chunks []Chunk
	for off := 0; off < app; off += perChunk {
		n := perChunk
		if off+n > app {
			n = app - off
		}
		plain := p.FragHdr + n
		chunks = append(chunks, Chunk{Off: off, Len: n, Frag: true, PadTo: p.fragPadTo(plain)})
	}
	if len(chunks) == 0 {
		chunks = append(chunks, Chunk{Off: 0, Len: 0, Frag: true, PadTo: p.fragPadTo(p.FragHdr)})
	}
	return chunks, nil
}

func (p SizingParams) fragPadTo(plain int) int {
	if p.inWin(p.Wire(plain)) && p.Win.Hi+1 <= p.MaxWire {
		if up := (p.Win.Hi + 1) - p.Overhead; up > plain {
			return up
		}
	}
	return plain
}
