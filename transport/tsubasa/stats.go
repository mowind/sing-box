package tsubasa

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
)

type LinkStats struct {
	Delivered      uint64
	Recovered      uint64
	InboundLoss    float64
	InboundSamples int
	Redundancy     int
	NacksSent      uint64
	NacksAnswered  uint64
	GensSealed     uint64
	SourcesSealed  uint64
	RepairsMade    uint64
	MinRTT         time.Duration
	LastRTT        time.Duration
	Paths          []PathStat
}

// Stats returns a point-in-time snapshot of link-layer delivery, FEC, HARQ, and path metrics.
func (l *Link) Stats() LinkStats {
	loss, samples := l.InboundLossSample()
	return LinkStats{
		Delivered:      l.nDelivered.Load(),
		Recovered:      l.nRecovered.Load(),
		InboundLoss:    loss,
		InboundSamples: samples,
		Redundancy:     l.Redundancy(),
		NacksSent:      l.nNacks.Load(),
		NacksAnswered:  l.nAnswered.Load(),
		GensSealed:     l.nGensSealed.Load(),
		SourcesSealed:  l.nSourcesSealed.Load(),
		RepairsMade:    l.nRepairsMade.Load(),
		MinRTT:         l.MinRTT(),
		LastRTT:        l.LastRTT(),
		Paths:          l.Paths(),
	}
}

type ClientStatus struct {
	Ready              bool
	Draining           bool
	Server             string
	Transport          string // "", "udp", "tcp", "tcp-fallback", "faketcp", "faketcp-fallback"
	SessionID          uint32
	PQ                 bool
	StreamsAvailable   bool
	DatagramsAvailable bool
	RTT                time.Duration
	Link               LinkStats
	Stream             *rstream.Stats
	ResidualLoss       float64
	ResidualLossValid  bool
	RecoveredRatio     float64
	UplinkLoss         float64
	UplinkLossValid    bool
	Hops               []HopStatus
}

// Format returns a single-line human-readable summary of ClientStatus for logs.
func (s ClientStatus) Format() string {
	tp := s.Transport
	if tp == "" {
		tp = "--"
	}
	rttStr := "--"
	if s.RTT > 0 {
		rttStr = s.RTT.Round(time.Millisecond).String()
	}
	downLoss := "--"
	if s.Link.Delivered > 0 && s.Link.InboundSamples > 0 {
		downLoss = fmt.Sprintf("%.1f%%", s.Link.InboundLoss*100)
	}
	recStr := "--"
	if s.Link.Delivered > 0 {
		recStr = fmt.Sprintf("%.1f%%", s.RecoveredRatio*100)
	}
	resStr := "--"
	if s.ResidualLossValid {
		resStr = fmt.Sprintf("%.1f%%", s.ResidualLoss*100)
	}
	upLoss := "--"
	if s.UplinkLossValid {
		upLoss = fmt.Sprintf("%.1f%%", s.UplinkLoss*100)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "tsubasa: status transport=%s rtt=%s down_loss=%s recovered=%s residual=%s up_loss=%s",
		tp, rttStr, downLoss, recStr, resStr, upLoss)
	if s.Draining {
		b.WriteString(" draining=true")
	}
	if s.Server != "" {
		fmt.Fprintf(&b, " server=%s", s.Server)
	}
	if s.Link.Redundancy > 0 {
		fmt.Fprintf(&b, " fec_r=%d", s.Link.Redundancy)
	}
	if len(s.Hops) > 0 {
		fmt.Fprintf(&b, " hops=%d", len(s.Hops))
	}
	if len(s.Link.Paths) > 1 {
		b.WriteString(" paths=[")
		for i, p := range s.Link.Paths {
			if i > 0 {
				b.WriteString(", ")
			}
			state := "idle"
			if p.Dead {
				state = "dead"
			} else if p.Active {
				state = "active"
			}
			pRTT := "--"
			if p.MinRTT > 0 {
				pRTT = p.MinRTT.Round(time.Millisecond).String()
			}
			pLoss := "--"
			if p.Known {
				pLoss = fmt.Sprintf("%.1f%%", p.Loss*100)
			}
			fmt.Fprintf(&b, "%d:%s %s %s", p.ID, state, pRTT, pLoss)
		}
		b.WriteByte(']')
	}
	return b.String()
}

type PathStatSummary struct {
	ID       uint8   `json:"id"`
	Active   bool    `json:"active"`
	Dead     bool    `json:"dead"`
	MinRTTMS int64   `json:"min_rtt_ms"`
	Loss     float64 `json:"loss,omitempty"`
	Known    bool    `json:"known"`
	Sent     uint64  `json:"sent"`
	Recv     uint64  `json:"recv"`
}

type StreamStatsSummary struct {
	SRTTMS     int64   `json:"srtt_ms"`
	MinRTTMS   int64   `json:"min_rtt_ms"`
	Bandwidth  float64 `json:"bandwidth"`
	Cwnd       int     `json:"cwnd"`
	Inflight   int     `json:"inflight"`
	Streams    int     `json:"streams"`
	PacketLoss float64 `json:"packet_loss"`
	Mode       string  `json:"mode,omitempty"`
	Resume     string  `json:"resume,omitempty"`
}

type HopStatusSummary struct {
	Hop      int     `json:"hop"`
	MinRTTMS int64   `json:"min_rtt_ms"`
	Loss     float64 `json:"loss,omitempty"`
	BtlBw    float64 `json:"btlbw,omitempty"`
	WinLo    int     `json:"win_lo,omitempty"`
	WinHi    int     `json:"win_hi,omitempty"`
}

type ClientStatusSummary struct {
	Ready              bool                `json:"ready"`
	Draining           bool                `json:"draining,omitempty"`
	Server             string              `json:"server,omitempty"`
	Transport          string              `json:"transport,omitempty"`
	SessionID          uint32              `json:"session_id,omitempty"`
	PQ                 bool                `json:"pq"`
	StreamsAvailable   bool                `json:"streams_available"`
	DatagramsAvailable bool                `json:"datagrams_available"`
	RTTMS              int64               `json:"rtt_ms"`
	DownlinkLoss       float64             `json:"downlink_loss,omitempty"`
	DownlinkSamples    int                 `json:"downlink_samples,omitempty"`
	RecoveredRatio     float64             `json:"recovered_ratio,omitempty"`
	ResidualLoss       float64             `json:"residual_loss,omitempty"`
	ResidualLossValid  bool                `json:"residual_loss_valid"`
	UplinkLoss         float64             `json:"uplink_loss,omitempty"`
	UplinkLossValid    bool                `json:"uplink_loss_valid"`
	Redundancy         int                 `json:"fec_redundancy,omitempty"`
	Delivered          uint64              `json:"delivered"`
	Recovered          uint64              `json:"recovered"`
	Paths              []PathStatSummary   `json:"paths,omitempty"`
	Hops               []HopStatusSummary  `json:"hops,omitempty"`
	Stream             *StreamStatsSummary `json:"stream,omitempty"`
}

// Summary returns a JSON-friendly snapshot of ClientStatus with millisecond timings.
func (s ClientStatus) Summary() ClientStatusSummary {
	out := ClientStatusSummary{
		Ready:              s.Ready,
		Draining:           s.Draining,
		Server:             s.Server,
		Transport:          s.Transport,
		SessionID:          s.SessionID,
		PQ:                 s.PQ,
		StreamsAvailable:   s.StreamsAvailable,
		DatagramsAvailable: s.DatagramsAvailable,
		RTTMS:              s.RTT.Milliseconds(),
		DownlinkLoss:       s.Link.InboundLoss,
		DownlinkSamples:    s.Link.InboundSamples,
		RecoveredRatio:     s.RecoveredRatio,
		ResidualLoss:       s.ResidualLoss,
		ResidualLossValid:  s.ResidualLossValid,
		UplinkLoss:         s.UplinkLoss,
		UplinkLossValid:    s.UplinkLossValid,
		Redundancy:         s.Link.Redundancy,
		Delivered:          s.Link.Delivered,
		Recovered:          s.Link.Recovered,
	}
	if len(s.Link.Paths) > 0 {
		out.Paths = make([]PathStatSummary, len(s.Link.Paths))
		for i, p := range s.Link.Paths {
			out.Paths[i] = PathStatSummary{
				ID:       p.ID,
				Active:   p.Active,
				Dead:     p.Dead,
				MinRTTMS: p.MinRTT.Milliseconds(),
				Loss:     p.Loss,
				Known:    p.Known,
				Sent:     p.Sent,
				Recv:     p.Recv,
			}
		}
	}
	if len(s.Hops) > 0 {
		out.Hops = make([]HopStatusSummary, len(s.Hops))
		for i, h := range s.Hops {
			out.Hops[i] = HopStatusSummary{
				Hop:      h.Hop,
				MinRTTMS: h.MinRTT.Milliseconds(),
				Loss:     h.Loss,
				BtlBw:    h.BtlBw,
				WinLo:    h.Win.Lo,
				WinHi:    h.Win.Hi,
			}
		}
	}
	if s.Stream != nil {
		out.Stream = &StreamStatsSummary{
			SRTTMS:     s.Stream.SRTT.Milliseconds(),
			MinRTTMS:   s.Stream.MinRTT.Milliseconds(),
			Bandwidth:  s.Stream.Bandwidth,
			Cwnd:       s.Stream.Cwnd,
			Inflight:   s.Stream.Inflight,
			Streams:    s.Stream.Streams,
			PacketLoss: s.Stream.PacketLoss,
			Mode:       s.Stream.Mode,
			Resume:     s.Stream.Resume,
		}
	}
	return out
}

// ResidualLossFraction computes post-FEC residual loss from windowed raw loss L and
// recovered ratio M = deltaRecovered / deltaDelivered as clamp((L - M) / (1 - M), 0, 1).
func ResidualLossFraction(avgLoss float64, deltaDelivered, deltaRecovered uint64, lossAllZero bool) (float64, bool) {
	if deltaDelivered < 20 {
		return 0, false
	}
	if lossAllZero && deltaRecovered > 0 {
		return 0, false
	}
	m := float64(deltaRecovered) / float64(deltaDelivered)
	if m >= 1 {
		return 0, false
	}
	r := (avgLoss - m) / (1 - m)
	if r < 0 {
		r = 0
	} else if r > 1 {
		r = 1
	}
	return r, true
}

// ResidualLossCumulative provides a light-traffic fallback using cumulative counters.
func ResidualLossCumulative(avgLoss float64, delivered, recovered uint64, lossAllZero bool) (float64, bool) {
	if delivered < 5 {
		return 0, false
	}
	if lossAllZero && recovered > 0 {
		return 0, false
	}
	m := float64(recovered) / float64(delivered)
	if m >= 1 {
		return 0, false
	}
	r := (avgLoss - m) / (1 - m)
	if r < 0 {
		r = 0
	} else if r > 1 {
		r = 1
	}
	return r, true
}

type lossSample struct {
	at        time.Time
	delivered uint64
	recovered uint64
	loss      float64
	hasLoss   bool
}

type residualWindow struct {
	mu      sync.Mutex
	window  time.Duration
	samples []lossSample
}

func newResidualWindow(window time.Duration) *residualWindow {
	if window <= 0 {
		window = 60 * time.Second
	}
	return &residualWindow{window: window}
}

func (w *residualWindow) Reset() {
	w.mu.Lock()
	w.samples = nil
	w.mu.Unlock()
}

func (w *residualWindow) Record(now time.Time, delivered, recovered uint64, loss float64, hasLoss bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recordLocked(now, delivered, recovered, loss, hasLoss)
}

func (w *residualWindow) recordLocked(now time.Time, delivered, recovered uint64, loss float64, hasLoss bool) {
	if n := len(w.samples); n > 0 {
		last := w.samples[n-1]
		if delivered < last.delivered || recovered < last.recovered {
			w.samples = nil
		}
	}
	w.samples = append(w.samples, lossSample{
		at:        now,
		delivered: delivered,
		recovered: recovered,
		loss:      loss,
		hasLoss:   hasLoss,
	})
	w.pruneLocked(now)
}

func (w *residualWindow) pruneLocked(now time.Time) {
	cutoff := now.Add(-w.window)
	drop := 0
	for len(w.samples)-drop > 1 && w.samples[drop].at.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		w.samples = append(w.samples[:0], w.samples[drop:]...)
	}
}

func (w *residualWindow) Evaluate(now time.Time, delivered, recovered uint64, loss float64, hasLoss bool) (float64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if n := len(w.samples); n == 0 {
		w.recordLocked(now, delivered, recovered, loss, hasLoss)
	} else {
		last := w.samples[n-1]
		if delivered < last.delivered || recovered < last.recovered || now.Sub(last.at) >= 2*time.Second {
			w.recordLocked(now, delivered, recovered, loss, hasLoss)
		} else {
			w.pruneLocked(now)
		}
	}

	var sumLoss float64
	nLoss := 0
	allZero := true
	for _, sm := range w.samples {
		if !sm.hasLoss {
			continue
		}
		sumLoss += sm.loss
		nLoss++
		if sm.loss != 0 {
			allZero = false
		}
	}
	includeCurrent := len(w.samples) == 0 || w.samples[len(w.samples)-1].delivered != delivered || w.samples[len(w.samples)-1].recovered != recovered
	if includeCurrent && hasLoss {
		sumLoss += loss
		nLoss++
		if loss != 0 {
			allZero = false
		}
	}
	if nLoss == 0 {
		return 0, false
	}

	avgLoss := sumLoss / float64(nLoss)
	if len(w.samples) >= 2 || (len(w.samples) == 1 && delivered > w.samples[0].delivered) {
		first := w.samples[0]
		if r, ok := ResidualLossFraction(avgLoss, delivered-first.delivered, recovered-first.recovered, allZero); ok {
			return r, true
		}
	}
	return ResidualLossCumulative(avgLoss, delivered, recovered, allZero)
}
