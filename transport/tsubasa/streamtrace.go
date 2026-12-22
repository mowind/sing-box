package tsubasa

import (
	"fmt"
	"os"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
	"github.com/sagernet/sing/common/logger"
)

var streamTrace = traceEvery(os.Getenv("TSUBASA_STREAM_TRACE"))

func traceEvery(v string) time.Duration {
	if v == "" {
		return 0
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 10*time.Millisecond {
		return d
	}
	return time.Second
}

func traceStream(log logger.ContextLogger, tag string, conn *rstream.Conn) {
	if streamTrace <= 0 || log == nil || conn == nil {
		return
	}
	go func() {
		per := 1 / streamTrace.Seconds()
		t := time.NewTicker(streamTrace)
		defer t.Stop()
		last := conn.Stats()
		for {
			select {
			case <-conn.Done():
				return
			case <-t.C:
			}
			st := conn.Stats()
			sent, got := st.SentBytes-last.SentBytes, st.DeliveredBytes-last.DeliveredBytes
			lost := st.Lost - last.Lost // packets of the path, by its account
			if sent == 0 && lost == 0 && got == 0 {
				last = st
				continue
			}
			mbit := func(bytes float64) float64 { return bytes * 8 / 1e6 }
			rate := func(bytes uint64) float64 { return mbit(float64(bytes)) * per }
			log.Info(fmt.Sprintf(
				"tsubasa: stream trace %s: %s est %.2f pacing %.2f Mbit/s (x%.2f for loss; below %.1f%% at %.1f%% overdriven %v, knee %.2f) window %d on the path %d srtt %v min %v keep %v | %v: sent %.2f delivered %.2f Mbit/s | the path lost %d packets, timeouts %d repairs %d resume %q filled %v | turns %d for packets, %d for the timer, %d else; %d packets in %d sends",
				tag, st.Mode, mbit(st.Bandwidth), mbit(st.PacingRate), st.LossFactor, st.LossBelow*100, st.LossAt*100, st.Overdriven, mbit(st.Knee),
				st.Cwnd, st.Inflight, st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond), st.Keep.Round(10*time.Microsecond),
				streamTrace, rate(sent), rate(got),
				lost, st.PTOs-last.PTOs, st.Repairs-last.Repairs, st.Resume, st.Filled,
				st.Turns[0]-last.Turns[0], st.Turns[1]-last.Turns[1], st.Turns[2]-last.Turns[2], st.SentPackets-last.SentPackets, st.Flushes-last.Flushes,
			))
			last = st
		}
	}()
}
