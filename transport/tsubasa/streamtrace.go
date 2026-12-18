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
			sent := st.SentBytes - last.SentBytes
			lost := st.LostBytes - last.LostBytes
			got := st.DeliveredBytes - last.DeliveredBytes
			if sent == 0 && lost == 0 && got == 0 {
				last = st
				continue
			}
			mbit := func(bytes float64) float64 { return bytes * 8 / 1e6 }
			rate := func(bytes uint64) float64 { return mbit(float64(bytes)) * per }
			share := 0.0
			if lost+got > 0 {
				share = float64(lost) / float64(lost+got)
			}
			log.Info(fmt.Sprintf(
				"tsubasa: stream trace %s: %s est %.2f pacing %.2f Mbit/s (x%.2f for loss; below %.1f%% at %.1f%% overdriven %v) cwnd %d inflight %d srtt %v min %v | %v: sent %.2f delivered %.2f lost %.2f Mbit/s (%.0f%%) | found lost %d spurious %d ptos %d repairs %d resume %q filled %v",
				tag, st.Mode, mbit(st.Bandwidth), mbit(st.PacingRate), st.LossFactor, st.LossBelow*100, st.LossAt*100, st.Overdriven,
				st.Cwnd, st.Inflight, st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond),
				streamTrace, rate(sent), rate(got), rate(lost), share*100,
				st.Lost-last.Lost, st.Spurious-last.Spurious, st.PTOs-last.PTOs, st.TailRepairs-last.TailRepairs, st.Resume, st.Filled,
			))
			last = st
		}
	}()
}
