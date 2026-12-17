package rstream

import "time"

type reorder struct {
	widen     int
	recent    [64]uint64
	next      int
	quietFrom time.Time
}

const (
	maxReorderWiden  = 4
	reorderQuietRTTs = 64
)

func (r *reorder) countRule() bool { return r.widen == 0 }

func (r *reorder) extra(minRTT time.Duration) time.Duration {
	return minRTT / 4 * time.Duration(r.widen)
}

func (r *reorder) declared(pn uint64, repairable bool) {
	if repairable {
		return
	}
	r.recent[r.next] = pn + 1
	r.next = (r.next + 1) % len(r.recent)
}

func (r *reorder) covered(pn uint64) {
	for i, v := range r.recent {
		if v == pn+1 {
			r.recent[i] = 0
		}
	}
}

func (r *reorder) acked(ranges []ackRange, now time.Time) int {
	n := 0
	for i, v := range r.recent {
		if v == 0 || !inRanges(ranges, v-1) {
			continue
		}
		r.recent[i] = 0
		n++
		r.widen = min(r.widen+1, maxReorderWiden)
		r.quietFrom = now
	}
	return n
}

func (r *reorder) decay(now time.Time, srtt time.Duration) {
	if r.widen == 0 || srtt <= 0 || now.Sub(r.quietFrom) < reorderQuietRTTs*srtt {
		return
	}
	r.quietFrom = now
	r.widen--
}
