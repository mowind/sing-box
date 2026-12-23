// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"math"
	"sync"
	"time"
)

// scoreTally is what a score is made of, over some seconds. The score is how
// good a line the session goes by, out of a hundred, by the rulers it chooses
// its paths with: a point goes for each LeastDelay an answer takes and each
// LeastLoss of what is sent that the line loses, the least differences it
// changes its path for. It is the line's own loss, before repair. A second in
// which nothing got through is worth nothing.
//
// How long a way is counts whether the server is far or the way a roundabout
// one: a tunnel sees the time and not the reason.
type scoreTally struct {
	up, down int           // seconds measured, and seconds in which nothing got through
	delay    time.Duration // over the first, summed: how long to allow for an answer
	loss     float64       // and the share of what is sent there and back that is lost
}

// scoreSecond is what a sample says of its second: of the paths that carry the
// traffic, each way's, the mean.
func scoreSecond(s ScoreSample) (t scoreTally) {
	if s.Silent {
		return scoreTally{down: 1}
	}
	var out, in float64
	var n, nOut, nIn int
	for _, p := range s.Paths {
		if p.Active && p.SRTT > 0 {
			t.delay += p.SRTT + 4*p.RTTVar // what a sender allows for one (RFC 6298)
			n++
		}
		if p.Active && p.OutKnown {
			out += p.LossOut
			nOut++
		}
		if p.CarriesIn && p.InKnown {
			in += p.LossIn
			nIn++
		}
	}
	if n == 0 {
		return scoreTally{}
	}
	t.up, t.delay = 1, t.delay/time.Duration(n)
	t.loss = 1 - (1-out/float64(max(nOut, 1)))*(1-in/float64(max(nIn, 1)))
	return t
}

func (t *scoreTally) add(o scoreTally) {
	t.up, t.down, t.delay, t.loss = t.up+o.up, t.down+o.down, t.delay+o.delay, t.loss+o.loss
}

// score is what the tally comes to; ok is false while nothing was measured.
func (t scoreTally) score() (points int, ok bool) {
	if t.up+t.down == 0 {
		return 0, false
	}
	cost := float64(t.delay)/float64(LeastDelay) + t.loss/LeastLoss + 100*float64(t.down)
	return int(math.Round(max(100-cost/float64(t.up+t.down), 0))), true
}

// RecentScore is the score of the last two minutes, sampled once a second.
type RecentScore struct {
	mu    sync.Mutex
	parts [4]scoreTally // half a minute each
	at    int           // the one being filled
	in    int           // and the seconds in it
}

// Observe folds one sample in.
func (r *RecentScore) Observe(s ScoreSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.in == 30 {
		r.at, r.in = (r.at+1)%len(r.parts), 0
		r.parts[r.at] = scoreTally{}
	}
	r.in++
	r.parts[r.at].add(scoreSecond(s))
}

// Score is the score, once there is something to go by.
func (r *RecentScore) Score() (points int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var all scoreTally
	for _, p := range r.parts {
		all.add(p)
	}
	return all.score()
}
