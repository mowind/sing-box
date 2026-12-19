// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ParseRate reads a rate in bits a second: a number and k, M or G (powers of
// 1000), as "100M" or "1.5G". "", "0" and "none" are no bound.
func ParseRate(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" || s == "none" {
		return 0, nil
	}
	mult := map[byte]float64{'k': 1e3, 'K': 1e3, 'm': 1e6, 'M': 1e6, 'g': 1e9, 'G': 1e9}[s[len(s)-1]]
	v, err := strconv.ParseFloat(s[:len(s)-1], 64)
	if mult == 0 || err != nil || v <= 0 || math.IsInf(v, 0) || v*mult > math.MaxInt64/2 {
		return 0, fmt.Errorf("rate %q: want a number and k, M or G (bits a second), as 100M", s)
	}
	return int64(v * mult), nil
}

// rateLine holds the stream connections that share a MaxRate to it: each
// packet takes its time on the line, and its connection's next waits for
// the end of it. Connections that always have a packet ready take turns; one
// that sends little leaves the rest to the others.
type rateLine struct {
	mu   sync.Mutex
	rate float64 // bytes a second
	next time.Time
}

// take puts a datagram of n bytes on the line and returns when it is through.
func (l *rateLine) take(n int) time.Time {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if floor := now.Add(-2 * time.Millisecond); l.next.Before(floor) {
		l.next = floor // as a connection's own pacing has it
	}
	l.next = l.next.Add(time.Duration(float64(n+ipUDPHeader) / l.rate * float64(time.Second)))
	return l.next
}
