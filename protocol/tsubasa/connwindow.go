package tsubasa

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
)

// parseConnWindow parses how much a stream connection lets its peer send
// ahead of what is read, as 32M (K, M or G: 1024, 1024², 1024³ bytes); ""
// and "0" are 0, the stream layer's own. Less than 256K is refused: a
// stream has a quarter of it, which would be a few packets.
func parseConnWindow(s string) (uint64, error) {
	s = strings.ToLower(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	shift := map[byte]uint{'k': 10, 'K': 10, 'm': 20, 'M': 20, 'g': 30, 'G': 30}[s[len(s)-1]]
	v, err := strconv.ParseUint(s[:len(s)-1], 10, 64)
	if shift == 0 || err != nil || v > 1<<(40-shift) {
		return 0, fmt.Errorf("%q: want a whole number and K, M or G, as 32M", s)
	}
	if v<<shift < 256<<10 {
		return 0, fmt.Errorf("%q: 256K at the least", s)
	}
	return v << shift, nil
}

// connWindowFor returns how much a stream connection may let its peer send
// ahead of what is read in a process whose runtime was told to keep within
// limit bytes of memory (math.MaxInt64: it was told nothing): a quarter of
// the limit where that is below the stream layer's own 32 MB (0 leaves
// it), and never below the least a configuration may set. Ported from
// yamabiko rc.3 cmd/yamabiko/main.go connWindowFor.
func connWindowFor(limit int64) uint64 {
	const own = 32 << 20
	if limit/4 >= own {
		return 0
	}
	return uint64(max(limit/4, 256<<10))
}

func defaultConnWindow() uint64 {
	return connWindowFor(debug.SetMemoryLimit(-1))
}
