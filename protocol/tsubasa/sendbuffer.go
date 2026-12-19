package tsubasa

import "runtime/debug"

// streamSendBufferFor returns how many bytes a stream may hold unsent in a
// process whose runtime was told to keep within limit bytes of memory
// (math.MaxInt64: it was told nothing). Ported from yamabiko rc.3
// internal/yamabiko/main.go sendBufferFor.
func streamSendBufferFor(limit int64) int {
	const own = 8 << 20
	if limit/32 >= own {
		return 0
	}
	return int(max(limit/32, 64<<10))
}

func defaultStreamSendBuffer() int {
	return streamSendBufferFor(debug.SetMemoryLimit(-1))
}
