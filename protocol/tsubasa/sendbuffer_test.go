package tsubasa

import (
	"math"
	"testing"
)

func TestStreamSendBufferFor(t *testing.T) {
	const own = 8 << 20
	tests := []struct {
		name  string
		limit int64
		want  int
	}{
		{"unlimited", math.MaxInt64, 0},
		{"own window exactly", 32 * own, 0},
		{"above own window", 64 * own, 0},
		{"below own window", 16 * own, own / 2},
		{"one megabyte", 1 << 20, 64 << 10},
		{"minimum", 1 << 10, 64 << 10},
	}
	for _, tc := range tests {
		if got := streamSendBufferFor(tc.limit); got != tc.want {
			t.Errorf("%s: streamSendBufferFor(%d) = %d, want %d", tc.name, tc.limit, got, tc.want)
		}
	}
}
