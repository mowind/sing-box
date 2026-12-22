package tsubasa

import (
	"math"
	"testing"
)

func TestParseConnWindow(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    uint64
		wantErr string
	}{
		{"empty", "", 0, ""},
		{"zero", "0", 0, ""},
		{"256K", "256K", 256 << 10, ""},
		{"one M", "1M", 1 << 20, ""},
		{"two G", "2G", 2 << 30, ""},
		{"lower case", "512k", 512 << 10, ""},
		{"largest", "1024G", 1 << 40, ""},
		{"too small", "128K", 0, `"128k": 256K at the least`},
		{"zero suffix", "0K", 0, `"0k": 256K at the least`},
		{"no suffix", "1", 0, `"1": want a whole number and K, M or G, as 32M`},
		{"fraction", "1.5M", 0, `"1.5m": want a whole number and K, M or G, as 32M`},
		{"bad suffix", "1T", 0, `"1t": want a whole number and K, M or G, as 32M`},
		{"too large", "1025G", 0, `"1025g": want a whole number and K, M or G, as 32M`},
	}
	for _, tc := range tests {
		got, err := parseConnWindow(tc.input)
		if tc.wantErr != "" {
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("%s: parseConnWindow(%q) error = %v, want %q", tc.name, tc.input, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: parseConnWindow(%q) unexpected error: %v", tc.name, tc.input, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: parseConnWindow(%q) = %d, want %d", tc.name, tc.input, got, tc.want)
		}
	}
}

func TestConnWindowFor(t *testing.T) {
	const own = 32 << 20
	tests := []struct {
		name  string
		limit int64
		want  uint64
	}{
		{"unlimited", math.MaxInt64, 0},
		{"own window exactly", 4 * own, 0},
		{"above own window", 8 * own, 0},
		{"below own window", 2 * own, own / 2},
		{"one megabyte", 1 << 20, 256 << 10},
		{"minimum", 1 << 10, 256 << 10},
		{"four megabytes", 4 << 20, 1 << 20},
	}
	for _, tc := range tests {
		if got := connWindowFor(tc.limit); got != tc.want {
			t.Errorf("%s: connWindowFor(%d) = %d, want %d", tc.name, tc.limit, got, tc.want)
		}
	}
}
