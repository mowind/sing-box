package tsubasa

import (
	"strings"
	"testing"
)

func TestParsePortRange(t *testing.T) {
	cases := []struct {
		in   string
		want PortRange
		ok   bool
	}{
		{"", PortRange{}, true},
		{"  ", PortRange{}, true},
		{"15000-15999", PortRange{15000, 15999}, true},
		{" 15000-15999 ", PortRange{15000, 15999}, true},
		{"15300", PortRange{15300, 15300}, true},
		{"1-65535", PortRange{1, 65535}, true},
		{"1-1", PortRange{1, 1}, true},
		{"off", PortRange{}, false},
		{"0-5", PortRange{}, false},
		{"200-100", PortRange{}, false},
		{"5-70000", PortRange{}, false},
		{"65536", PortRange{}, false},
		{"abc", PortRange{}, false},
		{"1-2-3", PortRange{}, false},
		{"-5", PortRange{}, false},
		{"5-", PortRange{}, false},
		{"1-0", PortRange{}, false},
		{"+1-2", PortRange{}, false},
		{"1-+2", PortRange{}, false},
		{"1--2", PortRange{}, false},
	}
	for _, tc := range cases {
		got, err := ParsePortRange(tc.in)
		if tc.ok {
			if err != nil {
				t.Fatalf("ParsePortRange(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParsePortRange(%q) = %v, want %v", tc.in, got, tc.want)
			}
			continue
		}
		if err == nil {
			t.Fatalf("ParsePortRange(%q) = %v, want an error", tc.in, got)
		}
		if !strings.Contains(err.Error(), "want FIRST-LAST") {
			t.Fatalf("ParsePortRange(%q) error %q does not say what a range looks like", tc.in, err)
		}
	}
}

func TestPortRangeMethods(t *testing.T) {
	var zero PortRange
	if zero.IsSet() || zero.Count() != 0 || zero.Contains(1) {
		t.Fatal("an unset range has ports")
	}
	if err := zero.Validate(); err != nil {
		t.Fatalf("an unset range is not valid: %v", err)
	}

	r := PortRange{First: 15000, Last: 15999}
	if !r.IsSet() || r.Count() != 1000 {
		t.Fatalf("range %v: IsSet=%v Count=%d, want true and 1000", r, r.IsSet(), r.Count())
	}
	for _, p := range []uint16{15000, 15300, 15999} {
		if !r.Contains(p) {
			t.Fatalf("range %v does not contain %d", r, p)
		}
	}
	for _, p := range []uint16{0, 14999, 16000, 65535} {
		if r.Contains(p) {
			t.Fatalf("range %v contains %d", r, p)
		}
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("valid range: %v", err)
	}

	for _, bad := range []PortRange{{0, 5}, {5, 0}, {200, 100}} {
		err := bad.Validate()
		if err == nil || !strings.Contains(err.Error(), "tsubasa: server_port_range") {
			t.Fatalf("Validate(%v) = %v, want an error naming server_port_range", bad, err)
		}
	}
}

func TestPortRangeString(t *testing.T) {
	cases := []struct {
		r    PortRange
		want string
	}{
		{PortRange{}, ""},
		{PortRange{First: 15000, Last: 15999}, "15000-15999"},
		{PortRange{First: 15300, Last: 15300}, "15300"},
		{PortRange{First: 1, Last: 65535}, "1-65535"},
	}
	for _, tc := range cases {
		if got := tc.r.String(); got != tc.want {
			t.Fatalf("PortRange%v.String() = %q, want %q", tc.r, got, tc.want)
		}
	}
}

func TestConfigValidateServerPortRange(t *testing.T) {
	cfg := Config{PSK: make([]byte, PSKSize)}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("baseline config: %v", err)
	}
	cfg.ServerPortRange = PortRange{First: 200, Last: 100}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "tsubasa: server_port_range 200-100") {
		t.Fatalf("Validate with reversed range = %v, want an error naming the range", err)
	}
}
