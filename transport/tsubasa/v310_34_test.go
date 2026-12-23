package tsubasa

import (
	"bytes"
	"sync"
	"testing"
)

func TestObfsNoNonceTwice(t *testing.T) {
	o := NewObfuscator(make([]byte, 32), ObfsModePlain)
	const each = 5000
	got := make(chan string, 8*each)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range each {
				got <- string(o.Wrap([]byte("x"))[:ObfsOverhead])
			}
		})
	}
	wg.Wait()
	close(got)
	seen := make(map[string]bool, 8*each)
	for n := range got {
		if seen[n] {
			t.Fatalf("the prefix and nonce %x came twice", n)
		}
		seen[n] = true
	}
}

func TestObfsWrapToAndUnwrapTo(t *testing.T) {
	for _, mode := range []ObfsMode{ObfsModePlain, ObfsModeTLS, ObfsModeQUIC, ObfsModeDTLS} {
		o := NewObfuscator(make([]byte, 32), mode)
		for n := range 300 {
			want := bytes.Repeat([]byte{byte(n)}, n)
			b := append(make([]byte, o.Overhead()), want...)
			o.WrapIn(b)
			if n >= 16 && bytes.Contains(b, want) {
				t.Fatalf("%s %d bytes: not hidden", mode, n)
			}
			if got, err := o.Unwrap(b); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s %d bytes: %x, %v", mode, n, got, err)
			}
			for _, size := range []int{n / 2, n, n + 50} {
				dst := bytes.Repeat([]byte{0xa5}, size)
				got, err := o.UnwrapTo(dst, b)
				if err != nil || !bytes.Equal(got, want[:min(size, n)]) || !bytes.Equal(dst[len(got):], bytes.Repeat([]byte{0xa5}, size-len(got))) {
					t.Fatalf("%s %d bytes into %d: %x, %v", mode, n, size, dst, err)
				}
			}
			w := o.WrapTo(bytes.Repeat([]byte{0xa5}, 400), want)
			for _, buf := range [][]byte{b, w} {
				if got, err := o.UnwrapIn(buf); err != nil || len(buf) != o.Overhead()+n || !bytes.Equal(got, want) || !bytes.Equal(buf[o.Overhead():], want) {
					t.Fatalf("%s %d bytes where they lie: %x, %v", mode, n, got, err)
				}
			}
		}
	}
}

func TestHowManyThePeerHasSent(t *testing.T) {
	var l Link
	for i, c := range []struct {
		seq  uint32
		want uint64
	}{{0, 1}, {1, 2}, {3, 4}, {2, 4}, {4, 5}} {
		if l.came(c.seq); l.PeerSent() != c.want {
			t.Fatalf("step %d, number %d: %d sent, want %d", i, c.seq, l.PeerSent(), c.want)
		}
	}
	l.nSent.Store(1<<32 - 2)
	for _, c := range []struct {
		seq  uint32
		want uint64
	}{{1<<32 - 2, 1<<32 - 1}, {0, 1<<32 + 1}, {1<<32 - 1, 1<<32 + 1}, {5, 1<<32 + 6}} {
		if l.came(c.seq); l.PeerSent() != c.want {
			t.Fatalf("number %d: %d sent, want %d", c.seq, l.PeerSent(), c.want)
		}
	}
}
