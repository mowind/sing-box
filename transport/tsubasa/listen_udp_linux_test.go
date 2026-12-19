//go:build linux

package tsubasa

import "testing"

// A UDP wire opened through ListenUDP must carry SO_REUSEPORT when asked, or
// the server's workers fan-out silently degrades to one socket (the sibling
// binds fail with EADDRINUSE and reusePortConns swallows that).
func TestListenUDPReusePortFanOut(t *testing.T) {
	base, err := ListenUDP("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := reusePortConns(base, 1); len(got) != 1 || got[0] != base {
		t.Fatalf("reusePortConns(base, 1) returned %d sockets, want just base", len(got))
	}
	conns := reusePortConns(base, 3)
	for _, c := range conns {
		defer c.Close()
	}
	if len(conns) != 3 {
		t.Fatalf("reusePort=true: got %d sockets, want 3", len(conns))
	}
	for i, c := range conns {
		if c.LocalAddr().String() != base.LocalAddr().String() {
			t.Fatalf("socket %d bound to %s, want %s", i, c.LocalAddr(), base.LocalAddr())
		}
	}

	plain, err := ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if got := reusePortConns(plain, 3); len(got) != 1 {
		for _, c := range got[1:] {
			c.Close()
		}
		t.Fatalf("reusePort=false: got %d sockets, want 1 (no SO_REUSEPORT on the base)", len(got))
	}
}
