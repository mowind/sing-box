//go:build linux

package tsubasa

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestPlanGSORuns(t *testing.T) {
	makePkts := func(sizes ...int) [][]byte {
		out := make([][]byte, len(sizes))
		for i, sz := range sizes {
			out[i] = make([]byte, sz)
		}
		return out
	}

	// 10 full-size packets: split into run of 8 + run of 2.
	pkts10 := makePkts(1200, 1200, 1200, 1200, 1200, 1200, 1200, 1200, 1200, 1200)
	runs := planGSORuns(pkts10, true)
	if len(runs) != 2 || runs[0] != [2]int{0, 8} || runs[1] != [2]int{8, 10} {
		t.Fatalf("unexpected 10-pkt GSO runs: %v", runs)
	}

	// Shorter trailing packet >= gsoMinSize ends run, < gsoMinSize stays singleton.
	pktsMixed := makePkts(1200, 1200, 1050, 1200, 300, 1200, 1200)
	runs = planGSORuns(pktsMixed, true)
	want := [][2]int{{0, 3}, {3, 4}, {4, 5}, {5, 7}}
	if len(runs) != len(want) {
		t.Fatalf("got runs %v, want %v", runs, want)
	}
	for i := range want {
		if runs[i] != want[i] {
			t.Fatalf("run %d: got %v, want %v", i, runs[i], want[i])
		}
	}

	// segment=false forces every packet standalone.
	runs = planGSORuns(pkts10, false)
	if len(runs) != 10 {
		t.Fatalf("expected 10 standalone runs, got %d", len(runs))
	}
}

func TestUDPBatchWriterLoopback(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	bw := newUDPBatchWriter(tx)
	if bw == nil {
		t.Fatal("expected non-nil udpBatchWriter")
	}

	var sent [][]byte
	for i := 0; i < 6; i++ {
		b := bytes.Repeat([]byte{byte('a' + i)}, 1100)
		sent = append(sent, b)
	}
	// Test both segmented (auto-falls back if kernel/loopback refuses GSO) and unsegmented.
	for _, seg := range []bool{false, true} {
		if err := bw.writeBatch(sent, nil, seg); err != nil {
			t.Fatalf("writeBatch(seg=%v) failed: %v", seg, err)
		}
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		for i := 0; i < len(sent); i++ {
			n, _, rerr := rx.ReadFromUDP(buf)
			if rerr != nil {
				t.Fatalf("ReadFromUDP(seg=%v, idx=%d) failed: %v", seg, i, rerr)
			}
			if !bytes.Equal(buf[:n], sent[i]) {
				t.Fatalf("packet %d mismatch (len %d vs %d)", i, n, len(sent[i]))
			}
		}
	}
}
