package tsubasa

import (
	"encoding/binary"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// Tests ported from upstream rc.3 link/paths_test.go and link/rest_test.go,
// adapted to sing-box's flattened package, plus tests for the rc.3 ports,
// in-place keepalive and DecodeOn APIs.

const msT = time.Millisecond

// pairLinks makes a plain (no capabilities announced) client/server link pair
// as upstream's pair helper does: no post-quantum exchange, window 312..532.
func pairLinks(t *testing.T) (cli, srv *Link) {
	t.Helper()
	psk := DerivePSKCached("a sufficiently long link-test pre-shared key")
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResponder(psk)
	i.Announce(0)
	r.Announce(0)
	hello, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, ssrv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	scli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	win := Window{Lo: 312, Hi: 532}
	if cli, err = NewLink(scli, win, DefaultWireMTU, PolicyAuto); err != nil {
		t.Fatal(err)
	}
	if srv, err = NewLink(ssrv, win, DefaultWireMTU, PolicyAuto); err != nil {
		t.Fatal(err)
	}
	return cli, srv
}

// withoutAnswer drops the EventAnswer that a fresh declaration or a
// keepalive asking for a report appends, for tests that assert only what
// the peer said.
func withoutAnswer(evs []Event) []Event {
	out := make([]Event, 0, len(evs))
	for _, ev := range evs {
		if ev.Type != EventAnswer {
			out = append(out, ev)
		}
	}
	return out
}

func TestLinkPortsAskAndAnswer(t *testing.T) {
	cli, srv := pairLinks(t)
	ask := cli.EncodePortsAsk(3)
	evs, path, newest, err := srv.DecodeOn(ask)
	if err != nil {
		t.Fatal(err)
	}
	evs = withoutAnswer(evs)
	if len(evs) != 1 || evs[0].Type != EventCarry || evs[0].Carry != 3 {
		t.Fatalf("ports ask: %+v", evs)
	}
	if !newest || path != 0 {
		t.Fatalf("ports ask arrived on path %d newest %v", path, newest)
	}
	if !srv.SayPorts([]uint16{443, 8443}) {
		t.Fatal("SayPorts reported no change")
	}
	ans := srv.TellOn(path)
	evs, _, _, err = cli.DecodeOn(ans)
	if err != nil {
		t.Fatal(err)
	}
	evs = withoutAnswer(evs)
	if len(evs) != 1 || evs[0].Type != EventPorts || len(evs[0].Ports) != 2 || evs[0].Ports[0] != 443 || evs[0].Ports[1] != 8443 {
		t.Fatalf("ports answer: %+v", evs)
	}
	// carry travels as one byte, clamped on both ends.
	evs, _, _, err = srv.DecodeOn(cli.EncodePortsAsk(300))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || evs[0].Carry != 255 {
		t.Fatalf("carry clamp high: %+v %v", evs, err)
	}
	evs, _, _, err = srv.DecodeOn(cli.EncodePortsAsk(-4))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || evs[0].Carry != 0 {
		t.Fatalf("carry clamp low: %+v %v", evs, err)
	}
	// an answer on another path arrives with that path.
	if !srv.SayPorts([]uint16{53}) {
		t.Fatal("SayPorts reported no change")
	}
	evs, path, _, err = cli.DecodeOn(srv.TellOn(1))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || evs[0].Type != EventPorts || len(evs[0].Ports) != 1 || evs[0].Ports[0] != 53 || path != 1 {
		t.Fatalf("ports answer on path 1: %+v path %d err %v", evs, path, err)
	}
}

func TestLinkKeepaliveInPlaceAndMovedTo(t *testing.T) {
	oldCli, oldSrv := pairLinks(t)
	newCli, newSrv := pairLinks(t)
	if oldCli.ID() == newCli.ID() {
		t.Fatal("two sessions have the same id")
	}
	// A plain keepalive names no session.
	evs, _, _, err := newSrv.DecodeOn(newCli.Keepalive())
	if err != nil || len(evs) != 2 || evs[0].Type != EventKeepalive || evs[0].InPlaceOf != nil || evs[0].Token != 0 || evs[1].Type != EventAnswer || evs[1].Path != 0 {
		t.Fatalf("plain keepalive: %+v %v", evs, err)
	}
	// A keepalive in place of another session carries a datagram of the old
	// one that says the sender has moved to the new one.
	proof := newCli.KeepaliveInPlaceOf(oldCli)
	evs, _, _, err = newSrv.DecodeOn(proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 || evs[0].Type != EventKeepalive || len(evs[0].InPlaceOf) != 0 || evs[1].Type != EventPlace || len(evs[1].InPlaceOf) == 0 || evs[2].Type != EventAnswer || evs[2].Path != 0 {
		t.Fatalf("keepalive in place: %+v", evs)
	}
	inner := evs[1].InPlaceOf
	if !oldSrv.MovedTo(inner, newCli.ID()) {
		t.Fatal("the old end does not see that the datagram names the new session")
	}
	if oldSrv.MovedTo(inner, oldCli.ID()) {
		t.Fatal("the old end takes the datagram for a move to the old session itself")
	}
	if oldSrv.MovedTo(inner, 0) {
		t.Fatal("the old end takes the datagram for a move to session 0")
	}
	if oldSrv.MovedTo(proof, newCli.ID()) {
		t.Fatal("the old end opened the outer datagram, sealed under the new session")
	}
	// A plain keepalive carries no move token: MovedTo does not take it for one.
	if oldSrv.MovedTo(oldCli.Keepalive(), oldCli.ID()) || oldSrv.MovedTo(oldCli.Keepalive(), newCli.ID()) {
		t.Fatal("a plain keepalive is taken for a move")
	}
}

func TestLinkDecodeOnNewest(t *testing.T) {
	cli, srv := pairLinks(t)
	first := cli.KeepaliveOn(0)
	second := cli.KeepaliveOn(0)
	evs, path, newest, err := srv.DecodeOn(second)
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || path != 0 || !newest {
		t.Fatalf("second datagram: evs %+v path %d newest %v err %v", evs, path, newest, err)
	}
	evs, path, newest, err = srv.DecodeOn(first)
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || path != 0 || newest {
		t.Fatalf("first datagram after second: evs %+v path %d newest %v err %v", evs, path, newest, err)
	}
	// On a path nothing has arrived on, the first datagram is the newest.
	evs, path, newest, err = srv.DecodeOn(cli.KeepaliveOn(1))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || path != 1 || !newest {
		t.Fatalf("first datagram on path 1: evs %+v path %d newest %v err %v", evs, path, newest, err)
	}
}

func TestLinkFecKeepRestWide(t *testing.T) {
	cli, srv := pairLinks(t)
	cli.EnableFEC(16, 1)
	if got := cli.Redundancy(); got != 1 {
		t.Fatalf("redundancy after EnableFEC: %d", got)
	}
	// FECCFG at session start says what answer NACKs, whether rest ends and
	// leaves the peer's repairs, unless fewer than least.
	evs, _, _, err := cli.DecodeOn(srv.EncodeFecKeep(5, true))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 0 {
		t.Fatalf("FecKeep event: %+v %v", evs, err)
	}
	if got := cli.Redundancy(); got != 5 {
		t.Fatalf("redundancy after FecKeep(5): %d", got)
	}
	evs, _, _, err = cli.DecodeOn(srv.EncodeFecKeep(2, true))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 0 || cli.Redundancy() != 5 {
		t.Fatalf("a smaller least lowered redundancy: %d evs %+v err %v", cli.Redundancy(), evs, err)
	}
	// A later FECCFG with the rest flag emits the event and marks rest.
	evs, _, _, err = cli.DecodeOn(srv.EncodeFecRest(2))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || evs[0].Type != EventFecCfg || evs[0].Redundancy != 2 {
		t.Fatalf("FecRest: %+v %v", evs, err)
	}
	if !cli.Resting() {
		t.Fatal("not resting after FECCFG rest")
	}
	evs, _, _, err = cli.DecodeOn(srv.EncodeFecWide(1, 50000))
	evs = withoutAnswer(evs)
	if err != nil || len(evs) != 1 || evs[0].Type != EventFecCfg || evs[0].Redundancy != 1 {
		t.Fatalf("FecWide: %+v %v", evs, err)
	}
	if cli.Resting() {
		t.Fatal("still resting after FECCFG wide")
	}
	if evs[0].LossPPM < 45000 || evs[0].LossPPM > 55000 {
		t.Fatalf("loss ppm round trip: %d", evs[0].LossPPM)
	}
}

func TestChooseActivePaths(t *testing.T) {
	// k is a path measured on so many packets that its figure is exact; few is
	// one measured on 200.
	k := func(id uint8, loss float64, rtt time.Duration) pathCandidate {
		return pathCandidate{id: id, loss: loss, n: 1e9, known: true, rtt: rtt}
	}
	few := func(id uint8, loss float64, rtt time.Duration) pathCandidate {
		return pathCandidate{id: id, loss: loss, n: 200, known: true, rtt: rtt}
	}
	for _, tc := range []struct {
		name    string
		cands   []pathCandidate
		current []uint8
		want    []uint8
	}{
		{"nothing measured: stay where the traffic is",
			[]pathCandidate{{id: 0}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{0}},
		{"nothing measured and the current path dead: the first that is not",
			[]pathCandidate{{id: 0, dead: true}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{1}},
		{"everything dead: go on trying where we were",
			[]pathCandidate{{id: 0, dead: true}, {id: 1, dead: true}}, []uint8{0}, []uint8{0}},
		{"paths that lose alike share the traffic",
			[]pathCandidate{k(0, 0.150, 50*msT), k(1, 0.155, 52*msT), k(2, 0.160, 49*msT)}, []uint8{0}, []uint8{0, 1, 2}},
		{"a path that loses twice as much is left out",
			[]pathCandidate{k(0, 0.16, 50*msT), k(1, 0.32, 50*msT), k(2, 0.15, 50*msT)}, []uint8{0, 1, 2}, []uint8{0, 2}},
		{"the current path is dropped for one clearly better",
			[]pathCandidate{k(0, 0.30, 50*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"the margin is a quarter of the best's loss when that is more than two points",
			// best 20%: join within 5 points
			[]pathCandidate{k(0, 0.20, 50*msT), k(1, 0.245, 50*msT), k(2, 0.26, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"two points when the best loses little",
			[]pathCandidate{k(0, 0.01, 50*msT), k(1, 0.025, 50*msT), k(2, 0.04, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"a member stays out to twice the margin",
			[]pathCandidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0, 1}, []uint8{0, 1}},
		{"a non-member at the same loss does not join",
			[]pathCandidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and a member past twice the margin leaves",
			[]pathCandidate{k(0, 0.10, 50*msT), k(1, 0.16, 50*msT)}, []uint8{0, 1}, []uint8{0}},
		{"a path as clean but 50 ms slower would put its packets behind the rest",
			[]pathCandidate{k(0, 0.10, 53*msT), k(1, 0.10, 102*msT), k(2, 0.11, 60*msT)}, []uint8{0}, []uint8{0, 2}},
		{"a slower member stays within the wider bound, not beyond it",
			[]pathCandidate{k(0, 0.10, 50*msT), k(1, 0.10, 72*msT), k(2, 0.10, 80*msT)}, []uint8{0, 1, 2}, []uint8{0, 1}},
		{"of two equally clean, the quicker is the reference",
			[]pathCandidate{k(0, 0.10, 100*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"a dead path is out however clean it was",
			[]pathCandidate{{id: 0, loss: 0.01, known: true, rtt: 50 * msT, dead: true}, k(1, 0.20, 50*msT)}, []uint8{0}, []uint8{1}},
		{"an unmeasured path does not join measured ones",
			[]pathCandidate{k(0, 0.15, 50*msT), {id: 1, rtt: 50 * msT}}, []uint8{0}, []uint8{0}},
		// 200 packets at 14%: the figure is good to 2.5 points, so it may be 10.3.
		{"a path measured on little joins if it may be as good as the best",
			[]pathCandidate{k(0, 0.10, 50*msT), few(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"the same figure measured on much does not",
			[]pathCandidate{k(0, 0.10, 50*msT), k(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and one that loses twice as much is out even on little",
			[]pathCandidate{k(0, 0.16, 50*msT), few(1, 0.32, 50*msT)}, []uint8{0}, []uint8{0}},
	} {
		if got := choosePaths(tc.cands, tc.current, 0, 0); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: active paths %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWithALimitAPathTakesAnothersPlaceOnlyWhenClearlyBetter(t *testing.T) {
	ms := time.Millisecond
	inUse := pathCandidate{id: 0, loss: 0.24, n: 5000, known: true, rtt: 100 * ms}
	for _, tc := range []struct {
		name  string
		other pathCandidate
		want  uint8
	}{
		{"loses a fifth less, on a thousand packets", pathCandidate{loss: 0.195, n: 1000, judged: true, rtt: 100 * ms}, 1},
		{"the same on three hundred: not judged yet", pathCandidate{loss: 0.195, n: 300, rtt: 100 * ms}, 0},
		{"loses less, but not at its worst", pathCandidate{loss: 0.215, n: 900, judged: true, rtt: 100 * ms}, 0},
		{"loses as much", pathCandidate{loss: 0.238, n: 5000, judged: true, rtt: 100 * ms}, 0},
		{"loses as much and is 20 ms quicker", pathCandidate{loss: 0.24, n: 2000, judged: true, rtt: 80 * ms}, 1},
		{"loses as much and is 10 ms quicker", pathCandidate{loss: 0.24, n: 2000, judged: true, rtt: 90 * ms}, 0},
		{"is quicker and loses more", pathCandidate{loss: 0.27, n: 2000, judged: true, rtt: 60 * ms}, 0},
	} {
		tc.other.id, tc.other.known = 1, true
		got := choosePaths([]pathCandidate{inUse, tc.other}, []uint8{0}, 1, 0)
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("a path that %s: the traffic goes on %v, want path %d", tc.name, got, tc.want)
		}
	}

	fresh := []pathCandidate{{id: 0}, {id: 1, loss: 0, n: 80, known: true, rtt: 100 * ms}}
	if got := choosePaths(fresh, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("the path in use not measured yet, another measured first: %v, want [0]", got)
	}
	fresh[0].dead = true
	if got := choosePaths(fresh, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{1}) {
		t.Errorf("the path in use dead, another measured: %v, want [1]", got)
	}

	three := []pathCandidate{
		{id: 0, loss: 0.05, n: 5000, known: true, rtt: 100 * ms},
		{id: 1, loss: 0.20, n: 5000, known: true, rtt: 100 * ms},
		{id: 2, loss: 0.05, n: 2000, known: true, judged: true, rtt: 100 * ms},
	}
	if got := choosePaths(three, []uint8{0, 1}, 2, 0); !reflect.DeepEqual(got, []uint8{0, 2}) {
		t.Errorf("of two that carry, one losing a fifth, and a third losing a twentieth: %v, want [0 2]", got)
	}
	three[1].loss = 0.06
	if got := choosePaths(three, []uint8{0, 1}, 2, 0); !reflect.DeepEqual(got, []uint8{0, 1}) {
		t.Errorf("a third path as good as the two that carry: %v, want [0 1]", got)
	}
	if got := choosePaths(three, []uint8{0, 1, 2}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("three that carry and a limit of one: %v, want [0]", got)
	}
	if got := choosePaths(three, []uint8{0}, 2, 0); len(got) != 2 {
		t.Errorf("one that carries, a limit of two, two more as good: %v", got)
	}
}

func TestAFlowOnTrialIsComparedOverTheTimeItHasBeenOnTrial(t *testing.T) {
	ms := time.Millisecond
	inUse := pathCandidate{id: 0, loss: 0.21, n: 1500, known: true, paired: true, rtt: 100 * ms}
	trial := pathCandidate{id: 1, loss: 0.15, n: 700, known: true, judged: true, paired: true, rtt: 100 * ms}
	trial.since[0].loss, trial.since[0].n = 0.15, 700
	inUse.since[1].loss, inUse.since[1].n = 0.155, 800
	if got := choosePaths([]pathCandidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("the two lose alike since the trial began: the traffic is on %v, want [0]", got)
	}
	inUse.since[1].loss = 0.21
	if got := choosePaths([]pathCandidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{1}) {
		t.Errorf("the flow in use lost 21%% while the one on trial lost 15%%: the traffic is on %v, want [1]", got)
	}
	trial.since[0].n, inUse.since[1].n = 70, 80
	if got := choosePaths([]pathCandidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("six points apart on 70 and 80 packets: the traffic is on %v, want [0]", got)
	}
	trial.since[0].n, inUse.since[1].n = 30, 200
	trial.since[0].loss, inUse.since[1].loss = 0, 0.3
	if got := choosePaths([]pathCandidate{inUse, trial}, []uint8{0}, 1, 0); !reflect.DeepEqual(got, []uint8{0}) {
		t.Errorf("thirty packets of the one since a pause: the traffic is on %v, want [0]", got)
	}
}

func TestAPathIsComparedAsItWouldBeWithTheTrafficOnIt(t *testing.T) {
	for _, tc := range []struct {
		use, idle, cost float64
		want            uint8
	}{
		{0.50, 0.20, 0, 1},
		{0.50, 0.20, 0.40, 0},
		{0.50, 0.02, 0.30, 1},
		{0.80, 0.30, 0.60, 1},
	} {
		inUse := pathCandidate{id: 0, loss: tc.use, n: 4000, known: true, judged: true}
		other := pathCandidate{id: 1, loss: tc.idle, n: 1000, known: true, judged: true}
		if got := choosePaths([]pathCandidate{inUse, other}, []uint8{0}, 1, tc.cost); !reflect.DeepEqual(got, []uint8{tc.want}) {
			t.Errorf("in use losing %.0f%%, another losing %.0f%% idle, carrying costs %.0f%% of what gets through: on %v, want path %d",
				100*tc.use, 100*tc.idle, 100*tc.cost, got, tc.want)
		}
	}
}

func TestWhatCarryingAddsCountsByTheRate(t *testing.T) {
	ps := &pathSet{load: 0.4, loadRate: 1000}
	for _, tc := range []struct{ rate, want float64 }{{1000, 0.4}, {2000, 0.4}, {250, 0.1}, {0, 0}} {
		if ps.rate = tc.rate; math.Abs(ps.loadNow()-tc.want) > 1e-9 {
			t.Errorf("measured as 40%% at 1000 datagrams a second: at %.0f it counts as %.3f, want %.3f", tc.rate, ps.loadNow(), tc.want)
		}
	}
}

// lossyPaths carries datagrams between two links over paths that each lose a
// fraction of what crosses them, in both directions.
type lossyPaths struct {
	t    *testing.T
	loss [16]float64
	rng  *rand.Rand
	sent [16]int // client to server, by path
	echo bool
	// limit: each path carries so many of the client's datagrams in each
	// turn of run and drops the rest, as a limiter would: the path with the
	// traffic on it loses, and one that carries keepalives alone does not.
	limit int
	used  [16]int
}

func pathOf(wire []byte) uint8 { return uint8(binary.BigEndian.Uint64(wire[4:12]) >> 56 & 0x7f) }

func (lp *lossyPaths) carry(to *Link, wires [][]byte, count bool) {
	for _, w := range wires {
		p := pathOf(w)
		if count {
			lp.sent[p]++
			if lp.used[p]++; lp.limit > 0 && lp.used[p] > lp.limit {
				continue
			}
		}
		if lp.rng.Float64() < lp.loss[p] {
			continue
		}
		if _, err := to.Decode(w); err != nil {
			lp.t.Fatalf("decode on path %d: %v", p, err)
		}
	}
}

func (lp *lossyPaths) run(c, s *Link, d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		lp.used = [16]int{}
		for i := 0; i < 8; i++ {
			wires, err := c.Encode([]byte("application datagram"))
			if err != nil {
				lp.t.Fatal(err)
			}
			lp.carry(s, wires, true)
			if lp.echo {
				back, err := s.Encode([]byte("reply"))
				if err != nil {
					lp.t.Fatal(err)
				}
				lp.carry(c, back, false)
			}
		}
		lp.carry(s, c.PathProbes(), true)
		lp.carry(c, s.PathProbes(), false)
		lp.carry(c, s.Tell(), false)
		lp.carry(s, c.Tell(), true)
		time.Sleep(2 * time.Millisecond)
	}
}

func TestTrafficMovesToThePathsThatLoseLeast(t *testing.T) {
	c, s := pairLinks(t)
	c.OpenPaths(4)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(1)), echo: true}
	lp.loss[0], lp.loss[1], lp.loss[2], lp.loss[3] = 0.10, 0.105, 0.40, 0.095
	if got := c.Paths(); len(got) != 4 || !got[0].Active || got[1].Active {
		t.Fatalf("at the start: %+v", got)
	}
	lp.run(c, s, 4*time.Second)

	stats := c.Paths()
	for _, st := range stats {
		want := st.ID != 2
		if st.Active != want || !st.Known || st.Dead {
			t.Fatalf("path %d: active %v (want %v), loss known %v, dead %v; all: %+v", st.ID, st.Active, want, st.Known, st.Dead, stats)
		}
		tolerance := 0.05
		if !st.Active {
			tolerance = 0.15
		}
		if d := st.Loss - lp.loss[st.ID]; d < -tolerance || d > tolerance {
			t.Fatalf("path %d: loss measured as %.3f, is %.2f", st.ID, st.Loss, lp.loss[st.ID])
		}
	}
	// From here the traffic is on the three, in turn.
	lp.sent = [16]int{}
	lp.run(c, s, time.Second)
	total := lp.sent[0] + lp.sent[1] + lp.sent[3]
	for _, p := range []int{0, 1, 3} {
		if share := float64(lp.sent[p]) / float64(total); share < 0.28 || share > 0.39 {
			t.Fatalf("path %d carried %.0f%% of the traffic on the three active paths: %v", p, 100*share, lp.sent[:4])
		}
	}
	if lp.sent[2]*10 > total {
		t.Fatalf("the path that loses 40%% still carried %d datagrams against %d on the others", lp.sent[2], total)
	}
	got := s.Paths()
	if len(got) != 4 {
		t.Fatalf("the server has %d paths open, want 4: %+v", len(got), got)
	}
	for _, st := range got {
		if want := st.ID != 2; st.Active != want || !st.Known {
			t.Fatalf("the server's path %d: active %v (want %v), loss known %v; all: %+v", st.ID, st.Active, want, st.Known, got)
		}
	}
}

func TestTheFirstPathIsNotTakenForDeadWhenASecondOpens(t *testing.T) {
	c, s := pairLinks(t)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(5)), echo: true}
	lp.run(c, s, time.Second+200*time.Millisecond)
	if c.Multipath() || s.Multipath() {
		t.Fatal("a session with one path has several")
	}
	c.Carry(1)
	s.Carry(1)
	path, ok := c.OpenPath()
	if !ok || path != 1 {
		t.Fatalf("OpenPath: %d, %v", path, ok)
	}
	for i := 0; i < 150; i++ {
		lp.run(c, s, 2*time.Millisecond)
		for _, end := range []*Link{c, s} {
			st := end.Paths()
			if len(st) == 2 && (!st[0].Active || st[1].Active || st[0].Dead) {
				t.Fatalf("after %d rounds with a second path: %+v", i, st)
			}
		}
	}
	if st := s.Paths(); len(st) != 2 {
		t.Fatalf("the server has not heard the second path: %+v", st)
	}
	if lp.sent[1] == 0 {
		t.Fatal("nothing was sent on the second path: the test measured nothing")
	}
}

func TestAPathWhoseReportsAreLostIsNotTakenForDead(t *testing.T) {
	for _, back := range []float64{0.5, 0} {
		c, s := pairLinks(t)
		c.OpenPaths(2)
		rng := rand.New(rand.NewSource(11))
		round := func(heard bool) {
			wires, err := c.Encode([]byte("application datagram"))
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, c.PathProbes()...)
			for _, w := range wires {
				if _, err := s.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			for _, w := range append(s.PathProbes(), s.Tell()...) {
				if !heard || rng.Float64() < back {
					continue
				}
				if _, err := c.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			for _, w := range c.Tell() {
				if _, err := s.Decode(w); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); {
			round(true)
		}
		for _, st := range c.Paths() {
			if st.Dead || !st.InKnown || math.Abs(st.LossIn-back) > 0.1 {
				t.Fatalf("with %.0f%% lost on the way back, before the silence: %+v", 100*back, st)
			}
		}
		// Liveness is now counted in unanswered questions, not in silence:
		// with half the reports lost on the way back, chance explains a few
		// unanswered questions, and only enough of them make a path dead.
		if back == 0 {
			// Nothing is lost by chance, so one unanswered question is enough.
			for end := time.Now().Add(1500 * time.Millisecond); ; {
				dead := true
				for _, st := range c.Paths() {
					dead = dead && st.Dead
				}
				if dead {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("with no loss by chance, the paths were not taken for dead after their questions went unanswered: %+v", c.Paths())
				}
				round(false)
			}
			continue
		}
		for end := time.Now().Add(1500 * time.Millisecond); ; {
			asked := true
			for _, st := range c.Paths() {
				if st.Dead {
					t.Fatalf("with %.0f%% lost on the way back, path %d dead after only %d unanswered questions: %+v", 100*back, st.ID, st.Asked, st)
				}
				if st.Asked < 5 {
					asked = false
				}
			}
			if asked {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("with %.0f%% lost on the way back, the paths were not asked enough: %+v", 100*back, c.Paths())
			}
			round(false)
		}
		for end := time.Now().Add(2 * time.Second); ; {
			dead := true
			for _, st := range c.Paths() {
				dead = dead && st.Dead
			}
			if dead {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("with %.0f%% lost on the way back, the paths were not taken for dead after enough questions: %+v", 100*back, c.Paths())
			}
			round(false)
		}
	}
}

func TestKeepalivesLostOnAPathNotInUseAreNotTheSessionsLoss(t *testing.T) {
	c, s := pairLinks(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(9))}
	lp.loss[1] = 0.5
	lp.run(c, s, 3*time.Second)
	if st := c.Paths(); !st[0].Active || st[1].Active {
		t.Fatalf("the client's traffic is not on the first path alone: %+v", st)
	}
	if lp.sent[1] < 50 {
		t.Fatalf("%d keepalives on the second path: too few to have lost any", lp.sent[1])
	}
	got, of := s.Arrived()
	if of < 1000 || got != of {
		t.Errorf("on the path the traffic comes by, %d arrived of %d: nothing was lost on it", got, of)
	}
	if all, allOf := s.sess.Arrived(); allOf-all < 20 {
		t.Fatalf("over every path %d arrived of %d: the second path lost nothing, and the test shows nothing", all, allOf)
	}
}

func TestThePathsThePeerSendsOnAreKnownAcrossAPause(t *testing.T) {
	c, s := pairLinks(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(13)), echo: true}
	lp.loss[0] = 0.3
	lp.run(c, s, 3*time.Second)
	if st := s.Paths(); st[0].Active || !st[1].Active {
		t.Fatalf("the server does not send on the second path alone: %+v", st)
	}
	lp.run(c, s, 2*time.Second)
	time.Sleep(busyFor + 1500*time.Millisecond)
	st := c.Paths()
	if st[1].DataIn < 0 || st[1].DataIn > 100*time.Millisecond {
		t.Errorf("after a pause, the path the server sent on last had its traffic %v before the last of it", st[1].DataIn)
	}
	if st[0].DataIn >= 0 && st[0].DataIn < time.Second {
		t.Errorf("the path the server left seconds before the pause had its traffic %v before the last of it", st[0].DataIn)
	}
}

func TestAPathIsNotDeadForAReportLostBeforeAPause(t *testing.T) {
	c, s := pairLinks(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(17))}
	lp.run(c, s, time.Second)
	wires, err := c.Encode([]byte("the last before the pause"))
	if err != nil {
		t.Fatal(err)
	}
	lp.carry(s, wires, true)
	_ = s.Tell()
	time.Sleep(busyFor + 300*time.Millisecond)
	for i := 0; i < 60; i++ {
		wires, err := c.Encode([]byte("application datagram"))
		if err != nil {
			t.Fatal(err)
		}
		lp.carry(s, wires, true)
	}
	for _, st := range c.Paths() {
		if st.Dead {
			t.Errorf("path %d is dead a moment into the traffic, for a report lost before the pause", st.ID)
		}
	}
	end := time.Now().Add(time.Second + 300*time.Millisecond)
	for time.Now().Before(end) {
		wires, err := c.Encode([]byte("application datagram"))
		if err != nil {
			t.Fatal(err)
		}
		lp.carry(s, wires, true)
		lp.carry(s, c.PathProbes(), true)
		time.Sleep(5 * time.Millisecond)
	}
	for _, st := range c.Paths() {
		if st.Active && !st.Dead {
			t.Errorf("path %d was sent on for more than a second with no report and is not dead", st.ID)
		}
	}
}

func TestBehindALimiterTheTrafficDoesNotGoFromPathToPath(t *testing.T) {
	c, s := pairLinks(t)
	c.OpenPaths(3)
	c.Carry(1)
	c.JudgeOn(150)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(1)), limit: 4}
	on := func() uint8 {
		for _, st := range c.Paths() {
			if st.Active {
				return st.ID
			}
		}
		return 255
	}
	moves, last := 0, on()
	watch := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			lp.run(c, s, 100*time.Millisecond)
			if now := on(); now != last {
				moves, last = moves+1, now
			}
		}
	}
	watch(10 * time.Second)
	c.ps.mu.Lock()
	load := c.ps.load
	c.ps.mu.Unlock()
	if moves != 1 || load < 0.3 {
		t.Fatalf("the traffic moved %d times in 10 s among three paths that lose alike under it (want once), and carrying is taken to cost %.0f%% of what a path delivers (half the traffic is dropped)", moves, 100*load)
	}
	lp.loss[last] = 0.6
	was := last
	watch(6 * time.Second)
	if moves != 2 || last == was {
		t.Fatalf("the traffic moved %d times in all and is on path %d: want it moved once more, off path %d which loses most", moves, last, was)
	}
}

func TestAnEndAskedToRestRepairsWhatItSendsMuchOf(t *testing.T) {
	cli, srv := pairLinks(t)
	cli.EnableFEC(16, 1)
	srv.EnableFEC(16, 1)
	interval := func(n int) [][]byte {
		t.Helper()
		var wires [][]byte
		for i := 0; i < n; i++ {
			w, err := cli.Encode(make([]byte, 600))
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, w...)
		}
		return append(wires, cli.Flush()...)
	}
	if n := len(interval(200)); n != 213 {
		t.Fatalf("not asked to rest: 200 datagrams went as %d packets, want 213 (a repair to every 16)", n)
	}
	if _, err := cli.Decode(srv.EncodeFecRest(1)); err != nil || !cli.Resting() {
		t.Fatalf("the client did not take the word to rest (%v)", err)
	}
	interval(200)
	for i := 0; i < 3; i++ {
		if n := len(interval(200)); n != 202 {
			t.Fatalf("at rest and sending much: 200 datagrams went as %d packets, want 202 (generations of 128 and 72, a repair each)", n)
		}
	}
	wires := interval(200)
	delivered := 0
	for i, w := range wires {
		if i == 40 {
			continue
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				delivered++
			}
		}
	}
	if delivered != 200 || srv.Rebuilt() != 1 {
		t.Fatalf("one packet of a wide generation lost: %d of 200 datagrams delivered, %d rebuilt", delivered, srv.Rebuilt())
	}
	for i := 0; i < 20; i++ {
		interval(5)
	}
	if n := len(interval(5)); n != 5 {
		t.Fatalf("at rest and sending little: 5 datagrams went as %d packets", n)
	}
	if _, err := cli.Decode(srv.EncodeFecWide(1, 0)); err != nil || cli.Resting() {
		t.Fatalf("the client did not take the word that the rest is over (%v)", err)
	}
	if n := len(interval(5)); n != 6 {
		t.Fatalf("let to widen and sending little: 5 datagrams went as %d packets, want 6", n)
	}
	interval(200)
	if n := len(interval(200)); n != 202 {
		t.Fatalf("let to widen and sending much: 200 datagrams went as %d packets, want 202", n)
	}
	if _, err := cli.Decode(srv.EncodeFecCfg(1, 0)); err != nil {
		t.Fatal(err)
	}
	if n := len(interval(200)); n != 213 {
		t.Fatalf("no longer let to widen: 200 datagrams went as %d packets, want 213", n)
	}
}
