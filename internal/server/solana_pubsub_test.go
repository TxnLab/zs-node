/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/solanafake"
)

// notifiedSlot is the slot fakePubSub's notifications carry, which no status
// the fake cluster reports does, so a result carrying it came from the socket.
const notifiedSlot = 77

// fakePubSub is an RPC's websocket: it arms every signatureSubscribe and,
// when notify is set, sends its notification straight after.
type fakePubSub struct {
	notify bool
	// dropFirst closes the first connection as soon as it opens, dropAll
	// every one; set dropAll before anything dials.
	dropFirst, dropAll bool

	mu     sync.Mutex
	conns  int
	connAt []time.Time
	subs   []string // each subscribe's commitment
	srv    *httptest.Server
}

func newFakePubSub(t *testing.T, notify, dropFirst bool) *fakePubSub {
	t.Helper()
	f := &fakePubSub{notify: notify, dropFirst: dropFirst}
	// websocket.Server, not Handler, which would check the Origin.
	f.srv = httptest.NewServer(websocket.Server{Handler: f.serve})
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePubSub) url() string { return "ws" + strings.TrimPrefix(f.srv.URL, "http") }

func (f *fakePubSub) counts() (conns int, subs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, append([]string(nil), f.subs...)
}

func (f *fakePubSub) serve(ws *websocket.Conn) {
	f.mu.Lock()
	f.conns++
	f.connAt = append(f.connAt, time.Now())
	n := f.conns
	f.mu.Unlock()
	if f.dropAll || f.dropFirst && n == 1 {
		return
	}
	var next uint64
	for {
		var msg string
		if websocket.Message.Receive(ws, &msg) != nil {
			return
		}
		var req struct {
			ID     uint64            `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if json.Unmarshal([]byte(msg), &req) != nil {
			return
		}
		if req.Method != "signatureSubscribe" {
			_ = websocket.Message.Send(ws, fmt.Sprintf(`{"jsonrpc":"2.0","result":true,"id":%d}`, req.ID))
			continue
		}
		next++
		var cfg struct {
			Commitment string `json:"commitment"`
		}
		if len(req.Params) > 1 {
			_ = json.Unmarshal(req.Params[1], &cfg)
		}
		f.mu.Lock()
		f.subs = append(f.subs, cfg.Commitment)
		f.mu.Unlock()
		_ = websocket.Message.Send(ws, fmt.Sprintf(`{"jsonrpc":"2.0","result":%d,"id":%d}`, next, req.ID))
		if f.notify {
			_ = websocket.Message.Send(ws, fmt.Sprintf(
				`{"jsonrpc":"2.0","method":"signatureNotification","params":{"result":{"context":{"slot":%d},"value":{"err":null}},"subscription":%d}}`,
				notifiedSlot, next))
		}
	}
}

// watchedReserve is a reserve over chain whose watches use ps's socket,
// once it is open.
func watchedReserve(t *testing.T, chain *reserveChain, ps *fakePubSub) *solanaReserve {
	t.Helper()
	s := newSolanaReserve(SolanaRail{RPC: chain, PubSubURL: ps.url(), Config: &zsescrow.Config{}}, nil)
	t.Cleanup(s.close)
	waitFor(t, "the socket to open", func() bool { return s.pubsub.current() != nil })
	return s
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newReserveChain() *reserveChain {
	return &reserveChain{Chain: &solanafake.Chain{Accounts: map[solana.PublicKey]*rpc.Account{}}}
}

// The notification decides, where the open has no status for a poll to find,
// and the only status read is the one a watch makes after it arms.
func TestSolanaConfirm_TheSocketsNotificationDecides(t *testing.T) {
	ps := newFakePubSub(t, true, false)
	chain := newReserveChain()
	s := watchedReserve(t, chain, ps)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	res, err := s.confirm(ctx, solana.Signature{1}, 1000, rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if res.Slot != notifiedSlot || res.Err != nil {
		t.Fatalf("result %+v; want the notification's, slot %d and no error", res, notifiedSlot)
	}
	// The poll beside the watch is cancelled, not waited out.
	if took := time.Since(start); took >= s.pubsub.backstop {
		t.Fatalf("took %v, past the %v backstop", took, s.pubsub.backstop)
	}
	if got := s.pubsub.notified.Load(); got != 1 {
		t.Fatalf("%d watches decided by a notification; want 1", got)
	}
	if _, subs := ps.counts(); len(subs) != 1 || subs[0] != string(rpc.Confirmed) {
		t.Fatalf("subscribes %q; want one at confirmed", subs)
	}
	chain.mu.Lock()
	reads := chain.statusReads
	chain.mu.Unlock()
	if reads != 1 {
		t.Fatalf("%d status reads; want 1, the read after the watch arms", reads)
	}
}

// landsAfter makes the open's status nil until d from now, then confirmed at
// slot 5: the watch's read after it arms sees nothing, a later poll sees it.
func (c *reserveChain) landsAfter(d time.Duration) {
	at := time.Now().Add(d)
	c.mu.Lock()
	c.statusFn = func() *rpc.SignatureStatus {
		if time.Now().Before(at) {
			return nil
		}
		return &rpc.SignatureStatus{Slot: 5, ConfirmationStatus: rpc.Confirmed}
	}
	c.mu.Unlock()
}

// A socket that arms the watch and never notifies costs the backstop: the
// poll beside the watch finds the open well inside the 5 s windows the settle
// slot and a no-verdict send wait in, where the watch alone would read no
// status until the blockhash expired.
func TestSolanaConfirm_ASilentSocketIsBackstoppedByThePoll(t *testing.T) {
	ps := newFakePubSub(t, false, false)
	chain := newReserveChain()
	s := watchedReserve(t, chain, ps)
	chain.landsAfter(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	res, err := s.confirm(ctx, solana.Signature{2}, 1000, rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if res.Slot != 5 {
		t.Fatalf("result %+v; want the polled status's slot 5", res)
	}
	took := time.Since(start)
	if took < s.pubsub.backstop {
		t.Fatalf("returned after %v, before the %v backstop: the watch was not consulted", took, s.pubsub.backstop)
	}
	if took > s.pubsub.backstop+2*openStatusPoll {
		t.Fatalf("returned after %v; the poll should find a landed open within a poll of the %v backstop", took, s.pubsub.backstop)
	}
	if _, subs := ps.counts(); len(subs) != 1 {
		t.Fatalf("subscribes %q; want one", subs)
	}
	if got := s.pubsub.notified.Load(); got != 0 {
		t.Fatalf("%d watches decided by a notification; the socket sent none", got)
	}
}

// A socket the poll keeps beating is closed and redialed, so a provider node
// that stopped notifying is not kept for good.
func TestSolanaConfirm_ASocketThatStopsNotifyingIsRedialed(t *testing.T) {
	ps := newFakePubSub(t, false, false)
	chain := newReserveChain()
	s := watchedReserve(t, chain, ps)
	s.pubsub.backstop = 20 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range pubsubMaxMisses {
		if conns, _ := ps.counts(); conns != 1 {
			t.Fatalf("%d connections after %d missed notifications; want the first kept until %d", conns, i, pubsubMaxMisses)
		}
		chain.landsAfter(10 * time.Millisecond)
		if _, err := s.confirm(ctx, solana.Signature{byte(10 + i)}, 1000, rpc.Confirmed); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "a redial", func() bool {
		conns, _ := ps.counts()
		return conns >= 2 && s.pubsub.current() != nil
	})
}

// failFirstStatus fails the first status read, which is the watch's read
// after it arms: the poll beside it reads only from the backstop on.
type failFirstStatus struct {
	*reserveChain
	failed bool
}

func (c *failFirstStatus) GetSignatureStatuses(ctx context.Context, sigs []solana.Signature, b bool) ([]*rpc.SignatureStatus, error) {
	c.mu.Lock()
	first := !c.failed
	c.failed = true
	c.mu.Unlock()
	if first {
		return nil, errors.New("rpc blip")
	}
	return c.reserveChain.GetSignatureStatuses(ctx, sigs, b)
}

func (w *pubsubWatch) missCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.misses
}

// A poll that wins because the watch's read failed says nothing about the
// socket, so an RPC blip doesn't count toward closing a socket that notifies.
func TestSolanaConfirm_AFailedWatchIsNotASocketMiss(t *testing.T) {
	ps := newFakePubSub(t, false, false)
	chain := newReserveChain()
	chain.landsAfter(0)
	rpcc := &failFirstStatus{reserveChain: chain}
	s := newSolanaReserve(SolanaRail{RPC: rpcc, PubSubURL: ps.url(), Config: &zsescrow.Config{}}, nil)
	t.Cleanup(s.close)
	waitFor(t, "the socket to open", func() bool { return s.pubsub.current() != nil })
	s.pubsub.backstop = 100 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.confirm(ctx, solana.Signature{4}, 1000, rpc.Confirmed); err != nil {
		t.Fatal(err)
	}
	rpcc.mu.Lock()
	failed := rpcc.failed
	rpcc.mu.Unlock()
	if !failed {
		t.Fatal("no status read failed; the test proves nothing")
	}
	if got := s.pubsub.missCount(); got != 0 {
		t.Fatalf("%d misses after the watch's read failed; want 0", got)
	}
}

// A caller giving up decides nothing: neither side is credited.
func TestSolanaConfirm_ACancelledConfirmIsNeitherAMissNorANotification(t *testing.T) {
	ps := newFakePubSub(t, false, false)
	chain := newReserveChain()
	s := watchedReserve(t, chain, ps)
	s.pubsub.backstop = 20 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := s.confirm(ctx, solana.Signature{5}, 1000, rpc.Confirmed); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v; want the caller's deadline", err)
	}
	if m, n := s.pubsub.missCount(), s.pubsub.notified.Load(); m != 0 || n != 0 {
		t.Fatalf("%d misses, %d notified after the caller gave up; want 0, 0", m, n)
	}
}

func isClosed(ps *rpc.PubSub) bool {
	select {
	case <-ps.Done():
		return true
	default:
		return false
	}
}

// Misses count in a row, on the socket in use: a notification resets them, a
// new socket starts from none, and a watch on a socket already replaced
// counts against neither.
func TestPubsubWatch_CountsMissesInARowOnTheCurrentSocket(t *testing.T) {
	f := newFakePubSub(t, true, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dial := func() *rpc.PubSub {
		ps, err := rpc.DialPubSub(ctx, f.url(), rpc.PubSubOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ps.Close() })
		return ps
	}
	w := newPubsubWatch(f.url(), slog.New(slog.DiscardHandler))

	a := dial()
	w.set(a)
	w.decided(a, false)
	w.decided(a, false)
	w.decided(a, true)
	w.decided(a, false)
	w.decided(a, false)
	if isClosed(a) {
		t.Fatal("closed after a notification broke the run of misses")
	}
	w.decided(a, false)
	if !isClosed(a) {
		t.Fatalf("open after %d misses in a row", pubsubMaxMisses)
	}
	if w.current() != nil {
		t.Fatal("current is the closed socket")
	}

	b, c := dial(), dial()
	w.set(b)
	w.decided(b, false)
	w.decided(b, false)
	w.set(c)
	w.decided(c, false)
	if isClosed(c) {
		t.Fatal("a new socket inherited the old one's misses")
	}
	for range pubsubMaxMisses {
		w.decided(b, false)
	}
	if isClosed(b) || isClosed(c) {
		t.Fatal("watches on a replaced socket counted as misses")
	}
	if got := w.missCount(); got != 1 {
		t.Fatalf("%d misses on the current socket; want 1", got)
	}
}

// A socket that lived past stable and dropped is an idle provider's and is
// redialed at once; one that dropped sooner backs off as a failed dial does.
func TestPubsubWatch_RedialsAtOnceOnlyAfterAStableSocket(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stable time.Duration
		redial bool
	}{
		{"stable", 0, true},
		{"short-lived", time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := newFakePubSub(t, true, true)
			w := newPubsubWatch(ps.url(), slog.New(slog.DiscardHandler))
			w.redialMin, w.stable = time.Hour, tc.stable
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); w.run(ctx) }()
			t.Cleanup(func() { cancel(); <-done })

			if tc.redial {
				waitFor(t, "a redial", func() bool { conns, _ := ps.counts(); return conns >= 2 })
				return
			}
			waitFor(t, "the first connection", func() bool { conns, _ := ps.counts(); return conns >= 1 })
			time.Sleep(200 * time.Millisecond)
			if conns, _ := ps.counts(); conns != 1 {
				t.Fatalf("%d connections; a socket dropped straight after opening should back off", conns)
			}
		})
	}
}

// A provider that takes the socket and drops it at once is redialed on the
// failed-dial schedule, not every redialMin.
func TestPubsubWatch_ShortLivedSocketsBackOff(t *testing.T) {
	ps := newFakePubSub(t, true, false)
	ps.dropAll = true
	w := newPubsubWatch(ps.url(), slog.New(slog.DiscardHandler))
	w.redialMin, w.redialMax, w.stable = 10*time.Millisecond, 80*time.Millisecond, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	const dials = 6 // waits of 10, 20, 40, 80, 80 ms
	waitFor(t, "six connections", func() bool { conns, _ := ps.counts(); return conns >= dials })
	ps.mu.Lock()
	defer ps.mu.Unlock()
	gap := func(i int) time.Duration { return ps.connAt[i+1].Sub(ps.connAt[i]) }
	if gap(2) < 40*time.Millisecond {
		t.Fatalf("third wait %v; want it doubled twice to 40ms", gap(2))
	}
	if gap(4) >= 160*time.Millisecond {
		t.Fatalf("fifth wait %v; want it held at the 80ms cap", gap(4))
	}
}

// A socket that stayed up resets the backoff, so the dial that fails after it
// waits redialMin, not what the failures before it had grown the wait to.
func TestPubsubWatch_AStableSocketResetsTheBackoff(t *testing.T) {
	const accept = 5 // the dial that opens a socket; the rest fail
	var (
		mu   sync.Mutex
		hits []time.Time
	)
	ws := websocket.Server{Handler: func(*websocket.Conn) {}} // opens, then drops
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, time.Now())
		n := len(hits)
		mu.Unlock()
		if n == accept {
			ws.ServeHTTP(rw, r)
			return
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(srv.Close)
	w := newPubsubWatch("ws"+strings.TrimPrefix(srv.URL, "http"), slog.New(slog.DiscardHandler))
	// stable 0: the accepted socket's drop counts as an idle provider's.
	w.redialMin, w.redialMax, w.stable = 10*time.Millisecond, time.Second, 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	// Waits of 10, 20, 40, 80 ms grow the backoff to 160 ms before the
	// accepted dial; the failed dial after it should wait 10.
	waitFor(t, "the dial after the socket's", func() bool { mu.Lock(); defer mu.Unlock(); return len(hits) >= accept+2 })
	mu.Lock()
	defer mu.Unlock()
	if wait := hits[accept+1].Sub(hits[accept]); wait >= 80*time.Millisecond {
		t.Fatalf("waited %v after the first failed dial past a stable socket; want about redialMin", wait)
	}
}

// Failed dials back off, doubling from redialMin up to redialMax.
func TestPubsubWatch_FailedDialsBackOff(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits = append(hits, time.Now())
		mu.Unlock()
		http.NotFound(rw, nil)
	}))
	t.Cleanup(srv.Close)
	w := newPubsubWatch("ws"+strings.TrimPrefix(srv.URL, "http"), slog.New(slog.DiscardHandler))
	w.redialMin, w.redialMax = 10*time.Millisecond, 80*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	const dials = 7 // waits of 10, 20, 40, 80, 80, 80 ms
	waitFor(t, "seven dials", func() bool { mu.Lock(); defer mu.Unlock(); return len(hits) >= dials })
	mu.Lock()
	defer mu.Unlock()
	gap := func(i int) time.Duration { return hits[i+1].Sub(hits[i]) }
	if gap(2) < 40*time.Millisecond {
		t.Fatalf("third wait %v; want it doubled twice to 40ms", gap(2))
	}
	if gap(5) >= 160*time.Millisecond {
		t.Fatalf("sixth wait %v; want it held at the 80ms cap", gap(5))
	}
}

// A dropped socket is redialed, and watches use the new one.
func TestPubsubWatch_RedialsADroppedSocket(t *testing.T) {
	ps := newFakePubSub(t, true, true)
	w := newPubsubWatch(ps.url(), slog.New(slog.DiscardHandler))
	w.redialMin = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	waitFor(t, "a second connection", func() bool {
		conns, _ := ps.counts()
		return conns >= 2 && w.current() != nil
	})
	sub, err := w.current().SignatureSubscribe(ctx, solana.Signature{3}, rpc.Confirmed)
	if err != nil {
		t.Fatalf("subscribe on the redialed socket: %v", err)
	}
	if r, err := sub.Result(); err != nil || r.Slot != notifiedSlot {
		t.Fatalf("notification %+v, %v; want slot %d", r, err, notifiedSlot)
	}

	// Ending run closes the socket it holds.
	cur := w.current()
	cancel()
	<-done
	if !isClosed(cur) {
		t.Fatal("the socket stayed open after run ended")
	}
}
