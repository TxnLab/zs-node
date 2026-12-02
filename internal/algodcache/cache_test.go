/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package algodcache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkalgod "github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// fakeAlgod is a minimal algod.Client that counts SuggestedParams calls and
// lets tests control the returned params, an error, and an optional per-call
// delay to widen the concurrency window.
type fakeAlgod struct {
	calls atomic.Int64
	delay time.Duration

	mu  sync.Mutex
	sp  types.SuggestedParams
	err error
}

func (f *fakeAlgod) SuggestedParams(ctx context.Context) (types.SuggestedParams, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return types.SuggestedParams{}, f.err
	}
	return f.sp, nil
}

func (f *fakeAlgod) setResult(sp types.SuggestedParams, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sp = sp
	f.err = err
}

func (f *fakeAlgod) SendRawTransactionGroup(context.Context, []byte) (string, error) {
	return "", nil
}
func (f *fakeAlgod) PendingTransactionInformation(context.Context, string) (models.PendingTransactionInfoResponse, error) {
	return models.PendingTransactionInfoResponse{}, nil
}
func (f *fakeAlgod) PendingTransactions(context.Context, uint64) (uint64, []types.SignedTxn, error) {
	return 0, nil, nil
}
func (f *fakeAlgod) SDKClient() *sdkalgod.Client { return nil }

func sampleParams() types.SuggestedParams {
	return types.SuggestedParams{
		Fee:             1000,
		GenesisID:       "testnet-v1.0",
		GenesisHash:     []byte("0123456789abcdef0123456789abcdef"),
		FirstRoundValid: 100,
		LastRoundValid:  1100,
		MinFee:          1000,
	}
}

// TestColdFetchThenReuse: first call hits upstream once; subsequent calls
// within the TTL are served from the snapshot (no further RPC).
func TestColdFetchThenReuse(t *testing.T) {
	f := &fakeAlgod{}
	f.setResult(sampleParams(), nil)
	c := New(f, time.Minute)

	got, err := c.SuggestedParams(context.Background())
	if err != nil {
		t.Fatalf("first SuggestedParams: %v", err)
	}
	if got.LastRoundValid != 1100 {
		t.Fatalf("LastRoundValid = %d, want 1100", got.LastRoundValid)
	}
	for i := 0; i < 50; i++ {
		if _, err := c.SuggestedParams(context.Background()); err != nil {
			t.Fatalf("reuse call %d: %v", i, err)
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("upstream called %d times, want exactly 1 (snapshot should serve the rest)", n)
	}
}

// TestConcurrentSingleFlight: N goroutines that all miss at once collapse onto
// a single upstream RPC. The upstream delay widens the window so the race is
// real, not just fast-serial.
func TestConcurrentSingleFlight(t *testing.T) {
	f := &fakeAlgod{delay: 20 * time.Millisecond}
	f.setResult(sampleParams(), nil)
	c := New(f, time.Minute)

	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			<-start
			if _, err := c.SuggestedParams(context.Background()); err != nil {
				t.Errorf("concurrent SuggestedParams: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := f.calls.Load(); got != 1 {
		t.Fatalf("upstream called %d times under %d concurrent missers, want exactly 1", got, n)
	}
}

// TestRefetchAfterExpiry: once the snapshot ages past the TTL, the next call
// refetches. Uses an injected clock for determinism.
func TestRefetchAfterExpiry(t *testing.T) {
	f := &fakeAlgod{}
	f.setResult(sampleParams(), nil)
	c := New(f, 10*time.Second)

	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }

	if _, err := c.SuggestedParams(context.Background()); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Still within TTL — no refetch.
	now = now.Add(9 * time.Second)
	if _, err := c.SuggestedParams(context.Background()); err != nil {
		t.Fatalf("within-TTL call: %v", err)
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("within TTL: upstream called %d times, want 1", n)
	}
	// Past TTL — one refetch.
	now = now.Add(2 * time.Second) // total 11s > 10s TTL
	if _, err := c.SuggestedParams(context.Background()); err != nil {
		t.Fatalf("post-expiry call: %v", err)
	}
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("after expiry: upstream called %d times, want 2", n)
	}
}

// TestGenesisHashCloneIsolated: a caller mutating the returned GenesisHash (or
// the scalar fee fields, as ComposeOpenGroup does) must not corrupt the cached
// snapshot handed to the next caller.
func TestGenesisHashCloneIsolated(t *testing.T) {
	f := &fakeAlgod{}
	f.setResult(sampleParams(), nil)
	c := New(f, time.Minute)

	first, err := c.SuggestedParams(context.Background())
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Mutate like a composer would.
	first.FlatFee = true
	first.Fee = 999999
	for i := range first.GenesisHash {
		first.GenesisHash[i] = 0xff
	}

	second, err := c.SuggestedParams(context.Background())
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if second.FlatFee || second.Fee == 999999 {
		t.Fatalf("scalar mutation leaked into cache: FlatFee=%v Fee=%d", second.FlatFee, second.Fee)
	}
	if string(second.GenesisHash) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("GenesisHash mutation leaked into cache: %q", second.GenesisHash)
	}
}

// TestErrorNotCached: an upstream error surfaces to the caller and is not
// cached — the next call retries, and a recovery repopulates the snapshot.
func TestErrorNotCached(t *testing.T) {
	f := &fakeAlgod{}
	sentinel := errors.New("algod down")
	f.setResult(types.SuggestedParams{}, sentinel)
	c := New(f, time.Minute)

	if _, err := c.SuggestedParams(context.Background()); !errors.Is(err, sentinel) {
		t.Fatalf("first call err = %v, want sentinel", err)
	}
	// Still erroring — must retry, not serve a (nonexistent) snapshot.
	if _, err := c.SuggestedParams(context.Background()); !errors.Is(err, sentinel) {
		t.Fatalf("second call err = %v, want sentinel", err)
	}
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("errors should not be cached: upstream called %d times, want 2", n)
	}
	// Recover — the next call caches the success.
	f.setResult(sampleParams(), nil)
	if _, err := c.SuggestedParams(context.Background()); err != nil {
		t.Fatalf("recovery call: %v", err)
	}
	if _, err := c.SuggestedParams(context.Background()); err != nil {
		t.Fatalf("post-recovery reuse: %v", err)
	}
	if n := f.calls.Load(); n != 3 {
		t.Fatalf("after recovery: upstream called %d times, want 3 (2 errors + 1 cached success)", n)
	}
}

// TestZeroTTLFallsBackToDefault guards the mis-wire protection.
func TestZeroTTLFallsBackToDefault(t *testing.T) {
	c := New(&fakeAlgod{}, 0)
	if c.ttl != DefaultTTL {
		t.Fatalf("ttl = %v, want DefaultTTL %v", c.ttl, DefaultTTL)
	}
}
