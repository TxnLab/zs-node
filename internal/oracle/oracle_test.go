/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package oracle

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCached_PriceBeforeUpdate_ReturnsErrNotYetPopulated(t *testing.T) {
	c := NewCached(time.Minute, 0.01)
	_, _, err := c.Price(context.Background())
	if !errors.Is(err, ErrNotYetPopulated) {
		t.Fatalf("err = %v, want ErrNotYetPopulated", err)
	}
}

func TestCached_FreshUpdateReadback(t *testing.T) {
	c := NewCached(time.Minute, 0.01)
	now := time.Now()
	if err := c.Update(0.28, now); err != nil {
		t.Fatalf("Update: %v", err)
	}
	price, at, err := c.Price(context.Background())
	if err != nil {
		t.Fatalf("Price: %v", err)
	}
	if price != 0.28 {
		t.Errorf("price = %v, want 0.28", price)
	}
	if !at.Equal(now) {
		t.Errorf("at = %v, want %v", at, now)
	}
}

func TestCached_StalePriceReturnsErrStale(t *testing.T) {
	// Very short staleness so we can exercise the "past max_staleness"
	// path without wall-clock manipulation.
	c := NewCached(5*time.Millisecond, 0.01)
	if err := c.Update(0.28, time.Now()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	_, _, err := c.Price(context.Background())
	if !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
}

func TestCached_UpdateBelowMinPrice_RejectsAndPreservesExisting(t *testing.T) {
	c := NewCached(time.Minute, 0.10)

	// Seed a valid price.
	t0 := time.Now()
	if err := c.Update(0.25, t0); err != nil {
		t.Fatalf("seed update: %v", err)
	}
	// Bad update: below the floor.
	if err := c.Update(0.0001, time.Now()); !errors.Is(err, ErrBadPrice) {
		t.Fatalf("bad update err = %v, want ErrBadPrice", err)
	}
	// Existing value must survive the rejection.
	price, at, err := c.Price(context.Background())
	if err != nil {
		t.Fatalf("Price after rejected update: %v", err)
	}
	if price != 0.25 {
		t.Errorf("price = %v, want 0.25 (rejected update should not overwrite)", price)
	}
	if !at.Equal(t0) {
		t.Errorf("timestamp was overwritten by a rejected update")
	}
}

func TestCached_Snapshot_BypassesStalenessCheck(t *testing.T) {
	c := NewCached(5*time.Millisecond, 0.01)
	// No update yet: not populated.
	_, _, populated := c.Snapshot()
	if populated {
		t.Errorf("snapshot reports populated=true before any Update")
	}

	t0 := time.Now()
	if err := c.Update(0.28, t0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond) // stale now

	price, at, populated := c.Snapshot()
	if !populated {
		t.Errorf("snapshot should report populated=true after Update")
	}
	if price != 0.28 {
		t.Errorf("snapshot price = %v, want 0.28 (snapshot bypasses staleness)", price)
	}
	if !at.Equal(t0) {
		t.Errorf("snapshot timestamp = %v, want %v", at, t0)
	}
}
