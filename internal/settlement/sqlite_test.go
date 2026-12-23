/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// newSQLiteStoreForTest returns a SQLiteStore backed by a unique
// tempfile, with a cleanup that closes the handle and the tempfile
// is removed by t.TempDir automatically.
func newSQLiteStoreForTest(t *testing.T) Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settlement.db")
	s, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatalf("OpenSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSQLiteStore_Contract(t *testing.T) {
	runStoreContract(t, newSQLiteStoreForTest)
}

func TestSQLiteStore_PersistenceAcrossReopen(t *testing.T) {
	// The whole point of promoting off MemoryStore: a settling entry
	// must survive a process restart. Write, close, reopen, read ->
	// same data, same status, same txid.
	path := filepath.Join(t.TempDir(), "settlement.db")
	ctx := context.Background()

	s1, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.MarkServed(ctx, Entry{TicketID: "persist", Receipt: freshReceipt(), MaxPrice: 777, PayerAddr: "PAYER"}); err != nil {
		t.Fatal(err)
	}
	e, err := s1.ClaimNextDue(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.MarkSettling(ctx, e.TicketID, "TXPERSIST", "OPADDR", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopen — the schema migration must be idempotent; an existing DB
	// must be picked up, not overwritten.
	s2, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	got, err := s2.Get(ctx, "persist")
	if err != nil {
		t.Fatalf("Get after reopen: %v", err)
	}
	if got.Status != StatusSettling {
		t.Errorf("status = %q, want settling (state must survive reopen)", got.Status)
	}
	if got.SettleTxID != "TXPERSIST" {
		t.Errorf("settle_txid = %q, want TXPERSIST", got.SettleTxID)
	}
	if got.MaxPrice != 777 {
		t.Errorf("max_price = %d, want 777", got.MaxPrice)
	}
	if got.PayerAddr != "PAYER" {
		t.Errorf("payer_addr = %q, want PAYER", got.PayerAddr)
	}
	if got.OperatorAddr != "OPADDR" {
		t.Errorf("operator_addr = %q, want OPADDR (must survive reopen)", got.OperatorAddr)
	}
	if got.Receipt == nil || got.Receipt.AmountCharged != 41 {
		t.Errorf("receipt didn't round-trip through reopen: %+v", got.Receipt)
	}
}

func TestSQLiteStore_PayerAddrBlankedOnTerminal(t *testing.T) {
	// payer_addr is retained while an entry is in flight (settledPayerRefund
	// needs it to find the refund inner) and blanked on the terminal write.
	s := newSQLiteStoreForTest(t)
	ctx := context.Background()

	if err := s.MarkServed(ctx, Entry{TicketID: "settled", Receipt: freshReceipt(), MaxPrice: 500, PayerAddr: "PAYER"}); err != nil {
		t.Fatal(err)
	}
	e, err := s.ClaimNextDue(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSettling(ctx, e.TicketID, "TX", "OP", time.Now()); err != nil {
		t.Fatal(err)
	}
	inflight, err := s.Get(ctx, "settled")
	if err != nil {
		t.Fatal(err)
	}
	if inflight.PayerAddr != "PAYER" {
		t.Errorf("payer_addr = %q while settling, want PAYER (needed until settle submit)", inflight.PayerAddr)
	}
	if err := s.MarkSettled(ctx, "settled", 123, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "settled")
	if err != nil {
		t.Fatal(err)
	}
	if got.PayerAddr != "" {
		t.Errorf("payer_addr = %q after settled, want blank (retention trim)", got.PayerAddr)
	}
	if got.PayerRefund != 123 {
		t.Errorf("payer_refund = %d, want 123 (must survive the blanking)", got.PayerRefund)
	}

	// MarkFailed is terminal too and blanks the address from any prior state.
	if err := s.MarkServed(ctx, Entry{TicketID: "failed", Receipt: freshReceipt(), PayerAddr: "PAYER2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFailed(ctx, "failed", errors.New("boom"), time.Now()); err != nil {
		t.Fatal(err)
	}
	gotF, err := s.Get(ctx, "failed")
	if err != nil {
		t.Fatal(err)
	}
	if gotF.PayerAddr != "" {
		t.Errorf("payer_addr = %q after failed, want blank", gotF.PayerAddr)
	}
}

func TestSQLiteStore_PayerAckBlankedOnTerminal(t *testing.T) {
	// The ack is a payer signature, needed only until the settle lands, so
	// every terminal write drops it as it drops payer_addr, and with it the
	// grant that paid, which names the payer too. The open's signature is
	// public on chain and stays.
	s := newSQLiteStoreForTest(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	ended := map[string]func(id string){
		"settled": func(id string) {
			e, _ := s.ClaimNextDue(ctx, now)
			if err := s.MarkSettling(ctx, e.TicketID, "TX", "OP", now); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkSettled(ctx, id, 0, now); err != nil {
				t.Fatal(err)
			}
		},
		"failed": func(id string) {
			if err := s.MarkFailed(ctx, id, errors.New("boom"), now); err != nil {
				t.Fatal(err)
			}
		},
		"lapse_settled": func(id string) {
			if _, err := s.ClaimNextDue(ctx, now); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkPendingLapse(ctx, id, now, now); err != nil {
				t.Fatal(err)
			}
			e, err := s.ClaimNextLapseDue(ctx, now.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.MarkLapseSettling(ctx, e.TicketID, "LTX", now); err != nil {
				t.Fatal(err)
			}
			if err := s.MarkLapseSettled(ctx, id, 0, now); err != nil {
				t.Fatal(err)
			}
		},
	}
	for id, end := range ended {
		if err := s.MarkServed(ctx, Entry{TicketID: id, Receipt: freshReceipt(), OpenTxID: "SIG", GrantID: 42}); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordPayerAck(ctx, id, "ACK"); err != nil {
			t.Fatal(err)
		}
		if open, err := s.Get(ctx, id); err != nil || open.GrantID != 42 {
			t.Fatalf("%s: grant_id = %d, %v before the end, want 42", id, open.GrantID, err)
		}
		end(id)
		got, err := s.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.PayerAck != "" {
			t.Errorf("%s: payer_ack = %q, want blank", id, got.PayerAck)
		}
		if got.GrantID != 0 {
			t.Errorf("%s: grant_id = %d, want 0", id, got.GrantID)
		}
		if got.OpenTxID != "SIG" {
			t.Errorf("%s: open_tx_id = %q, want SIG", id, got.OpenTxID)
		}
	}
}

func TestSQLiteStore_MigratesDBMissingLaterColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-ack.db")
	ctx := context.Background()

	s1, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt(), MaxPrice: 500}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`DROP VIEW IF EXISTS settlement_entries_readable`,
		`ALTER TABLE settlement_entries DROP COLUMN open_tx_id`,
		`ALTER TABLE settlement_entries DROP COLUMN payer_ack`,
		`ALTER TABLE settlement_entries DROP COLUMN grant_id`,
	} {
		if _, err := s1.db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatalf("reopen of a DB without the columns must migrate, got: %v", err)
	}
	defer s2.Close()

	got, err := s2.Get(ctx, "t1")
	if err != nil {
		t.Fatalf("Get on migrated DB: %v", err)
	}
	if got.MaxPrice != 500 || got.OpenTxID != "" || got.PayerAck != "" || got.GrantID != 0 {
		t.Fatalf("migrated row = %+v, want the old values and blank new columns", got)
	}
	if err := s2.RecordPayerAck(ctx, "t1", "ACK"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.Get(ctx, "t1"); got.PayerAck != "ACK" {
		t.Errorf("ack on migrated DB = %q, want ACK", got.PayerAck)
	}
	if err := s2.MarkServed(ctx, Entry{TicketID: "t2", Receipt: freshReceipt(), MaxPrice: 700, OpenTxID: "SIG", GrantID: 42}); err != nil {
		t.Fatal(err)
	}
	if got, err := s2.Get(ctx, "t2"); err != nil || got.MaxPrice != 700 || got.OpenTxID != "SIG" || got.GrantID != 42 {
		t.Errorf("row written to a migrated DB = %+v, %v", got, err)
	}
}

func TestSQLiteStore_SweepBlanksStrandedPayerAddr(t *testing.T) {
	// A terminal row written before the retention trim still carries
	// payer_addr; the one-shot open-time sweep blanks it on reopen.
	path := filepath.Join(t.TempDir(), "sweep.db")
	ctx := context.Background()

	s1, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.MarkServed(ctx, Entry{TicketID: "legacy", Receipt: freshReceipt(), MaxPrice: 500, PayerAddr: "LEFTOVER"}); err != nil {
		t.Fatal(err)
	}
	// A row an older binary took terminal knowing nothing of payer_ack, with
	// no payer_addr left to match the sweep on.
	if err := s1.MarkServed(ctx, Entry{TicketID: "rolled-back", Receipt: freshReceipt()}); err != nil {
		t.Fatal(err)
	}
	if err := s1.RecordPayerAck(ctx, "rolled-back", "ACK"); err != nil {
		t.Fatal(err)
	}
	if err := s1.MarkServed(ctx, Entry{TicketID: "rolled-back-grant", Receipt: freshReceipt(), GrantID: 42}); err != nil {
		t.Fatal(err)
	}
	// Reach past the API to write the legacy shape (terminal + payer_addr or
	// payer_ack set), which the terminal transitions no longer produce.
	if _, err := s1.db.ExecContext(ctx, `UPDATE settlement_entries SET status='settled' WHERE ticket_id='legacy'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.db.ExecContext(ctx, `UPDATE settlement_entries SET status='failed' WHERE ticket_id IN ('rolled-back', 'rolled-back-grant')`); err != nil {
		t.Fatal(err)
	}
	before, err := s1.Get(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if before.PayerAddr != "LEFTOVER" {
		t.Fatalf("setup: payer_addr = %q, want LEFTOVER before sweep", before.PayerAddr)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, err := s2.Get(ctx, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if got.PayerAddr != "" {
		t.Errorf("payer_addr = %q after reopen, want blank (open-time sweep)", got.PayerAddr)
	}
	if rb, err := s2.Get(ctx, "rolled-back"); err != nil || rb.PayerAck != "" {
		t.Errorf("payer_ack = %q, %v after reopen, want blank (open-time sweep)", rb.PayerAck, err)
	}
	if rb, err := s2.Get(ctx, "rolled-back-grant"); err != nil || rb.GrantID != 0 {
		t.Errorf("grant_id = %d, %v after reopen, want 0 (open-time sweep)", rb.GrantID, err)
	}
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (sweep must not touch status)", got.Status)
	}
}

func TestSQLiteStore_MigratesDBMissingLapseCounters(t *testing.T) {
	// Every other test builds a fresh DB, which takes the CREATE TABLE path
	// where the two lapse counters sit mid-table. A real upgrade takes
	// addColumnsIfMissing instead, which APPENDS them — a different physical
	// column order that stays readable only because allCols names every column
	// explicitly and scanEntry matches that order. This is the test that fails
	// if the two drift, and it walks a full benign-retry cycle on the migrated
	// DB rather than just reading a row back.
	path := filepath.Join(t.TempDir(), "legacy-counters.db")
	ctx := context.Background()

	s1, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	e := Entry{TicketID: "t1", Receipt: freshReceipt(), MaxPrice: 500, PayerAddr: "PAYER"}
	if err := s1.MarkServed(ctx, e); err != nil {
		t.Fatal(err)
	}
	// Reach past the API to reshape the table into its pre-counter form. The
	// readable view selects both columns, so it has to go first.
	for _, stmt := range []string{
		`DROP VIEW IF EXISTS settlement_entries_readable`,
		`ALTER TABLE settlement_entries DROP COLUMN lapse_too_early_attempts`,
		`ALTER TABLE settlement_entries DROP COLUMN lapse_unconfirmed_attempts`,
	} {
		if _, err := s1.db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatalf("reopen of a pre-counter DB must migrate, got: %v", err)
	}
	defer s2.Close()

	got, err := s2.Get(ctx, "t1")
	if err != nil {
		t.Fatalf("Get on migrated DB: %v", err)
	}
	if got.MaxPrice != 500 || got.Status != StatusServed {
		t.Fatalf("migrated row = %+v, want the pre-migration values intact", got)
	}
	if got.LapseTooEarlyAttempts != 0 || got.LapseUnconfirmedAttempts != 0 {
		t.Errorf("counters = (%d, %d), want (0, 0) from the column defaults",
			got.LapseTooEarlyAttempts, got.LapseUnconfirmedAttempts)
	}

	// Drive a real benign-retry cycle: the appended columns must be writable
	// and land back in the right scan positions.
	now := time.Unix(1_700_000_000, 0)
	claimed := advanceToLapseSettling(t, s2, "t1", now, now.Add(time.Second))
	if err := s2.MarkLapseUnconfirmedRetry(ctx, claimed.TicketID, errors.New("algod unavailable"), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = s2.Get(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if got.LapseUnconfirmedAttempts != 1 || got.LapseTooEarlyAttempts != 0 {
		t.Errorf("counters after unconfirmed retry = (%d, %d), want (0, 1) — column order drift",
			got.LapseTooEarlyAttempts, got.LapseUnconfirmedAttempts)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
}

func TestSQLiteStore_ReadableViewOmitsPayerAddr(t *testing.T) {
	// The operator-facing view must not carry the payer pseudonym.
	path := filepath.Join(t.TempDir(), "view.db")
	s, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.db.QueryContext(context.Background(), `SELECT name FROM pragma_table_info('settlement_entries_readable')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name == "payer_addr" {
			t.Error("settlement_entries_readable still exposes payer_addr")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteStore_OpenEmptyPath_Errors(t *testing.T) {
	if _, err := OpenSQLiteStore(""); err == nil {
		t.Error("OpenSQLiteStore(\"\") should error — empty path is a config mistake")
	}
}

func TestSQLiteStore_ClassifyUpdateMiss(t *testing.T) {
	// MarkSettling/MarkSettled with no matching row must surface
	// ErrNotFound for unknown ids and ErrIllegalStatus for the
	// wrong-state case. This is the classifyUpdateMiss branch.
	s := newSQLiteStoreForTest(t)
	ctx := context.Background()

	// Unknown id → ErrNotFound.
	err := s.MarkSettling(ctx, "ghost", "TX", "OP", time.Now())
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkSettling(unknown): got %v, want ErrNotFound", err)
	}
	err = s.MarkSettled(ctx, "ghost", 0, time.Now())
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkSettled(unknown): got %v, want ErrNotFound", err)
	}

	// Wrong status → ErrIllegalStatus. Set up an entry in served state
	// and try to MarkSettled without going through ClaimNextDue.
	_ = s.MarkServed(ctx, Entry{TicketID: "wrong", Receipt: freshReceipt()})
	err = s.MarkSettled(ctx, "wrong", 0, time.Now())
	if !errors.Is(err, ErrIllegalStatus) {
		t.Errorf("MarkSettled(served): got %v, want ErrIllegalStatus", err)
	}
}

func TestSQLiteStore_AutoVacuumMigration(t *testing.T) {
	// Simulate an existing database created before this change:
	// open it raw (no DSN auto_vacuum pragma), force auto_vacuum to
	// NONE, and create the schema explicitly. Close it. Reopen via
	// OpenSQLiteStore and verify auto_vacuum has been bumped to
	// INCREMENTAL (mode 2).
	path := filepath.Join(t.TempDir(), "settlement.db")
	ctx := context.Background()

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)&_pragma=journal_mode(WAL)", path)
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, "PRAGMA auto_vacuum = NONE"); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, sqliteSchema); err != nil {
		t.Fatal(err)
	}
	var mode int
	if err := raw.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != 0 {
		t.Fatalf("pre-condition: legacy DB should report auto_vacuum=NONE, got %d", mode)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen via the production helper; expect the migration.
	s, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatalf("OpenSQLiteStore: %v", err)
	}
	defer s.Close()

	var got int
	if err := s.db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Errorf("auto_vacuum = %d after migration, want 2 (INCREMENTAL)", got)
	}
}

func TestSQLiteStore_PurgeBefore_ReleasesPages(t *testing.T) {
	// Insert a batch of entries, mark them all settled, then purge.
	// PRAGMA freelist_count must report 0 once incremental_vacuum runs —
	// the pages must come back to the OS, not just sit in the file.
	path := filepath.Join(t.TempDir(), "settlement.db")
	ctx := context.Background()
	store, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Unix(1_700_000_000, 0)
	old := now.Add(-48 * time.Hour)
	cutoff := now.Add(-time.Hour)

	const N = 50
	for i := 0; i < N; i++ {
		id := fmt.Sprintf("ticket-%03d", i)
		if err := store.MarkServed(ctx, Entry{TicketID: id, Receipt: freshReceipt(), ServedAt: old}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ClaimNextDue(ctx, old); err != nil {
			t.Fatal(err)
		}
		if err := store.MarkSettled(ctx, id, 0, old); err != nil {
			t.Fatal(err)
		}
	}

	n, err := store.PurgeBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeBefore: %v", err)
	}
	if n != N {
		t.Fatalf("deleted = %d, want %d", n, N)
	}

	var freelist int
	if err := store.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelist); err != nil {
		t.Fatal(err)
	}
	if freelist != 0 {
		t.Errorf("freelist_count = %d after PurgeBefore, want 0 (incremental_vacuum should have reclaimed pages)", freelist)
	}
}

func TestSQLiteStore_PurgeBefore_DoesNotTouchInFlight(t *testing.T) {
	// SQLite-level guard for the same invariant the contract test
	// covers. Worth duplicating: a typo in the WHERE clause would slip
	// past the memory store's filter but might surface differently in
	// SQL.
	path := filepath.Join(t.TempDir(), "settlement.db")
	ctx := context.Background()
	store, err := OpenSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	old := time.Unix(1_700_000_000, 0).Add(-72 * time.Hour)
	cutoff := time.Unix(1_700_000_000, 0).Add(-time.Hour)

	if err := store.MarkServed(ctx, Entry{TicketID: "stuck-served", Receipt: freshReceipt(), ServedAt: old}); err != nil {
		t.Fatal(err)
	}
	// Bump updated_at to `old` by going through claim+retry. Claim sets
	// updated_at to the passed `now`, then MarkFailedRetry rewrites it
	// to `old`; that leaves the row in served state with updated_at well
	// before the cutoff.
	if _, err := store.ClaimNextDue(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkFailedRetry(ctx, "stuck-served", errors.New("transient"), old, time.Time{}); err != nil {
		t.Fatal(err)
	}

	n, err := store.PurgeBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeBefore: %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0 (served row must not be purged regardless of updated_at)", n)
	}
	if _, err := store.Get(ctx, "stuck-served"); err != nil {
		t.Errorf("stuck-served wrongly removed: %v", err)
	}
}

func TestSQLiteStore_MemoryDSN(t *testing.T) {
	// ":memory:" is a legit DSN for ephemeral test stores — WAL must
	// be skipped for in-memory DBs (sqlite rejects WAL on :memory:).
	s, err := OpenSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLiteStore(:memory:): %v", err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.MarkServed(ctx, Entry{TicketID: "mem", Receipt: freshReceipt()}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "mem")
	if err != nil {
		t.Fatal(err)
	}
	if got.TicketID != "mem" {
		t.Errorf("got %q, want mem", got.TicketID)
	}
}
