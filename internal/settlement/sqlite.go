/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	_ "modernc.org/sqlite"

	"github.com/TxnLab/zerosignal/go/ticket"
)

// SQLiteStore is the durable Store implementation. A single-file
// SQLite database with WAL journaling: the driver goroutine (writer)
// and the handler goroutines (writers of served entries) share one
// db handle and SQLite serializes writes internally. WAL mode lets
// reads (ListByStatus during recovery) run without blocking writes.
//
// The schema is intentionally a thin mapping of the Entry struct.
// Timestamps are stored as int64 unix nanos, with 0 representing
// Go's zero time — Entry.NotBefore is the only field that uses the
// zero value as a sentinel ("claimable now"), and 0-nanos decodes to
// a time in the 1970 epoch which satisfies NotBefore.After(now) ==
// false for any real now, preserving MemoryStore behavior.
//
// For ad-hoc inspection with sqlite3 CLI the `settlement_entries_readable`
// view projects each timestamp column through strftime() to a UTC
// ISO-8601 string with millisecond precision; zero-nanos sentinels
// render as NULL. The view is read-only — all driver writes still go
// through the base table on the integer-nanos hot path.
//
// Receipt is stored as a JSON text column. JSON is the right fit:
// the struct has json tags, the receipt payloads are tiny (< 400
// bytes), and JSON lets us inspect entries with sqlite3 CLI without
// pulling in a custom decoder.
type SQLiteStore struct {
	db *sql.DB
}

const (
	sqliteSchema = `
CREATE TABLE IF NOT EXISTS settlement_entries (
    ticket_id        TEXT PRIMARY KEY,
    receipt_json     TEXT NOT NULL,
    max_price        INTEGER NOT NULL,
    payer_refund     INTEGER NOT NULL DEFAULT 0,
    operator_addr    TEXT NOT NULL DEFAULT '',
    payer_addr       TEXT NOT NULL DEFAULT '',
    served_at        INTEGER NOT NULL,
    status           TEXT NOT NULL,
    settle_tx_id     TEXT NOT NULL DEFAULT '',
    ack_tx_id        TEXT NOT NULL DEFAULT '',
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    last_attempt     INTEGER NOT NULL DEFAULT 0,
    not_before       INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL DEFAULT 0,
    lapse_deadline   INTEGER NOT NULL DEFAULT 0,
    lapse_tx_id      TEXT NOT NULL DEFAULT '',
    lapse_attempts   INTEGER NOT NULL DEFAULT 0,
    lapse_too_early_attempts   INTEGER NOT NULL DEFAULT 0,
    lapse_unconfirmed_attempts INTEGER NOT NULL DEFAULT 0,
    lapse_not_before INTEGER NOT NULL DEFAULT 0,
    open_tx_id       TEXT NOT NULL DEFAULT '',
    payer_ack        TEXT NOT NULL DEFAULT '',
    grant_id         INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_settlement_claim
    ON settlement_entries(status, not_before, served_at);

CREATE INDEX IF NOT EXISTS idx_settlement_status
    ON settlement_entries(status);

CREATE INDEX IF NOT EXISTS idx_settlement_lapse
    ON settlement_entries(status, lapse_deadline, lapse_not_before, served_at);

CREATE INDEX IF NOT EXISTS idx_settlement_purge
    ON settlement_entries(status, updated_at);
`

	// allCols is the column list in the order scanEntry expects. Keep
	// these in lockstep — adding a column means bumping both.
	allCols = "ticket_id, receipt_json, max_price, payer_addr, served_at, status, settle_tx_id, attempts, last_error, last_attempt, not_before, updated_at, expires_at, lapse_deadline, lapse_tx_id, lapse_attempts, lapse_too_early_attempts, lapse_unconfirmed_attempts, lapse_not_before, operator_addr, payer_refund, ack_tx_id, open_tx_id, payer_ack, grant_id"

	// sqliteReadableView projects the timestamp columns through SQLite's
	// strftime() to UTC ISO-8601 strings with millisecond precision so
	// `sqlite3 settlement.db 'select * from settlement_entries_readable'`
	// produces human-readable output without custom SQL. The zero-nanos
	// sentinel maps to NULL (renders as empty in the CLI) so a "claimable
	// now" NotBefore doesn't show as the 1970 epoch.
	//
	// The money columns break the settlement down for the operator under the
	// additive fee model (only meaningful once payer_refund is stamped, i.e.
	// status=settled):
	//   - operator_earned = the receipt's amount_charged = the USDC the operator
	//     actually received (opPayout). THIS is the node's revenue.
	//   - protocol_fee    = the platform's cut, paid by the payer on top.
	//   - amount_paid     = operator_earned + protocol_fee = the payer's total
	//     outlay. NOT the operator's revenue — it includes the platform fee.
	//
	// Built after addColumnsIfMissing so it always reflects the current
	// column set. DROP-then-CREATE keeps the view in lockstep with schema
	// changes on migrated databases without requiring an explicit migration.
	sqliteReadableView = `
DROP VIEW IF EXISTS settlement_entries_readable;
CREATE VIEW settlement_entries_readable AS
SELECT
    ticket_id,
    receipt_json,
    max_price,
    payer_refund,
    json_extract(receipt_json, '$.amount_charged') AS operator_earned,
    (max_price - payer_refund - json_extract(receipt_json, '$.amount_charged')) AS protocol_fee,
    (max_price - payer_refund) AS amount_paid,
    operator_addr,
    CASE WHEN served_at        = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', served_at        / 1000000000.0, 'unixepoch') END AS served_at,
    status,
    settle_tx_id,
    ack_tx_id,
    open_tx_id,
    attempts,
    last_error,
    CASE WHEN last_attempt     = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', last_attempt     / 1000000000.0, 'unixepoch') END AS last_attempt,
    CASE WHEN not_before       = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', not_before       / 1000000000.0, 'unixepoch') END AS not_before,
    CASE WHEN updated_at       = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', updated_at       / 1000000000.0, 'unixepoch') END AS updated_at,
    CASE WHEN expires_at       = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', expires_at       / 1000000000.0, 'unixepoch') END AS expires_at,
    CASE WHEN lapse_deadline   = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', lapse_deadline   / 1000000000.0, 'unixepoch') END AS lapse_deadline,
    lapse_tx_id,
    lapse_attempts,
    lapse_too_early_attempts,
    lapse_unconfirmed_attempts,
    CASE WHEN lapse_not_before = 0 THEN NULL ELSE strftime('%Y-%m-%dT%H:%M:%fZ', lapse_not_before / 1000000000.0, 'unixepoch') END AS lapse_not_before
FROM settlement_entries;
`
)

// OpenSQLiteStore opens (or creates) the database at path and runs
// the schema migration. The DSN enables WAL journaling and a 5s
// busy_timeout so a concurrent write sees "busy" retried transparently
// instead of surfacing a SQLITE_BUSY to the caller.
//
// auto_vacuum is set to INCREMENTAL on fresh databases so the
// settlement-store janitor can reclaim deleted pages without taking
// an exclusive lock (PRAGMA incremental_vacuum after each purge).
// SQLite only honors an auto_vacuum mode change when the database has
// no tables yet OR when a full VACUUM runs after the change, so:
//   - Fresh DB: the DSN-level _pragma=auto_vacuum(incremental) takes
//     effect before sqliteSchema creates any tables.
//   - Existing DB created before this change: PRAGMA auto_vacuum
//     reports 0 (NONE). We flip the mode and run a one-shot VACUUM
//     here to apply it. The VACUUM is bounded by the DB's current
//     size (settlement rows are <1KB each, so typical files are
//     tens of MB even at high ledger volume) and only runs on the
//     first restart after upgrade.
//
// path may be ":memory:" for tests that want an ephemeral DB without
// a tempfile. WAL mode and `:memory:` are mutually exclusive — the
// DSN builder falls back to DELETE journaling when path == ":memory:".
// auto_vacuum is also skipped for `:memory:` (no file to reclaim).
func OpenSQLiteStore(path string) (*SQLiteStore, error) {
	if path == "" {
		return nil, errors.New("sqlite: path is empty")
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)", path)
	if path != ":memory:" {
		dsn += "&_pragma=journal_mode(WAL)&_pragma=auto_vacuum(incremental)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite open %q: %w", path, err)
	}
	// SQLite serializes writes at the file level. Keep the pool
	// modest — extra connections just idle waiting for the write
	// lock. Reads via WAL proceed in parallel.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)

	// Verify the connection + fail fast on bad path before migration.
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite ping %q: %w", path, err)
	}

	if _, err := db.ExecContext(context.Background(), sqliteSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite schema: %w", err)
	}
	// Additive column migrations for databases created before the lapse
	// path was added. SQLite doesn't support IF NOT EXISTS for ADD COLUMN
	// so we check PRAGMA table_info and skip columns that already exist.
	if err := addColumnsIfMissing(context.Background(), db, "settlement_entries", []colDef{
		{name: "expires_at", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lapse_deadline", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lapse_tx_id", sql: "TEXT NOT NULL DEFAULT ''"},
		{name: "lapse_attempts", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lapse_too_early_attempts", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lapse_unconfirmed_attempts", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lapse_not_before", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "operator_addr", sql: "TEXT NOT NULL DEFAULT ''"},
		{name: "payer_refund", sql: "INTEGER NOT NULL DEFAULT 0"},
		{name: "ack_tx_id", sql: "TEXT NOT NULL DEFAULT ''"},
		{name: "open_tx_id", sql: "TEXT NOT NULL DEFAULT ''"},
		{name: "payer_ack", sql: "TEXT NOT NULL DEFAULT ''"},
		{name: "grant_id", sql: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite migrate: %w", err)
	}
	if _, err := db.ExecContext(context.Background(), sqliteReadableView); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite readable view: %w", err)
	}
	// One-shot retention sweep: blank payer_addr, payer_ack and grant_id on
	// already-terminal rows written before this became the norm, or by an
	// older binary after a rollback (MarkSettled/MarkLapseSettled/MarkFailed
	// now blank them on the terminal transition). Idempotent — a second run
	// matches nothing.
	if _, err := db.ExecContext(context.Background(),
		`UPDATE settlement_entries SET payer_addr = '', payer_ack = '', grant_id = 0 WHERE status IN ('settled','failed') AND (payer_addr <> '' OR payer_ack <> '' OR grant_id <> 0)`,
	); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite payer_addr sweep: %w", err)
	}
	if path != ":memory:" {
		if err := migrateAutoVacuum(context.Background(), db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite auto_vacuum migrate: %w", err)
		}
	}
	return &SQLiteStore{db: db}, nil
}

// migrateAutoVacuum upgrades an existing database from auto_vacuum=NONE
// to auto_vacuum=INCREMENTAL by setting the pragma and running a
// one-shot VACUUM (the only way SQLite applies an auto_vacuum mode
// change on a database that already has tables). Already-INCREMENTAL
// or FULL databases are left untouched. The cost is bounded by the
// current DB size and only paid on the first restart after upgrade.
//
// VACUUM rebuilds the DB into a temp file and atomically renames, so
// it transiently needs ~2x the current DB size in free disk. The call
// is unbounded — on a multi-GB legacy DB this can stall startup for
// many seconds. Log entry and exit at INFO so an operator watching
// boot logs sees the cause of the stall instead of assuming the node
// has hung. Uses slog.Default() so we don't have to thread a logger
// through OpenSQLiteStore's signature (callers in tests don't have
// one to hand).
func migrateAutoVacuum(ctx context.Context, db *sql.DB) error {
	var mode int
	if err := db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return fmt.Errorf("read auto_vacuum: %w", err)
	}
	if mode != 0 {
		return nil
	}
	log := slog.Default().With(slog.String("component", "settlement-sqlite"))
	log.Info("auto_vacuum migration starting: NONE → INCREMENTAL; running one-shot VACUUM (may stall startup briefly; requires ~2x current DB size of free disk)")
	start := time.Now()
	if _, err := db.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		return fmt.Errorf("set auto_vacuum: %w", err)
	}
	if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	log.Info("auto_vacuum migration complete", slog.Duration("elapsed", time.Since(start)))
	return nil
}

// colDef describes a column to add in addColumnsIfMissing.
type colDef struct {
	name string
	sql  string // SQLite type + constraints (e.g. "INTEGER NOT NULL DEFAULT 0")
}

// addColumnsIfMissing reads PRAGMA table_info for table and adds any
// column in cols that is not already present. Safe to call on a fresh
// database (all columns already exist) and on an older database that
// was created before the columns were introduced.
func addColumnsIfMissing(ctx context.Context, db *sql.DB, table string, cols []colDef) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return fmt.Errorf("pragma table_info: %w", err)
	}
	existing := make(map[string]struct{})
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("scan table_info: %w", err)
		}
		existing[name] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("table_info rows: %w", err)
	}
	for _, c := range cols {
		if _, ok := existing[c.name]; ok {
			continue
		}
		stmt := "ALTER TABLE " + table + " ADD COLUMN " + c.name + " " + c.sql
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("add column %s: %w", c.name, err)
		}
	}
	return nil
}

// Close releases the database handle. Idempotent.
func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// MarkServed inserts a fresh served entry. Uses INSERT OR IGNORE so
// a duplicate ticket_id doesn't surface a driver-specific error
// string — the RowsAffected()==0 branch cleanly maps to
// ErrAlreadyServed without a constraint-message string match.
func (s *SQLiteStore) MarkServed(ctx context.Context, entry Entry) error {
	if entry.Receipt == nil {
		return errors.New("settlement: MarkServed receipt is nil")
	}
	receiptJSON, err := json.Marshal(entry.Receipt)
	if err != nil {
		return fmt.Errorf("encode receipt: %w", err)
	}
	if entry.ServedAt.IsZero() {
		entry.ServedAt = time.Now()
	}
	entry.Status = StatusServed
	entry.UpdatedAt = entry.ServedAt

	res, err := s.db.ExecContext(ctx, `
        INSERT OR IGNORE INTO settlement_entries (`+allCols+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.TicketID, string(receiptJSON), entry.MaxPrice, entry.PayerAddr,
		encodeTime(entry.ServedAt), string(entry.Status), entry.SettleTxID, entry.Attempts,
		entry.LastError, encodeTime(entry.LastAttempt), encodeTime(entry.NotBefore), encodeTime(entry.UpdatedAt),
		encodeTime(entry.ExpiresAt), encodeTime(entry.LapseDeadline), entry.LapseTxID,
		entry.LapseAttempts, entry.LapseTooEarlyAttempts, entry.LapseUnconfirmedAttempts,
		encodeTime(entry.LapseNotBefore),
		entry.OperatorAddr, entry.PayerRefund, entry.AckTxID, entry.OpenTxID, entry.PayerAck,
		entry.GrantID,
	)
	if err != nil {
		return fmt.Errorf("sqlite: MarkServed: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrAlreadyServed
	}
	return nil
}

// ClaimNextDue atomically picks the oldest served+ungated entry and
// flips it to settling. Uses UPDATE ... RETURNING (SQLite 3.35+) so
// the pick-and-update is one statement and can't lose a race against
// another caller. Attempts and last_attempt advance in the same
// write.
//
// Order by served_at for FIFO fairness — the index covers
// (status, not_before, served_at) so this is a single index seek
// even at high ledger volume.
func (s *SQLiteStore) ClaimNextDue(ctx context.Context, now time.Time) (Entry, error) {
	const q = `
        UPDATE settlement_entries
        SET status = ?,
            attempts = attempts + 1,
            last_attempt = ?,
            updated_at = ?
        WHERE ticket_id = (
            SELECT ticket_id FROM settlement_entries
            WHERE status = ? AND not_before <= ?
            ORDER BY served_at ASC
            LIMIT 1
        )
        RETURNING ` + allCols
	row := s.db.QueryRowContext(ctx, q,
		string(StatusSettling),
		encodeTime(now),
		encodeTime(now),
		string(StatusServed),
		encodeTime(now),
	)
	e, err := scanEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, ErrNoneDue
	}
	if err != nil {
		return Entry{}, fmt.Errorf("sqlite: ClaimNextDue: %w", err)
	}
	return e, nil
}

// MarkSettling records the submitted txid and the operator payout
// address. Must follow a prior ClaimNextDue — the status-guard in
// the WHERE clause enforces that (entry must be in settling state
// for the update to affect a row).
func (s *SQLiteStore) MarkSettling(ctx context.Context, ticketID, settleTxID, operatorAddr string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET settle_tx_id = ?, operator_addr = ?, updated_at = ?
        WHERE ticket_id = ? AND status = ?`,
		settleTxID, operatorAddr, encodeTime(at), ticketID, string(StatusSettling))
	if err != nil {
		return fmt.Errorf("sqlite: MarkSettling: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// MarkSettled is the happy-path terminal transition. payerRefund is
// MaxPrice - AmountCharged — the microAlgos returned to the payer by
// the settle call's inner refund.
func (s *SQLiteStore) MarkSettled(ctx context.Context, ticketID string, payerRefund uint64, at time.Time) error {
	// payer_addr is blanked on this terminal write: it is only load-bearing
	// up to the settle submit + inner-refund read (settledPayerRefund, which
	// has already run by now), and the payer address is a stable pseudonym we
	// don't retain past the request lifecycle. The derived view columns and
	// the arithmetic refund fallback (payerRefundFor) don't reference it. A
	// grant names its owner and agents just as well, so grant_id goes too.
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, payer_refund = ?, last_error = '', payer_addr = '', payer_ack = '', grant_id = 0, updated_at = ?
        WHERE ticket_id = ? AND status = ?`,
		string(StatusSettled), payerRefund, encodeTime(at), ticketID, string(StatusSettling))
	if err != nil {
		return fmt.Errorf("sqlite: MarkSettled: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// MarkFailed is terminal. No status guard — matches MemoryStore
// semantics where any status can be force-flipped to failed (the
// driver uses this for nil-receipt, bad-sig, and other shape errors
// that can land at any point).
func (s *SQLiteStore) MarkFailed(ctx context.Context, ticketID string, markErr error, at time.Time) error {
	// Blank payer_addr — failed is terminal and needs no refund lookup.
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, last_error = ?, payer_addr = '', payer_ack = '', grant_id = 0, updated_at = ?
        WHERE ticket_id = ?`,
		string(StatusFailed), markErr.Error(), encodeTime(at), ticketID)
	if err != nil {
		return fmt.Errorf("sqlite: MarkFailed: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkFailedRetry flips back to served with not_before gated for
// backoff. SettleTxID is intentionally retained — if the failure
// was "submitted but couldn't confirm", the crash-recovery path can
// reconcile against the recorded txid instead of blindly resubmitting.
func (s *SQLiteStore) MarkFailedRetry(ctx context.Context, ticketID string, markErr error, at, notBefore time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, last_error = ?, not_before = ?, updated_at = ?
        WHERE ticket_id = ?`,
		string(StatusServed), markErr.Error(), encodeTime(notBefore), encodeTime(at), ticketID)
	if err != nil {
		return fmt.Errorf("sqlite: MarkFailedRetry: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Get fetches one entry by ticket id.
func (s *SQLiteStore) Get(ctx context.Context, ticketID string) (Entry, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+allCols+` FROM settlement_entries WHERE ticket_id = ?`, ticketID)
	e, err := scanEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, fmt.Errorf("sqlite: Get: %w", err)
	}
	return e, nil
}

// ListByStatus returns all entries with the given status. Used by
// Driver.Recover at startup to reconcile in-flight settlements with
// the chain.
func (s *SQLiteStore) ListByStatus(ctx context.Context, status Status) ([]Entry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+allCols+` FROM settlement_entries WHERE status = ? ORDER BY served_at ASC`, string(status))
	if err != nil {
		return nil, fmt.Errorf("sqlite: ListByStatus: %w", err)
	}
	defer rows.Close()

	out := make([]Entry, 0)
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan ListByStatus row: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// classifyUpdateMiss maps a zero-rows-affected UPDATE to the right
// error: ErrNotFound when the row doesn't exist, ErrIllegalStatus
// when it exists but the status guard failed. One extra round-trip
// only on the error path.
func (s *SQLiteStore) classifyUpdateMiss(ctx context.Context, ticketID string) error {
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM settlement_entries WHERE ticket_id = ?`, ticketID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("sqlite: classifyUpdateMiss: %w", err)
	}
	return ErrIllegalStatus
}

// RecordPayerAck sets payer_ack on a non-terminal entry.
func (s *SQLiteStore) RecordPayerAck(ctx context.Context, ticketID, ack string) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET payer_ack = ?
        WHERE ticket_id = ? AND status NOT IN (?, ?)`,
		ack, ticketID, string(StatusSettled), string(StatusFailed))
	if err != nil {
		return fmt.Errorf("sqlite: RecordPayerAck: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// MarkPendingLapse transitions settling → pending_lapse with a lapse deadline.
func (s *SQLiteStore) MarkPendingLapse(ctx context.Context, ticketID string, lapseDeadline time.Time, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, lapse_deadline = ?, updated_at = ?
        WHERE ticket_id = ? AND status = ?`,
		string(StatusPendingLapse), encodeTime(lapseDeadline), encodeTime(at),
		ticketID, string(StatusSettling))
	if err != nil {
		return fmt.Errorf("sqlite: MarkPendingLapse: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// ClaimNextLapseDue atomically picks the oldest pending_lapse entry past its
// deadline and flips it to lapse_settling.
func (s *SQLiteStore) ClaimNextLapseDue(ctx context.Context, now time.Time) (Entry, error) {
	const q = `
        UPDATE settlement_entries
        SET status = ?,
            lapse_attempts = lapse_attempts + 1,
            updated_at = ?
        WHERE ticket_id = (
            SELECT ticket_id FROM settlement_entries
            WHERE status = ? AND lapse_deadline <= ? AND lapse_not_before <= ?
            ORDER BY served_at ASC
            LIMIT 1
        )
        RETURNING ` + allCols
	row := s.db.QueryRowContext(ctx, q,
		string(StatusLapseSettling),
		encodeTime(now),
		string(StatusPendingLapse),
		encodeTime(now),
		encodeTime(now),
	)
	e, err := scanEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, ErrNoneDue
	}
	if err != nil {
		return Entry{}, fmt.Errorf("sqlite: ClaimNextLapseDue: %w", err)
	}
	return e, nil
}

// MarkLapseSettling records the settleLapsed txid on a lapse_settling entry.
func (s *SQLiteStore) MarkLapseSettling(ctx context.Context, ticketID, lapseTxID string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET lapse_tx_id = ?, updated_at = ?
        WHERE ticket_id = ? AND status = ?`,
		lapseTxID, encodeTime(at), ticketID, string(StatusLapseSettling))
	if err != nil {
		return fmt.Errorf("sqlite: MarkLapseSettling: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// MarkLapseSettled transitions lapse_settling → settled (terminal success)
// and records the payer-refund amount on the entry.
func (s *SQLiteStore) MarkLapseSettled(ctx context.Context, ticketID string, payerRefund uint64, at time.Time) error {
	// Blank payer_addr on this terminal write — same rationale as MarkSettled.
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, payer_refund = ?, last_error = '', payer_addr = '', payer_ack = '', grant_id = 0, updated_at = ?
        WHERE ticket_id = ? AND status = ?`,
		string(StatusSettled), payerRefund, encodeTime(at), ticketID, string(StatusLapseSettling))
	if err != nil {
		return fmt.Errorf("sqlite: MarkLapseSettled: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return s.classifyUpdateMiss(ctx, ticketID)
	}
	return nil
}

// purgeBatchSize is the cap on rows deleted per DELETE statement in
// PurgeBefore. SQLite serializes writes at the file level, so a single
// unbounded DELETE on a long-unmanaged ledger could hold the writer
// lock against the driver's settle/lapse updates for the duration of
// the delete. Batching releases the lock between chunks so a settle
// can interleave. 5000 rows is large enough to amortize round-trip
// overhead and small enough to keep per-batch lock duration under
// ~100ms on commodity disks.
const purgeBatchSize = 5000

// PurgeBefore deletes terminal-state entries (settled, failed) whose
// updated_at is non-zero and strictly less than the encoded cutoff.
// In-flight statuses (served, settling, pending_lapse, lapse_settling)
// are never touched — the driver still owns those rows. The idx_settlement_purge
// composite index covers the WHERE so each batch is a bounded range
// lookup rather than a table walk.
//
// Rows are deleted in batches of purgeBatchSize. SQLite's writer lock
// is released between batches, letting concurrent driver writes
// interleave instead of waiting on a single large transaction. The
// returned count is the total across all batches.
//
// After at least one row is deleted, PRAGMA incremental_vacuum truncates
// freelist pages from the file. It still acquires the writer lock
// (it's a write operation), but unlike a full VACUUM it doesn't
// rebuild the whole file — typical hold time is milliseconds. On a
// database whose auto_vacuum mode is NONE (legacy, pre-migration) the
// pragma is a silent no-op; the open-time migration handles that case.
func (s *SQLiteStore) PurgeBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	const q = `
        DELETE FROM settlement_entries
        WHERE ticket_id IN (
            SELECT ticket_id FROM settlement_entries
            WHERE status IN (?, ?)
              AND updated_at > 0
              AND updated_at < ?
            LIMIT ?
        )`
	encoded := encodeTime(cutoff)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.db.ExecContext(ctx, q,
			string(StatusSettled), string(StatusFailed), encoded, purgeBatchSize)
		if err != nil {
			return total, fmt.Errorf("sqlite: PurgeBefore: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
		if n < purgeBatchSize {
			break
		}
	}
	if total > 0 {
		if _, err := s.db.ExecContext(ctx, `PRAGMA incremental_vacuum`); err != nil {
			return total, fmt.Errorf("sqlite: incremental_vacuum: %w", err)
		}
	}
	return total, nil
}

// MarkLapseFailedRetry flips lapse_settling back to pending_lapse with a backoff gate.
func (s *SQLiteStore) MarkLapseFailedRetry(ctx context.Context, ticketID string, markErr error, at, notBefore time.Time) error {
	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, last_error = ?, lapse_not_before = ?, updated_at = ?
        WHERE ticket_id = ?`,
		string(StatusPendingLapse), markErr.Error(), encodeTime(notBefore), encodeTime(at), ticketID)
	if err != nil {
		return fmt.Errorf("sqlite: MarkLapseFailedRetry: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkLapseTooEarlyRetry flips back to pending_lapse without consuming the
// attempt ClaimNextLapseDue just counted, adopting lapseDeadline as the entry's
// deadline when it is non-zero.
func (s *SQLiteStore) MarkLapseTooEarlyRetry(ctx context.Context, ticketID string, markErr error, at, notBefore, lapseDeadline time.Time) error {
	return s.markLapseBenignRetry(ctx, "MarkLapseTooEarlyRetry", "lapse_too_early_attempts", ticketID, markErr, at, notBefore, lapseDeadline)
}

// MarkLapseUnconfirmedRetry flips back to pending_lapse without consuming the
// attempt ClaimNextLapseDue just counted.
func (s *SQLiteStore) MarkLapseUnconfirmedRetry(ctx context.Context, ticketID string, markErr error, at, notBefore time.Time) error {
	return s.markLapseBenignRetry(ctx, "MarkLapseUnconfirmedRetry", "lapse_unconfirmed_attempts", ticketID, markErr, at, notBefore, time.Time{})
}

// markLapseBenignRetry is the shared body of the two benign lapse retries. The
// CASE keeps legacy/corrupt zero counters from going negative. counterCol is
// interpolated rather than bound because SQLite can't parameterize an
// identifier; both call sites pass a literal, so no caller input reaches it.
// A zero lapseDeadline omits that assignment rather than writing the 0 sentinel,
// which ClaimNextLapseDue reads as "due now".
func (s *SQLiteStore) markLapseBenignRetry(ctx context.Context, op, counterCol, ticketID string, markErr error, at, notBefore, lapseDeadline time.Time) error {
	deadlineSet := ""
	args := []any{string(StatusPendingLapse), markErr.Error(), encodeTime(notBefore)}
	if !lapseDeadline.IsZero() {
		deadlineSet = ", lapse_deadline = ?"
		args = append(args, encodeTime(lapseDeadline))
	}
	args = append(args, encodeTime(at), ticketID)

	res, err := s.db.ExecContext(ctx, `
        UPDATE settlement_entries
        SET status = ?, last_error = ?, lapse_not_before = ?`+deadlineSet+`,
            lapse_attempts = CASE WHEN lapse_attempts > 0 THEN lapse_attempts - 1 ELSE 0 END,
            `+counterCol+` = `+counterCol+` + 1,
            updated_at = ?
        WHERE ticket_id = ?`, args...)
	if err != nil {
		return fmt.Errorf("sqlite: %s: %w", op, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// encodeTime converts a Go time.Time to the int64 stored in the DB.
// Zero-time maps to 0 (used as a sentinel for NotBefore = "claimable
// now"). Any non-zero time round-trips as Unix nanoseconds.
func encodeTime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// decodeTime is the inverse of encodeTime. 0 → zero time (so
// NotBefore.IsZero() callers see the same shape as MemoryStore).
// Non-zero values decode in UTC to keep comparison semantics
// independent of the process's local zone.
func decodeTime(nanos int64) time.Time {
	if nanos == 0 {
		return time.Time{}
	}
	return time.Unix(0, nanos).UTC()
}

// scanEntry decodes one settlement_entries row into an Entry. The
// column order must match allCols exactly; any mismatch silently
// writes values into the wrong fields, so keep them in lockstep.
func scanEntry(row interface{ Scan(...any) error }) (Entry, error) {
	var (
		e                                           Entry
		receiptJSON, status                         string
		servedAt, lastAttempt, notBefore, updatedAt int64
		expiresAt, lapseDeadline, lapseNotBefore    int64
	)
	err := row.Scan(
		&e.TicketID,
		&receiptJSON,
		&e.MaxPrice,
		&e.PayerAddr,
		&servedAt,
		&status,
		&e.SettleTxID,
		&e.Attempts,
		&e.LastError,
		&lastAttempt,
		&notBefore,
		&updatedAt,
		&expiresAt,
		&lapseDeadline,
		&e.LapseTxID,
		&e.LapseAttempts,
		&e.LapseTooEarlyAttempts,
		&e.LapseUnconfirmedAttempts,
		&lapseNotBefore,
		&e.OperatorAddr,
		&e.PayerRefund,
		&e.AckTxID,
		&e.OpenTxID,
		&e.PayerAck,
		&e.GrantID,
	)
	if err != nil {
		return Entry{}, err
	}
	e.Status = Status(status)
	e.ServedAt = decodeTime(servedAt)
	e.LastAttempt = decodeTime(lastAttempt)
	e.NotBefore = decodeTime(notBefore)
	e.UpdatedAt = decodeTime(updatedAt)
	e.ExpiresAt = decodeTime(expiresAt)
	e.LapseDeadline = decodeTime(lapseDeadline)
	e.LapseNotBefore = decodeTime(lapseNotBefore)
	if receiptJSON != "" {
		var r ticket.UsageReceipt
		if err := json.Unmarshal([]byte(receiptJSON), &r); err != nil {
			return Entry{}, fmt.Errorf("decode receipt: %w", err)
		}
		e.Receipt = &r
	}
	return e, nil
}
