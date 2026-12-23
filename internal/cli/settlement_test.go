/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/settlement"
)

func b64ID16(b byte) string {
	raw := bytes.Repeat([]byte{b}, 16)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestParseTicketIDArg(t *testing.T) {
	good := b64ID16(0x11)
	tests := []struct {
		name    string
		in      string
		wantErr bool
		wantB64 string
	}{
		{"valid", good, false, good},
		{"valid with whitespace", "  " + good + "\n", false, good},
		{"empty", "", true, ""},
		{"not base64", "!!!not base64!!!", true, ""},
		{"wrong length", base64.StdEncoding.EncodeToString([]byte("short")), true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, norm, err := parseTicketIDArg(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want error, got nil (norm=%q)", norm)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(raw) != 16 {
				t.Fatalf("raw length = %d, want 16", len(raw))
			}
			if norm != tt.wantB64 {
				t.Fatalf("norm = %q, want %q", norm, tt.wantB64)
			}
		})
	}
}

func openBox(t *testing.T, status uint64, opID uint64, expiresAt, grace time.Time) *escrow.TicketRecord {
	t.Helper()
	return &escrow.TicketRecord{
		PayerAddr:              "PAYER",
		OperatorID:             opID,
		NodeID:                 1,
		OperatorOwnerAddr:      "OWNER",
		NodeSigningAddr:        "SIGNER",
		MaxPrice:               5_000,
		OpenedAt:               uint64(expiresAt.Add(-time.Hour).Unix()),
		ExpiresAt:              uint64(expiresAt.Unix()),
		SettlementGraceSeconds: uint64(grace.Sub(expiresAt) / time.Second),
		Status:                 status,
	}
}

func TestCheckImportable(t *testing.T) {
	now := time.Now()
	expires := now.Add(2 * time.Minute)
	grace := expires.Add(5 * time.Minute) // settle deadline = now + 7m

	tests := []struct {
		name      string
		box       *escrow.TicketRecord
		operator  uint64
		now       time.Time
		margin    time.Duration
		wantErrIn string // substring expected in the error; "" => no error
	}{
		{"ok open within window", openBox(t, escrow.StatusOpen, 7, expires, grace), 7, now, settleDeadlineMargin, ""},
		{"not open (pending settle)", openBox(t, escrow.StatusPendingSettle, 7, expires, grace), 7, now, settleDeadlineMargin, "PENDING_SETTLE"},
		{"not open (frozen)", openBox(t, escrow.StatusFrozen, 7, expires, grace), 7, now, settleDeadlineMargin, "FROZEN"},
		{"operator id zero in config", openBox(t, escrow.StatusOpen, 7, expires, grace), 0, now, settleDeadlineMargin, "operator_id is 0"},
		{"operator mismatch", openBox(t, escrow.StatusOpen, 9, expires, grace), 7, now, settleDeadlineMargin, "belongs to operator 9"},
		{"past settle deadline", openBox(t, escrow.StatusOpen, 7, expires, grace), 7, grace.Add(time.Second), settleDeadlineMargin, "settle window has closed"},
		{"within margin of deadline", openBox(t, escrow.StatusOpen, 7, expires, grace), 7, grace.Add(-30 * time.Second), 60 * time.Second, "settle window has closed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkImportable(tt.box, tt.operator, tt.now, tt.margin)
			if tt.wantErrIn == "" {
				if err != nil {
					t.Fatalf("want no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error containing %q, got nil", tt.wantErrIn)
			}
			if !strings.Contains(err.Error(), tt.wantErrIn) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErrIn)
			}
		})
	}
}

// The rows that disagree between the open-time key and the current one are
// the point: the contract checks the node box's current key while the node is
// registered, so a rotation alone must not warn, and a stale configured key
// must warn even when it matches the key the ticket was opened under.
func TestSettleKeyWarning(t *testing.T) {
	const (
		openTime   = "OPENKEY"
		current    = "CURRENTKEY"
		configured = "CONFIGUREDKEY"
	)
	box := &escrow.TicketRecord{OperatorID: 7, NodeID: 3, NodeSigningAddr: openTime}

	tests := []struct {
		name       string
		node       *escrow.NodeRecord
		readErr    error
		configured string
		wantIn     []string // substrings of the warning; nil => no warning
	}{
		{"rotated node, configured is the current key", &escrow.NodeRecord{SigningAddr: current}, nil, current, nil},
		{"configured is only the open-time key", &escrow.NodeRecord{SigningAddr: current}, nil, openTime, []string{"current signing key on chain is " + current, "signing key this node uses is " + openTime, "refused until they match"}},
		{"configured is neither key", &escrow.NodeRecord{SigningAddr: current}, nil, configured, []string{current, configured, "refused until they match"}},
		{"unregistered node, configured is the open-time key", nil, nil, openTime, nil},
		{"unregistered node, configured differs from the open-time key", nil, nil, configured, []string{"unregistered", openTime, configured, "refused until they match"}},
		{"node box read fails", nil, errors.New("algod: unreachable"), configured, []string{"could not read node 7/3", "algod: unreachable", configured}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotOp, gotNode uint64
			read := func(_ context.Context, operatorID, nodeID uint64) (*escrow.NodeRecord, error) {
				gotOp, gotNode = operatorID, nodeID
				return tt.node, tt.readErr
			}
			warn := settleKeyWarning(context.Background(), box, tt.configured, read)
			// The contract keys the check by the TICKET's node, which may not be
			// the node this config describes.
			if gotOp != 7 || gotNode != 3 {
				t.Errorf("read node %d/%d, want the ticket's node 7/3", gotOp, gotNode)
			}
			if tt.wantIn == nil {
				if warn != "" {
					t.Fatalf("want no warning, got %q", warn)
				}
				return
			}
			for _, s := range tt.wantIn {
				if !strings.Contains(warn, s) {
					t.Errorf("warning %q does not contain %q", warn, s)
				}
			}
		})
	}
}

// The production reader must ask algod for the box keyed (operator, node) in
// that order. Distinct ids make a swap visible: the box name it requests would
// be NodeBoxKey(3, 7).
func TestChainNodeReader_ReadsTheNamedNodeBox(t *testing.T) {
	var gotPath string
	var gotName []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("name"), "b64:"))
		if err != nil {
			t.Errorf("box name %q is not b64: %v", r.URL.Query().Get("name"), err)
		}
		gotName = raw
		http.Error(w, `{"message":"box not found"}`, http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	ac, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}

	node, err := chainNodeReader(42, ac)(t.Context(), 7, 3)
	if err != nil {
		t.Fatalf("a missing box is an unregistered node, not an error: %v", err)
	}
	if node != nil {
		t.Fatalf("node = %+v, want nil for a missing box", node)
	}
	if gotPath != "/v2/applications/42/box" {
		t.Errorf("path = %q, want app 42's box endpoint", gotPath)
	}
	if !bytes.Equal(gotName, escrow.NodeBoxKey(7, 3)) {
		t.Errorf("box name = %x, want NodeBoxKey(7, 3) = %x", gotName, escrow.NodeBoxKey(7, 3))
	}
}

func TestCheckRefundable(t *testing.T) {
	now := time.Now()
	expires := now.Add(-2 * time.Hour)
	grace := expires.Add(5 * time.Minute) // deadline = ~1h55m ago

	mk := func(status, pendingBy uint64) *escrow.TicketRecord {
		b := openBox(t, status, 7, expires, grace)
		b.PendingBy = pendingBy
		return b
	}

	tests := []struct {
		name      string
		box       *escrow.TicketRecord
		now       time.Time
		wantErrIn string // "" => no error
	}{
		{"open past deadline", mk(escrow.StatusOpen, escrow.PendingNone), now, ""},
		{"pending settle by payer past deadline", mk(escrow.StatusPendingSettle, escrow.PendingByPayer), now, ""},
		{"pending settle by operator", mk(escrow.StatusPendingSettle, escrow.PendingByOperator), now, "settleLapsed()"},
		{"frozen", mk(escrow.StatusFrozen, escrow.PendingNone), now, "FROZEN"},
		{"open before deadline", mk(escrow.StatusOpen, escrow.PendingNone), expires.Add(time.Minute), "too early"},
		// An operator claim is barred from refundInactive for the ticket's whole
		// life, so the refusal must name settleLapsed even inside the window —
		// "too early" would imply waiting eventually makes the refund legal.
		{"pending settle by operator before deadline", mk(escrow.StatusPendingSettle, escrow.PendingByOperator), expires.Add(time.Minute), "settleLapsed()"},
		// A status the contract never writes is never refundable, and the clock
		// has no say in it. "too early" would promise that waiting for the
		// deadline makes the refund legal; it never becomes legal.
		{"unwritten status past deadline", mk(escrow.StatusSettled, escrow.PendingNone), now, "not refundable"},
		{"unwritten status before deadline", mk(escrow.StatusSettled, escrow.PendingNone), expires.Add(time.Minute), "not refundable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkRefundable(tt.box, tt.now)
			if tt.wantErrIn == "" {
				if err != nil {
					t.Fatalf("want no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error containing %q, got nil", tt.wantErrIn)
			}
			if !strings.Contains(err.Error(), tt.wantErrIn) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErrIn)
			}
		})
	}
}

func TestClassifyCleanup(t *testing.T) {
	now := time.Now()
	expires := now.Add(-2 * time.Hour)
	grace := expires.Add(5 * time.Minute) // deadline = ~1h55m ago

	mk := func(status, pendingBy uint64) *escrow.TicketRecord {
		b := openBox(t, status, 7, expires, grace)
		b.PendingBy = pendingBy
		return b
	}

	tests := []struct {
		name       string
		box        *escrow.TicketRecord
		now        time.Time
		wantAction cleanupAction
		wantReason string // substring expected in the reason
	}{
		{"open past deadline", mk(escrow.StatusOpen, escrow.PendingNone), now, cleanupRefundInactive, "OPEN"},
		{"pending by payer past deadline", mk(escrow.StatusPendingSettle, escrow.PendingByPayer), now, cleanupRefundInactive, "payer-side"},
		{"pending by operator past deadline", mk(escrow.StatusPendingSettle, escrow.PendingByOperator), now, cleanupSettleLapsed, "operator-side"},
		{"frozen", mk(escrow.StatusFrozen, escrow.PendingNone), now, cleanupSkip, "FROZEN"},
		{"open before deadline", mk(escrow.StatusOpen, escrow.PendingNone), expires.Add(time.Minute), cleanupSkip, "inside settle window"},
		// The deadline gate takes priority over an otherwise-actionable state.
		{"operator claim before deadline", mk(escrow.StatusPendingSettle, escrow.PendingByOperator), expires.Add(time.Minute), cleanupSkip, "inside settle window"},
		// FROZEN outranks the clock: no method accepts it at any time, so the
		// reason must say so rather than blame the window it happens to be in.
		{"frozen before deadline", mk(escrow.StatusFrozen, escrow.PendingNone), expires.Add(time.Minute), cleanupSkip, "FROZEN"},
		// A status the contract never writes: skip, and say why — not "inside
		// settle window", which would imply the deadline will make it clearable.
		{"unwritten status past deadline", mk(escrow.StatusSettled, escrow.PendingNone), now, cleanupSkip, "not clearable"},
		{"unwritten status before deadline", mk(escrow.StatusSettled, escrow.PendingNone), expires.Add(time.Minute), cleanupSkip, "not clearable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			action, reason := classifyCleanup(tt.box, tt.now)
			if action != tt.wantAction {
				t.Fatalf("action = %d, want %d (reason: %s)", action, tt.wantAction, reason)
			}
			if !strings.Contains(reason, tt.wantReason) {
				t.Fatalf("reason %q does not contain %q", reason, tt.wantReason)
			}
		})
	}
}

func TestPrintRefundInactiveSummary(t *testing.T) {
	now := time.Now().UTC()
	box := &escrow.TicketRecord{
		PayerAddr:              "PAYER",
		OperatorID:             7,
		MaxPrice:               5_000,
		ExpiresAt:              uint64(now.Add(-time.Hour).Unix()),
		SettlementGraceSeconds: 300,
		Status:                 escrow.StatusOpen,
	}
	id := b64ID16(0x66)
	var buf bytes.Buffer
	printRefundInactiveSummary(&buf, 999, id, box)
	out := buf.String()
	for _, want := range []string{"escrow app 999", id, "PAYER", "5000 microUSDC", "delete the ticket box", "refunded-inactive fail counter"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary missing %q:\n%s", want, out)
		}
	}

	// A grant's ticket refunds the grant, never the agent, who holds nothing.
	box.GrantID = 42
	buf.Reset()
	printRefundInactiveSummary(&buf, 999, id, box)
	if out := buf.String(); !strings.Contains(out, "(ALGO) to spending grant 42\n") {
		t.Errorf("the summary doesn't say the grant is refunded:\n%s", out)
	}
}

// The contract reverts an ending that doesn't name the ticket's grant.
func TestEndingArgsCarryTheTicket(t *testing.T) {
	id := bytes.Repeat([]byte{0x11}, 16)
	box := &escrow.TicketRecord{OperatorID: 7, NodeID: 2, OperatorOwnerAddr: "OWNER", PayerAddr: "AGENT", GrantID: 42}
	if got, want := refundInactiveArgs(id, box), (escrow.RefundInactiveArgs{
		TicketIDRaw: id, OperatorID: 7, NodeID: 2, PayerAddr: "AGENT", GrantID: 42,
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("refundInactive args = %+v, want %+v", got, want)
	}
	if got, want := settleLapsedArgs(id, box), (escrow.SettleLapsedArgs{
		TicketIDRaw: id, OperatorID: 7, NodeID: 2, OperatorOwnerAddr: "OWNER", PayerAddr: "AGENT", GrantID: 42,
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("settleLapsed args = %+v, want %+v", got, want)
	}
}

func TestBuildImportEntry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Minute)
	box := &escrow.TicketRecord{
		PayerAddr: "PAYERADDR",
		MaxPrice:  5_000,
		GrantID:   42,
		ExpiresAt: uint64(expires.Unix()),
		Status:    escrow.StatusOpen,
	}
	id := b64ID16(0x22)
	dep, err := ticket.AlgorandDeploymentID(make([]byte, 32), 999)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("defaults and field mapping", func(t *testing.T) {
		e := buildImportEntry(box, id, dep, 1_234, 42, 30, 100, 200, "deadbeef", now)
		if e.TicketID != id {
			t.Fatalf("TicketID = %q, want %q", e.TicketID, id)
		}
		if e.MaxPrice != 5_000 {
			t.Fatalf("MaxPrice = %d, want 5000", e.MaxPrice)
		}
		if e.PayerAddr != "PAYERADDR" {
			t.Fatalf("PayerAddr = %q, want PAYERADDR", e.PayerAddr)
		}
		if e.GrantID != 42 {
			t.Fatalf("GrantID = %d, want the box's 42", e.GrantID)
		}
		if !e.ServedAt.Equal(now) {
			t.Fatalf("ServedAt = %v, want %v", e.ServedAt, now)
		}
		if !e.NotBefore.Equal(now) {
			t.Fatalf("NotBefore = %v, want %v", e.NotBefore, now)
		}
		if got := e.ExpiresAt.Unix(); got != expires.Unix() {
			t.Fatalf("ExpiresAt unix = %d, want %d", got, expires.Unix())
		}
		if e.SettleTxID != "" {
			t.Fatalf("SettleTxID = %q, want empty", e.SettleTxID)
		}
		if e.Receipt == nil {
			t.Fatal("Receipt is nil")
		}
		if e.Receipt.TicketID != id || e.Receipt.AmountCharged != 1_234 ||
			e.Receipt.TtftMs != 42 || e.Receipt.DecodeMs != 30 ||
			e.Receipt.ActualInputCount != 100 ||
			e.Receipt.ActualOutputCount != 200 || e.Receipt.BodyHash != "deadbeef" {
			t.Fatalf("receipt fields wrong: %+v", e.Receipt)
		}
		if e.Receipt.Sig != "" {
			t.Fatalf("receipt Sig = %q, want empty", e.Receipt.Sig)
		}
		// The claim's digest must be the bound receipt's, or it can never
		// match the payer's settle and the ticket freezes.
		if e.Receipt.Deployment != dep {
			t.Fatalf("receipt deployment = %s, want %s", e.Receipt.Deployment, dep)
		}
	})

	t.Run("amount clamped to max price", func(t *testing.T) {
		e := buildImportEntry(box, id, dep, 9_999_999, 0, 0, 0, 0, "", now)
		if e.Receipt.AmountCharged != box.MaxPrice {
			t.Fatalf("AmountCharged = %d, want clamp to %d", e.Receipt.AmountCharged, box.MaxPrice)
		}
	})
}

// genesisAlgod answers only SuggestedParams, with a fixed genesis hash.
type genesisAlgod struct {
	algod.Client
	genesis []byte
}

func (g genesisAlgod) SuggestedParams(context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{GenesisHash: g.genesis}, nil
}

// The import binds its receipt to the deployment of the escrow it reads, the
// genesis hash and this app id, so its claim's digest is the one the payer
// acks; any other id freezes the ticket on chain.
func TestImportEntry_BindsTheEscrowsDeployment(t *testing.T) {
	genesis := bytes.Repeat([]byte{7}, 32)
	const appID = 4242
	esc := &escrow.Client{AppID: appID, Algod: genesisAlgod{genesis: genesis}}
	box := &escrow.TicketRecord{PayerAddr: "PAYERADDR", MaxPrice: 5_000, ExpiresAt: uint64(time.Now().Add(time.Minute).Unix()), Status: escrow.StatusOpen}
	e, err := importEntry(context.Background(), esc, box, b64ID16(0x23), 1_000, 0, 0, 0, 0, "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	want, err := ticket.AlgorandDeploymentID(genesis, appID)
	if err != nil {
		t.Fatal(err)
	}
	if e.Receipt == nil || e.Receipt.Deployment != want {
		t.Fatalf("receipt deployment = %v, want %v", e.Receipt.Deployment, want)
	}
}

func TestIsKnownStatus(t *testing.T) {
	for _, s := range allStatuses {
		if !isKnownStatus(s) {
			t.Fatalf("isKnownStatus(%q) = false, want true", s)
		}
	}
	if isKnownStatus(settlement.Status("nope")) {
		t.Fatal(`isKnownStatus("nope") = true, want false`)
	}
}

func TestFormatEntryRowAndDetail(t *testing.T) {
	id := b64ID16(0x33)
	now := time.Now().UTC()
	e := settlement.Entry{
		TicketID:  id,
		Receipt:   &ticket.UsageReceipt{TicketID: id, AmountCharged: 1_000, TtftMs: 5, DecodeMs: 0},
		MaxPrice:  5_000,
		PayerAddr: "PAYER",
		ServedAt:  now,
		Status:    settlement.StatusServed,
	}
	row := formatEntryRow(e)
	for _, want := range []string{id, "served", "1000", "5000"} {
		if !strings.Contains(row, want) {
			t.Fatalf("row %q missing %q", row, want)
		}
	}

	var buf bytes.Buffer
	printEntryDetail(&buf, e)
	out := buf.String()
	for _, want := range []string{"ticket_id", id, "status", "served", "amount_charged", "1000", "PAYER", "reconstructed receipt"} {
		if !strings.Contains(out, want) {
			t.Fatalf("detail output missing %q:\n%s", want, out)
		}
	}

	if strings.Contains(out, "grant_id") {
		t.Errorf("a payer's own ticket names a grant:\n%s", out)
	}
	e.GrantID = 42
	buf.Reset()
	printEntryDetail(&buf, e)
	if !strings.Contains(buf.String(), "grant_id         42\n") {
		t.Errorf("detail doesn't name the grant:\n%s", buf.String())
	}

	// Lapse fields surface when the entry is in a lapse state.
	e.Status = settlement.StatusPendingLapse
	e.LapseDeadline = now.Add(5 * time.Minute)
	buf.Reset()
	printEntryDetail(&buf, e)
	if !strings.Contains(buf.String(), "lapse_deadline") {
		t.Fatalf("detail for pending_lapse entry missing lapse_deadline:\n%s", buf.String())
	}
}

func TestPrintImportSummary(t *testing.T) {
	now := time.Now().UTC()
	box := &escrow.TicketRecord{
		PayerAddr:              "PAYER",
		OperatorID:             7,
		NodeID:                 1,
		OperatorOwnerAddr:      "OWNER",
		NodeSigningAddr:        "SIGNER",
		MaxPrice:               5_000,
		OpenedAt:               uint64(now.Add(-time.Hour).Unix()),
		ExpiresAt:              uint64(now.Add(time.Minute).Unix()),
		SettlementGraceSeconds: 300,
		Status:                 escrow.StatusOpen,
	}
	id := b64ID16(0x44)
	e := buildImportEntry(box, id, ticket.DeploymentID{}, 0 /* -> max_price via caller; here pass max_price directly */, 0, 0, 0, 0, "", now)
	e.Receipt.AmountCharged = box.MaxPrice
	var buf bytes.Buffer
	printImportSummary(&buf, 999, box, e, "default = on-chain max_price")
	out := buf.String()
	for _, want := range []string{"escrow app 999", "OPEN", "settle_deadline", id, "served", "default = on-chain max_price"} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary missing %q:\n%s", want, out)
		}
	}

	// Both halves name a grant: the ticket box's and the entry's.
	box.GrantID, e.GrantID = 42, 42
	buf.Reset()
	printImportSummary(&buf, 999, box, e, "")
	if got := strings.Count(buf.String(), "  grant_id         42\n"); got != 2 {
		t.Errorf("the grant is named %d times, want 2:\n%s", got, buf.String())
	}
}

func TestOpenSettlementStoreCfg(t *testing.T) {
	t.Run("empty path rejected", func(t *testing.T) {
		_, err := openSettlementStoreCfg(&config.Config{})
		if err == nil {
			t.Fatal("want error for empty settlement_db_path")
		}
		if !strings.Contains(err.Error(), "settlement_db_path") {
			t.Fatalf("error %q does not mention settlement_db_path", err.Error())
		}
	})

	t.Run(":memory: rejected", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Zs.SettlementDBPath = ":memory:"
		if _, err := openSettlementStoreCfg(cfg); err == nil {
			t.Fatal("want error for :memory: settlement_db_path")
		}
	})

	t.Run("durable path round-trips through the ledger", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "settlement.db")
		cfg := &config.Config{}
		cfg.Zs.SettlementDBPath = dbPath

		store, err := openSettlementStoreCfg(cfg)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		box := &escrow.TicketRecord{PayerAddr: "PAYER", MaxPrice: 5_000, ExpiresAt: uint64(now.Add(time.Hour).Unix()), Status: escrow.StatusOpen}
		id := b64ID16(0x55)
		entry := buildImportEntry(box, id, ticket.DeploymentID{}, box.MaxPrice, 7, 0, 0, 0, "", now)
		if err := store.MarkServed(ctx, entry); err != nil {
			t.Fatalf("MarkServed: %v", err)
		}
		// Re-import is a no-op (idempotency guard).
		if err := store.MarkServed(ctx, entry); err == nil {
			t.Fatal("second MarkServed: want ErrAlreadyServed, got nil")
		}
		got, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Status != settlement.StatusServed {
			t.Fatalf("status = %q, want served", got.Status)
		}
		if got.Receipt == nil || got.Receipt.AmountCharged != box.MaxPrice {
			t.Fatalf("round-tripped receipt wrong: %+v", got.Receipt)
		}
		if got.PayerAddr != "PAYER" {
			t.Fatalf("PayerAddr = %q, want PAYER", got.PayerAddr)
		}
		list, err := store.ListByStatus(ctx, settlement.StatusServed)
		if err != nil {
			t.Fatalf("ListByStatus: %v", err)
		}
		if len(list) != 1 || list[0].TicketID != id {
			t.Fatalf("ListByStatus returned %+v, want one entry %q", list, id)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}
