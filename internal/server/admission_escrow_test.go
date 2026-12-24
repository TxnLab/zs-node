/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	sdkalgod "github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/config"
)

// fakeAlgodClient implements proto/algod.Client with a mutable
// pending-pool snapshot so admission tests can pin "group is in the
// mempool / group is missing / wrong shape" in-process. The test can
// swap the slice + info map after server construction to avoid
// duplicating keypair generation.
//
// byTxID backs PendingTransactionInformation's targeted lookup: keys
// are transaction ids (base32, no padding); the matching SignedTxn is
// returned inside a PendingTransactionInfoResponse. A miss returns a
// "transaction not found" error so the await-loop retries or times
// out, matching real algod behavior.
type fakeAlgodClient struct {
	pending []types.SignedTxn
	byTxID  map[string]types.SignedTxn
	// poolError, when set, is the pool-error every lookup of a byTxID entry
	// reports from lookup number poolErrorFrom (1-based) on: the 200 algod
	// answers once its pool has dropped a group it admitted.
	poolError     string
	poolErrorFrom int32
	lookups       atomic.Int32
	// confirmedRound, when non-zero, is the ConfirmedRound every byTxID
	// lookup reports.
	confirmedRound uint64
	// sendErr, when set, is what SendRawTransactionGroup returns. Otherwise a
	// send succeeds and, like algod admitting it to its pool, makes every
	// member findable by txid. sent records each payload.
	sendErr error
	sent    [][]byte
	// program is the approval bytecode the app is read as running, which a
	// contract revert is named by. Nil fails the read.
	program []byte
}

func (f *fakeAlgodClient) SuggestedParams(_ context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{}, nil
}
func (f *fakeAlgodClient) SendRawTransactionGroup(_ context.Context, raw []byte) (string, error) {
	f.sent = append(f.sent, raw)
	if f.sendErr != nil {
		return "", f.sendErr
	}
	dec := msgpack.NewDecoder(bytes.NewReader(raw))
	for {
		var stx types.SignedTxn
		if err := dec.Decode(&stx); err != nil {
			break
		}
		if f.byTxID == nil {
			f.byTxID = map[string]types.SignedTxn{}
		}
		f.byTxID[crypto.GetTxID(stx.Txn)] = stx
	}
	return "", nil
}
func (f *fakeAlgodClient) PendingTransactionInformation(_ context.Context, txid string) (models.PendingTransactionInfoResponse, error) {
	if stx, ok := f.byTxID[txid]; ok {
		info := models.PendingTransactionInfoResponse{Transaction: stx, ConfirmedRound: f.confirmedRound}
		if n := f.lookups.Add(1); f.poolError != "" && n >= f.poolErrorFrom {
			info.PoolError = f.poolError
		}
		return info, nil
	}
	return models.PendingTransactionInfoResponse{}, fmt.Errorf("fake algod: transaction %s not found", txid)
}
func (f *fakeAlgodClient) PendingTransactions(_ context.Context, max uint64) (uint64, []types.SignedTxn, error) {
	if max == 0 {
		return 0, nil, nil
	}
	return uint64(len(f.pending)), f.pending, nil
}
func (f *fakeAlgodClient) SDKClient() *sdkalgod.Client {
	c, err := sdkalgod.MakeClientWithTransport("http://fake.algod", "", nil, f)
	if err != nil {
		panic(err)
	}
	return c
}

// RoundTrip answers SDKClient's requests: the read of the app, and nothing else.
func (f *fakeAlgodClient) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	id, isApp := strings.CutPrefix(r.URL.Path, "/v2/applications/")
	if !isApp || f.program == nil {
		http.NotFound(w, r)
		return w.Result(), nil
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"id":%s,"params":{"creator":"","approval-program":%q,"clear-state-program":""}}`,
		id, base64.StdEncoding.EncodeToString(f.program))
	return w.Result(), nil
}

// newEscrowServer builds a node configured for full on-chain escrow admission.
// Returns the server + operator id + escrow app address + the
// (mutable) fake-algod instance so tests can poke the pending pool
// after construction.
func newEscrowServer(t *testing.T, escrowAppID uint64) (*Server, uint64, uint64, types.Address, *fakeAlgodClient) {
	t.Helper()
	return newEscrowServerWith(t, escrowAppID, nil)
}

// newEscrowServerWith is newEscrowServer with a hook to adjust the Options
// before the server (and so its routes) is built.
func newEscrowServerWith(t *testing.T, escrowAppID uint64, adjust func(*Options)) (*Server, uint64, uint64, types.Address, *fakeAlgodClient) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	signingAddr, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	const operatorID uint64 = 11
	const nodeID uint64 = 3
	cfg := &config.Config{
		Algod: protoalgod.Config{
			ResolvedEndpoint: "http://fake.algod",
			ResolvedToken:    "",
		},
		Zs: config.HayaiConfig{
			OperatorID:       operatorID,
			NodeID:           nodeID,
			OwnerAddr:        ownerAddr,
			SigningAddr:      signingAddr,
			MaxActiveTickets: 4,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			},
			EscrowAppID:         escrowAppID,
			MempoolPollTimeout:  500 * time.Millisecond,
			MempoolPollInterval: 50 * time.Millisecond,
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)

	// Fake escrow client: the admission path no longer reads anything
	// off it (VerifyOpenAppCall only needs AppID from config), but the
	// server.Options.Escrow field is still wired in case future paths
	// call into it. AppAddr is returned to tests for fixture building.
	appAddr := crypto.GetApplicationAddress(escrowAppID)
	fakeAlgod := &fakeAlgodClient{program: escrow.MustSpec().ApprovalProgram}
	esc := &escrow.Client{
		AppID:   escrowAppID,
		AppAddr: appAddr,
		Algod:   fakeAlgod, // unused by verifyPaymentGroup; ATC-facing only
	}
	opts := Options{Algod: fakeAlgod, Escrow: esc, Oracle: newFakeOracle(testAlgoUSD), Ephemeral: newSealOnlyEphemeral(id), Deployment: testDeployment(t, 1)}
	if adjust != nil {
		adjust(&opts)
	}
	srv := NewWithOptions(cfg, log, &fakeProvider{chatResp: []byte(`{"ok":true}`)}, ks, opts)
	return srv, operatorID, nodeID, appAddr, fakeAlgod
}

// runEscrowHappyPathChat drives a full verified-payment chat admission
// through an escrow-enabled server and returns the exact bytes the provider
// saw (after all body mutations) plus the verified payer address. injectSafety
// toggles zs.inject_safety_identifier so callers can assert both the opt-in
// and the default-off branches of safety_identifier injection. Each call gets
// its own isolated server + fakeAlgod, so callers pass distinct escrowAppIDs
// only for clarity, not isolation.
// testAdmissionSafetyKey is the operator-scoped key the escrow happy-path test
// server uses for safety_identifier HMAC; production derives it from the
// signing key (server.DeriveSafetyIDKey).
var testAdmissionSafetyKey = []byte("test-admission-safety-key")

func runEscrowHappyPathChat(t *testing.T, escrowAppID uint64, injectSafety bool) (providerSaw []byte, payerAddr types.Address, providerPayer string) {
	t.Helper()
	maxPrice := uint64(700)

	// Ticket id: 16 raw bytes. Envelope uses base64 of those.
	var ticketIDRaw [16]byte
	if _, err := rand.Read(ticketIDRaw[:]); err != nil {
		t.Fatal(err)
	}
	ticketIDB64 := base64.StdEncoding.EncodeToString(ticketIDRaw[:])

	// Payer — random keypair; admission only cares about the sender
	// address bytes.
	_, payerPub, _ := ed25519.GenerateKey(rand.Reader)
	copy(payerAddr[:], payerPub)

	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, escrowAppID)
	srv.cfg.Zs.InjectSafetyIdentifier = injectSafety
	if injectSafety {
		srv.safetyIDKey = testAdmissionSafetyKey
	}

	opSigningAddr, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	const usdcAssetID uint64 = 31566704

	group := buildOpenGroup(t, payerAddr, opSigningAddr, appAddr,
		escrowAppID, operatorID, nodeID, usdcAssetID,
		ticketIDRaw[:], maxPrice)

	// Register the app-call txid (group[1]) in the info map — that's
	// what the node looks up via PendingTransactionInformation. The
	// pending-pool slice is intentionally NOT populated: the node no
	// longer scans for the payment sibling (the contract's TEAL gates
	// that), so a happy-path admission needs only the app-call to be
	// findable by txid.
	appCallTxID := crypto.GetTxID(group[1].Txn)
	fakeAlgod.byTxID = map[string]types.SignedTxn{appCallTxID: group[1]}

	// Reserve a slot so the ticket-consume path has an entry. Matches
	// the happy-path reserve → sealed sequence.
	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tickets.Reserve(ticketIDB64, withReplyIdentity(t, ticketIDB64, ReserveParams{
		Key:        k,
		MaxPrice:   maxPrice,
		InputRate:  2,
		OutputRate: 5,
		Model:      "gpt-test",
	})); err != nil {
		t.Fatal(err)
	}

	// Build + POST an encrypted request carrying the app-call txid as
	// algorand_tx_id.
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, _ := wrapWithTicket(t, srv, body, appCallTxID, ticketIDB64, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}

	fp, ok := srv.provider.(*fakeProvider)
	if !ok {
		t.Fatal("unexpected provider type")
	}
	return fp.lastChatReq, payerAddr, fp.lastChatPayer
}

func TestAdmission_Escrow_HappyPath(t *testing.T) {
	// Opt in to safety_identifier injection. The verified group populates
	// rc.payerAddr, so the body the node forwards to the provider carries a
	// synthetic safety_identifier derived from the payer.
	providerSaw, payerAddr, _ := runEscrowHappyPathChat(t, 1001, true)

	wantID := inject.SafetyIdentifierFor(testAdmissionSafetyKey, payerAddr.String())
	if !bytes.Contains(providerSaw, []byte(wantID)) {
		t.Errorf("safety_identifier not injected; provider saw: %s", providerSaw)
	}
}

// The verified payer reaches the provider on the context, where an attested
// upstream scopes per-payer state by it (tinfoil/v3's cache namespace).
// Without it every Tinfoil request falls back to a random namespace and no
// request ever hits the cache.
func TestAdmission_Escrow_PayerReachesTheProvider(t *testing.T) {
	_, payerAddr, got := runEscrowHappyPathChat(t, 1004, false)
	if got != payerAddr.String() {
		t.Errorf("provider context carries payer %q, want the verified %s", got, payerAddr)
	}
}

// With zs.inject_safety_identifier off (the default), a fully verified
// payment must NOT add a safety_identifier to the body the provider sees.
// This pins the default-off contract: the *gate* suppresses injection, not
// merely an empty payer (the payer here is verified and non-empty).
func TestAdmission_Escrow_SafetyIdentifierGatedOffByDefault(t *testing.T) {
	providerSaw, _, _ := runEscrowHappyPathChat(t, 1003, false)

	if bytes.Contains(providerSaw, []byte("safety_identifier")) {
		t.Errorf("safety_identifier present while gate is off; provider saw: %s", providerSaw)
	}
}

func TestAdmission_Escrow_MempoolMiss_402(t *testing.T) {
	escrowAppID := uint64(1002)
	maxPrice := uint64(700)

	var ticketIDRaw [16]byte
	_, _ = rand.Read(ticketIDRaw[:])
	ticketIDB64 := base64.StdEncoding.EncodeToString(ticketIDRaw[:])

	// Empty fake algod (no byTxID entries, empty pending) — the
	// watcher's PendingTransactionInformation lookup will error every
	// poll and the deadline wins.
	srv, _, _, _, _ := newEscrowServer(t, escrowAppID)

	var k [wire.ResponseKeySize]byte
	_, _ = rand.Read(k[:])
	if _, err := srv.tickets.Reserve(ticketIDB64, withReplyIdentity(t, ticketIDB64, ReserveParams{
		Key: k, MaxPrice: maxPrice, InputRate: 2, OutputRate: 5, Model: "gpt-test",
	})); err != nil {
		t.Fatal(err)
	}

	// Any well-shaped 52-char base32 txid; the pool doesn't have it.
	var fakeTxID [32]byte
	_, _ = rand.Read(fakeTxID[:])
	appCallTxID := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(fakeTxID[:])

	body := []byte(`{"model":"gpt-test"}`)
	env, _ := wrapWithTicket(t, srv, body, appCallTxID, ticketIDB64, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402 body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "payment_verification_failed") {
		t.Errorf("expected payment_verification_failed in body: %s", w.Body.String())
	}
}

// buildOpenGroup hand-assembles a 2-tx open group matching the
// consensus-verified-operator shape (SPEC.md "Operator authentication"):
//
//	gtxn[0]: usdcPayment (sender=payer, fee=0, amount=maxPrice)
//	gtxn[1]: open() AppCall (sender=opSigning, fee=2000)
//
// There is no feePayment leg — the ticket-box MBR is drawn from the payer's
// prepaid pool at open(). Mirrors what proto/escrow.Client.ComposeOpenGroup
// emits but stays in the test package so admission tests don't depend on ATC.
func buildOpenGroup(
	t *testing.T,
	payer, opSigning, appAddr types.Address,
	appID, operatorID, nodeID, usdcAssetID uint64,
	ticketIDRaw []byte,
	maxPrice uint64,
) []types.SignedTxn {
	t.Helper()

	sp := types.SuggestedParams{
		FirstRoundValid: 1,
		LastRoundValid:  100,
		Fee:             1000,
		FlatFee:         true,
		GenesisID:       "dev-v1",
	}
	var gh types.Digest
	copy(gh[:], []byte("dev-v1-genesis-hash-32bytes!!!!"))
	sp.GenesisHash = gh[:]

	// gtxn[0]: usdcPayment (payer-signed, fee=0).
	axfer := types.Transaction{
		Type: types.AssetTransferTx,
		Header: types.Header{
			Sender:      payer,
			Fee:         0,
			FirstValid:  sp.FirstRoundValid,
			LastValid:   sp.LastRoundValid,
			GenesisID:   sp.GenesisID,
			GenesisHash: gh,
		},
		AssetTransferTxnFields: types.AssetTransferTxnFields{
			XferAsset:     types.AssetIndex(usdcAssetID),
			AssetAmount:   maxPrice,
			AssetReceiver: appAddr,
		},
	}

	openSelector, err := escrow.MethodSelector("open")
	if err != nil {
		t.Fatal(err)
	}

	// ABI encoding conventions (matches proto/escrow/verify.go's checks):
	//   byte[]: uint16_BE(len) || raw
	//   uint64: 8 bytes big-endian
	//   address: raw 32 bytes (no length prefix)
	ticketIDArg := make([]byte, 2+len(ticketIDRaw))
	binary.BigEndian.PutUint16(ticketIDArg[:2], uint16(len(ticketIDRaw)))
	copy(ticketIDArg[2:], ticketIDRaw)
	var operatorIDArg [8]byte
	binary.BigEndian.PutUint64(operatorIDArg[:], operatorID)
	var nodeIDArg [8]byte
	binary.BigEndian.PutUint64(nodeIDArg[:], nodeID)
	var maxPriceArg [8]byte
	binary.BigEndian.PutUint64(maxPriceArg[:], maxPrice)
	var expiresAtArg [8]byte
	binary.BigEndian.PutUint64(expiresAtArg[:], uint64(2_000_000_000))
	var graceArg [8]byte
	binary.BigEndian.PutUint64(graceArg[:], 0)

	app := types.Transaction{
		Type: types.ApplicationCallTx,
		Header: types.Header{
			Sender:      opSigning,
			Fee:         3000,
			FirstValid:  sp.FirstRoundValid,
			LastValid:   sp.LastRoundValid,
			GenesisID:   sp.GenesisID,
			GenesisHash: gh,
		},
		ApplicationFields: types.ApplicationFields{
			ApplicationCallTxnFields: types.ApplicationCallTxnFields{
				ApplicationID: types.AppIndex(appID),
				OnCompletion:  types.NoOpOC,
				ApplicationArgs: [][]byte{
					openSelector,
					ticketIDArg,
					operatorIDArg[:],
					nodeIDArg[:],
					payer[:], // ABI address: raw 32 bytes
					maxPriceArg[:],
					expiresAtArg[:],
					graceArg[:],
				},
			},
		},
	}

	gid, err := crypto.ComputeGroupID([]types.Transaction{axfer, app})
	if err != nil {
		t.Fatal(err)
	}
	axfer.Group = gid
	app.Group = gid

	return []types.SignedTxn{{Txn: axfer}, {Txn: app}}
}
