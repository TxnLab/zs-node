/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/transient"
)

// The refusals of a free reserve's credit that aren't freecredit.Verify's.
var (
	// errCreditSpent is a credit in the spent set: 409 free_credit_spent.
	errCreditSpent = errors.New("free credit: already spent at this node")
	// errIssuerBarred is a credit from an issuer this node caught serving
	// two day keys for one day: 400 free_credit_invalid.
	errIssuerBarred = errors.New("free credit: its issuer served this node two day keys for one day")
)

// ErrFreeCreditSpent is returned by Consume for a free ticket whose credit
// another turn spent after this one's reserve checked it.
var ErrFreeCreditSpent = errors.New("free credit already spent")

// heldCredit is a verified credit a free ticket carries until its turn is
// consumed, when it is spent. Its epoch rides along so the spent set can
// drop it once no credit for that day verifies.
type heldCredit struct {
	key   string // freecredit.Credit.SpentKey
	epoch freecredit.Epoch
}

// issuerDay is one issuer's day: the unit an issuer has one day key for.
type issuerDay struct {
	issuer string
	epoch  freecredit.Epoch
}

// freeCredits checks the free credits a Solana node's free reserves carry
// and keeps the set they were spent in, in memory: a restart forgets it, so
// a credit spent before one can be spent once more after it, still within
// the day's budget.
type freeCredits struct {
	trusted []ed25519.PublicKey
	dep     ticket.DeploymentID
	node    freecredit.Node
	log     *slog.Logger
	now     func() time.Time

	mu    sync.Mutex
	floor freecredit.Epoch // entries for an epoch below this have been dropped
	spent map[string]freecredit.Epoch
	// dayKeys is the day key each issuer's credits named, once per day. An
	// issuer has one day key per deployment and day for every payer, so a
	// second is proof it can link credits to the payers it gave them to.
	dayKeys map[issuerDay][]byte
	barred  map[issuerDay]bool
}

func newFreeCredits(trusted []ed25519.PublicKey, dep ticket.DeploymentID, node freecredit.Node, log *slog.Logger, now func() time.Time) *freeCredits {
	if now == nil {
		now = time.Now
	}
	return &freeCredits{
		trusted: slices.Clone(trusted), dep: dep, node: node, log: log, now: now,
		spent: map[string]freecredit.Epoch{}, dayKeys: map[issuerDay][]byte{}, barred: map[issuerDay]bool{},
	}
}

// advertised is the trusted issuer keys as /v1/zs/details lists them: a
// payer attaches a credit only from one of these, so a node that trusts none
// is sent none. Nil (the field omitted) for none, and on Algorand, where f
// is nil.
func (f *freeCredits) advertised() []string {
	if f == nil {
		return nil
	}
	var out []string
	for _, k := range f.trusted {
		out = append(out, base64.StdEncoding.EncodeToString(k))
	}
	return out
}

// check verifies the credit raw, as a free reserve carries it, without
// spending it: the reserve's ticket may never be used.
func (f *freeCredits) check(raw json.RawMessage) (heldCredit, error) {
	c, err := freecredit.ParseCredit(raw)
	if err != nil {
		return heldCredit{}, err
	}
	epochs := freecredit.AcceptedEpochs(f.now())
	if err := freecredit.Verify(f.trusted, f.dep, f.node, epochs, c); err != nil {
		return heldCredit{}, err
	}
	h, seen, err := f.admit(c, slices.Min(epochs))
	if seen != nil {
		// Logged once the lock is released: Consume spends under the ticket
		// store's lock, so a slow log sink here would stall every turn.
		a, b := sha256.Sum256(seen), sha256.Sum256(c.DayKey)
		f.log.Error("free credits: an issuer served two day keys for one day, so it can link its credits to the payers it gave them to; refusing its credits for the day",
			slog.String("issuer", base64.StdEncoding.EncodeToString(c.Issuer)),
			slog.Uint64("epoch", uint64(c.Epoch)),
			slog.String("day_key_sha256", hex.EncodeToString(a[:])),
			slog.String("other_day_key_sha256", hex.EncodeToString(b[:])))
	}
	return h, err
}

// admit runs the checks on c that need what the node has seen: the day key
// its issuer used before for the epoch, and the spent set. It returns the
// first day key when c's is a second, which bars the issuer for the epoch.
func (f *freeCredits) admit(c freecredit.Credit, floor freecredit.Epoch) (heldCredit, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked(floor)
	day := issuerDay{string(c.Issuer), c.Epoch}
	if f.barred[day] {
		return heldCredit{}, nil, errIssuerBarred
	}
	if seen, ok := f.dayKeys[day]; !ok {
		f.dayKeys[day] = bytes.Clone(c.DayKey)
	} else if !bytes.Equal(seen, c.DayKey) {
		f.barred[day] = true
		delete(f.dayKeys, day)
		return heldCredit{}, seen, errIssuerBarred
	}
	key := c.SpentKey()
	if _, ok := f.spent[key]; ok {
		return heldCredit{}, nil, errCreditSpent
	}
	return heldCredit{key: key, epoch: c.Epoch}, nil, nil
}

// spend is the one place a credit enters the spent set, at Consume, so two
// tickets reserved on one credit get one turn between them. It doesn't look
// at the bar: a ticket reserved before its issuer was barred lives at most
// ticket_ttl, and was checked when the key was still the only one seen.
func (f *freeCredits) spend(h heldCredit) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.spent[h.key]; ok {
		return false
	}
	f.spent[h.key] = h.epoch
	return true
}

// pruneLocked drops what is kept for epochs below floor, which no credit can
// verify for any more. Caller holds f.mu.
func (f *freeCredits) pruneLocked(floor freecredit.Epoch) {
	if floor <= f.floor {
		return
	}
	f.floor = floor
	for k, e := range f.spent {
		if e < floor {
			delete(f.spent, k)
		}
	}
	for d := range f.dayKeys {
		if d.epoch < floor {
			delete(f.dayKeys, d)
		}
	}
	for d := range f.barred {
		if d.epoch < floor {
			delete(f.barred, d)
		}
	}
}

// writeConsumeRefusal answers a sealed request whose ticket Consume refused,
// at each of the three admission sites, with the code the same refusal has
// at reserve: a credit another turn spent first is free_credit_spent, and a
// free cap that filled since the reserve is no_capacity. Anything else is
// writeTicketRefusal's.
func (s *Server) writeConsumeRefusal(w http.ResponseWriter, rc *requestContext, err error) {
	s.log.Warn("ticket consume failed", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
	switch {
	case errors.Is(err, ErrFreeCreditSpent):
		s.cm.RecordFreeCredit("spent_at_consume")
		status, code, msg := creditRefusal(errCreditSpent)
		writeOpenAIError(w, status, "invalid_request_error", code, msg)
	case errors.Is(err, ErrFreeInFlightCap):
		s.cm.RecordFreeBudget("in_flight_cap")
		w.Header().Set("Retry-After", strconv.FormatFloat(capacityRetryAfter.Seconds(), 'f', 0, 64))
		writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeNoCapacity,
			"operator is at capacity for free requests; reserve again shortly")
	default:
		writeTicketRefusal(w, err)
	}
}

// writeTicketRefusal answers a sealed request whose ticket the store refused. A
// used ticket has a code of its own because a relay can send one request twice,
// keep the first answer and pass on this one: ticket_used tells the payer that
// this is what happened, where ticket_invalid would read as the node refusing
// the request it served (proto SPEC § 10 "Signed errors").
func writeTicketRefusal(w http.ResponseWriter, err error) {
	code := "ticket_invalid"
	if errors.Is(err, ErrTicketAlreadyConsumed) {
		code = "ticket_used"
	}
	writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error", code, err.Error())
}

// creditOutcome is a refused credit's zs_free_credits_total outcome.
func creditOutcome(err error) string {
	switch {
	case errors.Is(err, errCreditSpent):
		return "spent"
	case errors.Is(err, errIssuerBarred):
		return "issuer_barred"
	}
	return "invalid"
}

// creditRefusal is the answer to a free reserve whose credit check failed.
func creditRefusal(err error) (status int, code, msg string) {
	if errors.Is(err, errCreditSpent) {
		return http.StatusConflict, freecredit.CodeFreeCreditSpent, "this free credit was already spent at this node; reserve with another, or none"
	}
	return http.StatusBadRequest, freecredit.CodeFreeCreditInvalid, fmt.Sprintf("this node does not accept the free credit (%s); reserve without it", err)
}
