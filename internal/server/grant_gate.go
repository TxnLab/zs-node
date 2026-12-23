/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"golang.org/x/sync/singleflight"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// payingGrant is the spending grant a ticket is paid from (SPEC.md § 3a
// "Spending grants"), by the name its rail gives it: the id on Algorand, the
// account on Solana. Zero is a ticket the payer's own money pays for.
type payingGrant struct {
	id      uint64
	account solana.PublicKey
}

func (g payingGrant) none() bool { return g == payingGrant{} }

// parseGrant reads a reserve's grant_id. "" names none.
func (s *Server) parseGrant(id string) (payingGrant, error) {
	if id == "" {
		return payingGrant{}, nil
	}
	if s.solana == nil {
		n, err := escrow.ParseGrantID(id)
		return payingGrant{id: n}, err
	}
	account, err := solana.ParsePublicKey(id)
	if err == nil && account.IsZero() {
		err = errors.New("the default key is no grant")
	}
	return payingGrant{account: account}, err
}

// grantReader reads a grant and an agent's key on it as grant.Check takes
// them; a nil one isn't on chain.
type grantReader func(ctx context.Context, g payingGrant, agent string) (*grant.Grant, *grant.Key, error)

func algorandGrants(esc *escrow.Client) grantReader {
	return func(ctx context.Context, g payingGrant, agent string) (*grant.Grant, *grant.Key, error) {
		return esc.ReadGrant(ctx, g.id, agent)
	}
}

// solanaGrants needs no probe for a program without grants: no account of that
// program's is one, so every grant reads as not found.
func solanaGrants(c rpc.Client, d zsescrow.Deployment) grantReader {
	return func(ctx context.Context, g payingGrant, agent string) (*grant.Grant, *grant.Key, error) {
		key, err := solana.ParsePublicKey(agent)
		if err != nil {
			return nil, nil, err
		}
		return rpc.ReadGrant(ctx, c, d, g.account, key, rpc.Confirmed)
	}
}

const (
	// grantTTL is how long a reading that lets a ticket through is used, as
	// long as payers use theirs. The contract catches what changed since.
	grantTTL = 30 * time.Second
	// grantRefusalTTL is how old a reading may be and still refuse. A ticket
	// that ends gives its place and its money back within seconds, so an older
	// one is read again before it turns the agent away.
	grantRefusalTTL = 2 * time.Second
	// A grant costs two box reads on Algorand and five requests on Solana, so
	// this budget admits fewer than the opt-in one, for about the same load.
	// It is apart from that one so a flood naming grants can't use up the
	// reads that a wallet payer's first reserve needs.
	grantReadsPerSec      = 20
	grantReadBurst        = 40
	grantReadsMaxInFlight = 16
	// grantMaxReadings bounds each of the gate's two generations.
	grantMaxReadings = 50_000
)

// grantGate says whether a grant would pay for a ticket, so the node refuses
// the reserve with the reason rather than sign an open that reverts. It holds
// payerFundsGate's invariant: no read per request, and a budget that fails
// closed when a flood of new agents or grants outruns it.
//
// The contract has the final say. Readings are of confirmed state, reserves in
// flight at once all see the same one, and an agent's other nodes and the
// grant's other agents aren't counted until the next read, so an open can
// still revert on a limit this gate let through.
type grantGate struct {
	read   grantReader
	now    func() time.Time
	budget *coldMissBudget
	sf     singleflight.Group

	mu sync.Mutex
	// Readings are kept by generation: every grantTTL, or once full, recent
	// becomes aging and the old aging is dropped whole. That bounds memory
	// with no per-entry bookkeeping, and an entry dropped early is only read
	// again.
	recent, aging map[string]*grantReading
	turned        time.Time
}

// grantReading is a grant and a key as last read, less what this node has
// opened from them since. Its fields are the gate's, under mu.
type grantReading struct {
	grant *grant.Grant
	key   *grant.Key
	at    time.Time
}

func newGrantGate(read grantReader, now func() time.Time) *grantGate {
	if now == nil {
		now = time.Now
	}
	return &grantGate{
		read:   read,
		now:    now,
		budget: newColdMissBudget(grantReadsPerSec, grantReadBurst, grantReadsMaxInFlight, now),
		recent: map[string]*grantReading{},
		turned: now(),
	}
}

// grantUse keys a reading by the grant and the agent spending from it.
func grantUse(g payingGrant, agent string) string {
	return strconv.FormatUint(g.id, 10) + "\x00" + string(g.account[:]) + "\x00" + agent
}

// grantJudge is grant.Check for one ticket, or grant.CheckStanding.
type grantJudge func(g *grant.Grant, k *grant.Key, now uint64) grant.Reason

// Check returns judge's verdict on the grant and agent's key on it, reading
// them when no reading is recent enough for the verdict. It returns
// ErrColdMissBudget when the budget is spent, and a failed read's error as it
// is.
func (g *grantGate) Check(ctx context.Context, from payingGrant, agent string, judge grantJudge) (grant.Reason, error) {
	use := grantUse(from, agent)
	if r := g.lookup(use); r != nil {
		reason, age := g.verdict(r, judge)
		if reason == grant.Allowed || age < grantRefusalTTL {
			return reason, nil
		}
	}
	v, err, _ := g.sf.Do(use, func() (any, error) {
		release, ok := g.budget.acquire()
		if !ok {
			return nil, ErrColdMissBudget
		}
		defer release()
		// Detached from the caller, whose leaving would fail the others
		// waiting on this read.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fundsChainReadTimeout)
		defer cancel()
		r := &grantReading{at: g.now()}
		var err error
		if r.grant, r.key, err = g.read(rctx, from, agent); err != nil {
			return nil, err
		}
		g.store(use, r)
		return r, nil
	})
	if err != nil {
		return "", err
	}
	reason, _ := g.verdict(v.(*grantReading), judge)
	return reason, nil
}

// Opened counts a ticket the node has offered against the reading it was
// judged on, so an agent's next reserve doesn't pass on a limit this one
// reached. One the agent never opens counts until the next read, which the
// first refusal it causes brings forward.
func (g *grantGate) Opened(from payingGrant, agent string, maxPrice uint64) {
	r := g.lookup(grantUse(from, agent))
	if r == nil || r.grant == nil || r.key == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	grant.Count(r.grant, r.key, maxPrice, uint64(g.now().Unix()))
}

func (g *grantGate) verdict(r *grantReading, judge grantJudge) (reason grant.Reason, age time.Duration) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	return judge(r.grant, r.key, uint64(now.Unix())), now.Sub(r.at)
}

// lookup returns the reading of use, or nil for none within grantTTL.
func (g *grantGate) lookup(use string) *grantReading {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.recent[use]
	if r == nil {
		r = g.aging[use]
	}
	if r == nil || g.now().Sub(r.at) >= grantTTL {
		return nil
	}
	return r
}

func (g *grantGate) store(use string, r *grantReading) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := g.now(); len(g.recent) >= grantMaxReadings || now.Sub(g.turned) >= grantTTL {
		g.aging, g.recent, g.turned = g.recent, map[string]*grantReading{}, now
	}
	g.recent[use] = r
}

// grantClockSlack is added to a ticket's lifetime when it is judged against the
// 24 hours a grant allows. The contract counts them from the last block's time,
// which is behind the node's clock, so a ticket that just fits here would
// revert there.
const grantClockSlack = 30 * time.Second

// refuseGrant answers a reserve that from won't pay for, or that can't be
// checked, and reports whether it did. It runs before a slot is held, in place
// of the checks of the payer's own money.
func (s *Server) refuseGrant(w http.ResponseWriter, r *http.Request, req *ticket.ReserveRequest, from payingGrant, maxPrice uint64, free bool, strike func(record func(string))) bool {
	judge := grant.CheckStanding // a free Solana turn opens nothing to pay for
	if !free {
		// The lifetime the ticket store will give the ticket, and the grace
		// the contract fills in for the 0 the open passes.
		lifetime := max(s.cfg.Zs.ExpiresAfterFor(req.Model), s.cfg.Zs.TicketTTL)
		t := grant.Ticket{
			OperatorID:   s.cfg.Zs.OperatorID,
			MaxPrice:     maxPrice,
			ExpiresAt:    uint64(time.Now().Add(lifetime + grantClockSlack).Unix()),
			GraceSeconds: s.settlementGrace(),
		}
		judge = func(g *grant.Grant, k *grant.Key, now uint64) grant.Reason { return grant.Check(g, k, t, now) }
	}
	reason, err := s.grants.Check(r.Context(), from, req.PayerAddr, judge)
	switch {
	case err != nil:
		if errors.Is(err, ErrColdMissBudget) {
			s.cm.RecordGrantRefused("cold_miss_budget")
		} else {
			s.cm.RecordGrantRefused("chain_error")
			s.log.Warn("reserve: spending grant read failed", slog.String("cause", grantReadFailure(err)))
		}
		w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "grant_unavailable",
			"the spending grant can't be read right now; retry shortly")
		return true
	case reason == grant.Allowed:
		return false
	}
	s.cm.RecordGrantRefused(string(reason))
	// An agent with no key on the grant it names is the unknown payer the
	// opt-in gate strikes, for the same reason.
	if (reason == grant.ReasonGrantNotFound || reason == grant.ReasonKeyNotFound) && s.penaltyBox != nil {
		strike(s.penaltyBox.RecordNotOptedIn)
	}
	writeOpenAIError(w, http.StatusForbidden, "invalid_request_error", string(reason),
		"the grant won't pay for this: "+reason.Text())
	return true
}

// grantReadFailure names what failed a grant read, for the log. The error's own
// text can't go there at any depth: it names the grant and the agent, neither
// of which the node logs, and so can the server's answer it quotes.
func grantReadFailure(err error) string {
	if e, ok := errors.AsType[*rpc.HTTPError](err); ok {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	if e, ok := errors.AsType[*rpc.Error](err); ok {
		return fmt.Sprintf("RPC error %d", e.Code)
	}
	if e, ok := errors.AsType[common.HTTPError](err); ok {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if _, ok := errors.AsType[common.InvalidToken](err); ok {
		return "HTTP 401"
	}
	if _, ok := errors.AsType[common.InternalError](err); ok {
		return "HTTP 500"
	}
	netErr, ok := errors.AsType[net.Error](err)
	switch {
	case errors.Is(err, context.DeadlineExceeded), ok && netErr.Timeout():
		return "timeout"
	case ok:
		return "unreachable"
	}
	return "unexpected answer"
}

// settlementGrace is the grace the escrow gives a ticket whose open names none.
func (s *Server) settlementGrace() uint64 {
	if s.solana != nil {
		return uint64(s.solana.rail.Config.DefaultGrace)
	}
	return s.escrow.SettlementGraceDefault
}
