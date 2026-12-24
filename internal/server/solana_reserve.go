/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/oracle"
)

// SolanaRail is the escrow a node on the Solana rail settles on, as main.go
// loaded it at boot.
type SolanaRail struct {
	RPC rpc.Client
	// PubSubURL is RPC's websocket, where the node watches its transactions
	// land; empty polls each one's status instead.
	PubSubURL string
	Program   solana.PublicKey
	// Config is the program's Config as read at boot, and required. Its mint
	// is the one the offer's transfer names, which open checks; its fee_bps
	// grosses up max_price.
	Config *zsescrow.Config
	// Signing is the node's signing key, the offer's fee payer. Keys holds
	// it.
	Signing solana.PublicKey
	Keys    SolanaKeys
	// SOLUSD prices the lamport component of the minimum charge. It is not
	// Options.Oracle, which reads ALGO/USD: a lamport budget priced at ALGO's
	// price would come out hundreds of times too low. Nil leaves the
	// component off, as a stale reading does.
	SOLUSD oracle.Client
	// Strict holds a paid request's work until its open reaches
	// Commitment (chain.open_policy strict); otherwise the work starts on the
	// RPC's preflight acceptance and the open watchdog stops it if the open
	// fails. Commitment empty is finalized.
	Strict     bool
	Commitment rpc.Commitment
	// FreeDailyTokens and FreeMaxInFlight ration the node's free turns,
	// which open nothing: the tokens its free receipts may count per UTC
	// day, and the free turns running at once (<=0 uncapped). Config
	// resolves both from chain.free_*, never to a zero budget: a node offers
	// no free tier by serving no free model.
	FreeDailyTokens uint64
	FreeMaxInFlight int
	// FreeCreditIssuers are the free-credit issuers the node trusts, and
	// FreeUncreditedShare the part of the free budget and of the free turns
	// in flight that turns carrying no credit may use while it trusts one.
	// A share of zero is one: nothing is held back.
	FreeCreditIssuers   []ed25519.PublicKey
	FreeUncreditedShare float64
}

// SolanaKeys signs as the node's signing address: tickets through
// SignBytes, the open offer through SignTransactionMessage.
// *keystore.SolanaKeys satisfies it.
type SolanaKeys interface {
	ticket.BytesSigner
	solana.TransactionSigner
}

// The open offer's compute budget is the program's own offers': the signer
// floor payers route on (selection.MinSignerSpendableLamports) is one open's
// fees at this price.
const (
	openComputeUnitLimit = 60_000
	openComputeUnitPrice = 1_000 // micro-lamports per unit
)

// blockhashMaxAge bounds how old a cached blockhash an offer may carry. A
// blockhash lasts 150 blocks, about a minute, and the open has to land
// within that: the payer hands it back inside the ticket's admission window
// and the node sends it then. Each second of cache age is a second less for
// that, and a stale blockhash costs the payer a failed open. validateChain
// bounds zs.ticket_ttl against the rest.
const blockhashMaxAge = 15 * time.Second

// blockhashReadTimeout bounds one blockhash read, the RPC client's retries
// included. The read runs detached from the reserve that started it, so a
// caller that gives up doesn't fail the others waiting on the same read.
const blockhashReadTimeout = 5 * time.Second

// solanaReserve is reserve's view of the Solana rail.
type solanaReserve struct {
	rail      SolanaRail
	d         zsescrow.Deployment
	blockhash *blockhashCache
	// accounts caches the payer token-account check as the funds gate
	// caches Algorand's opt-in, under the same TTLs and cold-miss budget.
	accounts *payerFundsGate
	// pubsub is the socket the watches share; nil polls.
	pubsub *pubsubWatch

	// ctx parents every open's watch, which outlives its request; close
	// ends them all.
	ctx    context.Context
	cancel context.CancelFunc
	tracks sync.WaitGroup
}

// newSolanaReserve builds the rail's reserve side and, when the rail names a
// websocket, starts the socket its watches share. log may be nil.
func newSolanaReserve(rail SolanaRail, log *slog.Logger) *solanaReserve {
	d := zsescrow.Deployment{Program: rail.Program, Mint: rail.Config.USDCMint}
	ctx, cancel := context.WithCancel(context.Background())
	s := &solanaReserve{
		rail:      rail,
		d:         d,
		blockhash: &blockhashCache{rpc: rail.RPC, maxAge: blockhashMaxAge, timeout: blockhashReadTimeout, now: time.Now},
		accounts:  newPayerFundsGate(tokenAccountChecker{rail.RPC, d}, nil),
		ctx:       ctx,
		cancel:    cancel,
	}
	if rail.PubSubURL != "" {
		if log == nil {
			log = slog.New(slog.DiscardHandler)
		}
		s.pubsub = newPubsubWatch(rail.PubSubURL, log)
		s.tracks.Go(func() { s.pubsub.run(ctx) })
	}
	return s
}

// solUSD is the fresh SOL/USD reading, or 0 without one.
func (s *solanaReserve) solUSD(ctx context.Context) float64 {
	if s.rail.SOLUSD == nil {
		return 0
	}
	price, _, err := s.rail.SOLUSD.Price(ctx)
	if err != nil {
		return 0
	}
	return price
}

// solanaOffer is the open offer the node signed for a ticket, as the ticket
// keeps it for admission.
type solanaOffer struct {
	// Message is the signed message. The payer's open must carry exactly
	// it, so the payer adds its signature and nothing else.
	Message []byte
	// LastValid is the blockhash's lastValidBlockHeight: once the cluster
	// passes it, an open that has no status never will.
	LastValid uint64
}

// The open offer's instructions, by position, as the cluster names the one
// that failed. An open from a grant has no transfer before it.
const (
	openTransferIndex  = 2
	openIndex          = 3
	openFromGrantIndex = 2
)

// offer composes and signs the open offer for one ticket: the payer's
// TransferChecked of maxPrice into the node's vault and the node's open, or
// with a grant the one open_from_grant that moves its USDC itself. The node's
// signing key is the fee payer, and the payer's slot is empty. It is
// the transaction zsescrow.VerifyOpenOffer checks before the payer signs.
// It returns the offer's wire form and what the ticket keeps of it.
func (s *solanaReserve) offer(ctx context.Context, bh rpc.Blockhash, operatorID, nodeID uint64, ticketID [16]byte, payer, grant solana.PublicKey, maxPrice uint64, expiresAt int64) (string, solanaOffer, error) {
	d, signer := s.d, s.rail.Signing
	args := zsescrow.OpenArgs{TicketID: ticketID, Payer: payer, MaxPrice: maxPrice, ExpiresAt: expiresAt}
	ixs := []solana.Instruction{
		solana.SetComputeUnitLimit(openComputeUnitLimit),
		solana.SetComputeUnitPrice(openComputeUnitPrice),
	}
	if grant.IsZero() {
		ixs = append(ixs,
			solana.TransferChecked(d.TokenAccount(payer), d.Mint, d.Vault(d.Node(operatorID, nodeID)), payer, maxPrice, s.rail.Config.USDCDecimals),
			d.Open(signer, operatorID, nodeID, args))
	} else {
		ixs = append(ixs, d.OpenFromGrant(signer, operatorID, nodeID, grant, args))
	}
	m, err := solana.Compile(signer, bh.Hash, ixs, solana.Legacy)
	if err != nil {
		return "", solanaOffer{}, err
	}
	tx := solana.NewTransaction(m)
	if err := tx.SignWith(ctx, signer, s.rail.Keys); err != nil {
		return "", solanaOffer{}, err
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		return "", solanaOffer{}, err
	}
	msg, err := tx.Message.MarshalBinary()
	if err != nil {
		return "", solanaOffer{}, err
	}
	return base64.StdEncoding.EncodeToString(raw), solanaOffer{Message: msg, LastValid: bh.LastValidBlockHeight}, nil
}

// blockhashCache holds the latest blockhash for maxAge, so a burst of
// reserves costs one RPC read, and callers arriving during a read share it.
type blockhashCache struct {
	rpc     rpc.Client
	maxAge  time.Duration
	timeout time.Duration
	now     func() time.Time

	sf singleflight.Group
	mu sync.Mutex
	bh rpc.Blockhash
	at time.Time
}

func (c *blockhashCache) get(ctx context.Context) (rpc.Blockhash, error) {
	c.mu.Lock()
	bh, at := c.bh, c.at
	c.mu.Unlock()
	if !at.IsZero() && c.now().Sub(at) < c.maxAge {
		return bh, nil
	}
	ch := c.sf.DoChan("", func() (any, error) {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
		defer cancel()
		bh, err := c.rpc.GetLatestBlockhash(rctx, rpc.Confirmed)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.bh, c.at = bh, c.now()
		c.mu.Unlock()
		return bh, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return rpc.Blockhash{}, r.Err
		}
		return r.Val.(rpc.Blockhash), nil
	case <-ctx.Done():
		return rpc.Blockhash{}, ctx.Err()
	}
}

// tokenAccountChecker answers the funds gate's question for a Solana payer:
// can its USDC account take a refund. Every ending refunds the payer what
// the node didn't earn, and a refund its account can't take goes to the
// treasury, lost to the payer. So an account that can't take one is refused
// before the node signs an offer.
type tokenAccountChecker struct {
	rpc rpc.Client
	d   zsescrow.Deployment
}

// IsPayerOptedIn mirrors the program's can_receive: a token account of the
// deployment's mint, owned by the payer, initialized and not frozen, which
// the token program owns.
func (c tokenAccountChecker) IsPayerOptedIn(ctx context.Context, payerAddr string) (bool, error) {
	payer, err := solana.ParsePublicKey(payerAddr)
	if err != nil {
		return false, err
	}
	acct, err := c.rpc.GetAccountInfo(ctx, c.d.TokenAccount(payer), rpc.Confirmed)
	if errors.Is(err, rpc.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if acct.Owner != solana.TokenProgramID {
		return false, nil
	}
	t, err := zsescrow.DecodeTokenAccount(acct.Data)
	return err == nil && t.Mint == c.d.Mint && t.Owner == payer && t.State == zsescrow.TokenInitialized, nil
}

const (
	lamportsPerSOL  = 1_000_000_000
	microUSDCPerUSD = 1_000_000
)

// computeLamportFloorMicroUSDC is the Solana rail's fee component of the
// minimum charge, ceil(lamports × solUSD / 1000), the counterpart of
// computeAlgoTxnFloorMicroUSDC: 0 when the ticket is unpaid, the component
// is off, or the oracle has no fresh reading.
func computeLamportFloorMicroUSDC(paid bool, lamports uint64, solUSD float64) (uint64, error) {
	if !paid || lamports == 0 || solUSD <= 0 {
		return 0, nil
	}
	if math.IsNaN(solUSD) || math.IsInf(solUSD, 0) {
		return 0, fmt.Errorf("sol_usd out of range: %v", solUSD)
	}
	f := math.Ceil(float64(lamports) * solUSD / (lamportsPerSOL / microUSDCPerUSD))
	if f >= float64(math.MaxUint64) {
		return 0, errors.New("min_charge lamport floor overflows uint64")
	}
	return uint64(f), nil
}

// parseSolanaTicketID reads the ticket id a Solana payer chose in the one
// spelling the ticket carries, padded standard base64 of 16 bytes.
func parseSolanaTicketID(id string) ([16]byte, error) {
	var out [16]byte
	raw, err := base64.StdEncoding.DecodeString(id)
	if err != nil || len(raw) != len(out) || base64.StdEncoding.EncodeToString(raw) != id {
		return out, errors.New("ticket_id must be 16 bytes in padded standard base64")
	}
	copy(out[:], raw)
	return out, nil
}
