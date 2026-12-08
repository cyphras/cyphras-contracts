// Package follow ingests the vault's events ledger by ledger, from RPC for the recent window and
// from archives for anything older, and hands each window to a sink in chain order.
package follow

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	protocol "github.com/stellar/go-stellar-sdk/protocols/rpc"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/vault"
)

// Source returns the vault's raw events of the ledgers [from, to] in chain order.
type Source interface {
	Events(ctx context.Context, from, to uint32) ([]vault.RawEvent, error)
}

var (
	// ErrRetention reports ledgers older than the source keeps.
	ErrRetention = errors.New("follow: ledgers older than the source keeps")
	// ErrStalled reports a source that stopped short of the requested range.
	ErrStalled = errors.New("follow: source stopped before the end of the range")
	// ErrRange reports a range whose first ledger comes after its last, or an RPC whose oldest
	// ledger comes after its latest.
	ErrRange = errors.New("follow: a ledger range that ends before it starts")
	// ErrAhead reports a start ledger the RPC node that answered has not closed yet. Behind a load
	// balancer, getHealth can come from a node a ledger ahead of the one that serves getEvents, so
	// this only means waiting for the next ledger.
	ErrAhead = errors.New("follow: ledger not closed yet on the node that answered")
)

// nodeRange reads the range stellar-rpc names when it refuses a start ledger.
var nodeRange = regexp.MustCompile(`startLedger must be within the ledger range: (\d+) - (\d+)`)

// aheadOfNode reports whether err refuses from because it is past the answering node's latest
// ledger, as opposed to before its oldest.
func aheadOfNode(err error, from uint32) bool {
	m := nodeRange.FindStringSubmatch(err.Error())
	if m == nil {
		return false
	}
	latest, perr := strconv.ParseUint(m[2], 10, 32)
	return perr == nil && uint64(from) > latest
}

// Segment is the topic filter segment that matches exactly v.
func Segment(v xdr.ScVal) (protocol.SegmentFilter, error) {
	raw, err := v.MarshalBinary()
	if err != nil {
		return protocol.SegmentFilter{}, err
	}
	return protocol.SegmentFilter{ScVal: raw}, nil
}

// RPCSource reads getEvents, following the cursor inside each range, so a full page only means
// there is another page.
type RPCSource struct {
	Client rpc.Client
	// Contract is the contract whose events are read, the vault unless Topics narrows the read to
	// another contract's events about it.
	Contract string
	// Topics, when set, keeps only events that match one of the topic filters.
	Topics []protocol.TopicFilter
	// PageLimit is the number of events per request.
	PageLimit uint
}

// Events implements Source.
func (s RPCSource) Events(ctx context.Context, from, to uint32) ([]vault.RawEvent, error) {
	if from > to {
		return nil, fmt.Errorf("%w: ledgers %d to %d", ErrRange, from, to)
	}
	limit := s.PageLimit
	if limit == 0 {
		limit = 1000
	}
	filter := []protocol.EventFilter{{
		EventType:   protocol.EventTypeSet{protocol.EventTypeContract: nil},
		ContractIDs: []string{s.Contract},
		Topics:      s.Topics,
	}}
	req := protocol.GetEventsRequest{
		StartLedger: from, EndLedger: to + 1, Filters: filter,
		Pagination: &protocol.PaginationOptions{Limit: limit},
	}
	var out []vault.RawEvent
	progress := protocol.Cursor{Ledger: from}
	for {
		resp, err := s.Client.GetEvents(ctx, req)
		if err != nil {
			if aheadOfNode(err, from) {
				return nil, fmt.Errorf("%w: ledger %d", ErrAhead, from)
			}
			// An RPC refuses a start ledger it no longer keeps with an error worded its own way, so
			// its health tells that apart from a failure.
			if h, herr := s.Client.GetHealth(ctx); herr == nil && from < h.OldestLedger {
				return nil, fmt.Errorf("%w: ledger %d, oldest %d", ErrRetention, from, h.OldestLedger)
			}
			return nil, err
		}
		if resp.OldestLedger > from {
			return nil, fmt.Errorf("%w: ledger %d, oldest %d", ErrRetention, from, resp.OldestLedger)
		}
		for _, e := range resp.Events {
			c, err := protocol.ParseCursor(e.ID)
			if err != nil {
				return nil, fmt.Errorf("event id %q: %w", e.ID, err)
			}
			if c.Ledger > to {
				return out, nil
			}
			raw, err := toRaw(e, c)
			if err != nil {
				return nil, err
			}
			if raw.Contract != s.Contract {
				return nil, fmt.Errorf("%w: event of contract %s", vault.ErrMalformed, raw.Contract)
			}
			out = append(out, raw)
		}
		cursor, err := protocol.ParseCursor(resp.Cursor)
		if err != nil {
			return nil, fmt.Errorf("cursor %q: %w", resp.Cursor, err)
		}
		// The server marks the end of what it scanned with the largest cursor of that ledger. A short
		// page alone proves nothing, since a provider may cap pages below the asked limit.
		end := protocol.MaxCursor
		if cursor.Ledger > to || (cursor.Ledger == to && cursor.Tx == end.Tx && cursor.Op == end.Op && cursor.Event == end.Event) {
			return out, nil
		}
		if cursor.Cmp(progress) <= 0 {
			return nil, fmt.Errorf("%w: at ledger %d of %d", ErrStalled, cursor.Ledger, to)
		}
		progress = cursor
		req = protocol.GetEventsRequest{Filters: filter, Pagination: &protocol.PaginationOptions{Cursor: &cursor, Limit: limit}}
	}
}

func toRaw(e protocol.EventInfo, c protocol.Cursor) (vault.RawEvent, error) {
	if e.EventType != protocol.EventTypeContract {
		return vault.RawEvent{}, fmt.Errorf("%w: %s event", vault.ErrMalformed, e.EventType)
	}
	closed, err := time.Parse(time.RFC3339, e.LedgerClosedAt)
	if err != nil {
		return vault.RawEvent{}, fmt.Errorf("close time %q: %w", e.LedgerClosedAt, err)
	}
	if uint32(e.Ledger) != c.Ledger {
		return vault.RawEvent{}, fmt.Errorf("%w: event id and ledger disagree", vault.ErrMalformed)
	}
	return vault.RawEvent{
		Ledger: c.Ledger, ClosedAt: closed.Unix(), TxHash: e.TransactionHash,
		Tx: c.Tx, Op: c.Op, Index: c.Event,
		Contract: e.ContractID, Topics: e.TopicXDR, Value: e.ValueXDR,
	}, nil
}
