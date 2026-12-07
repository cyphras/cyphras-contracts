package rpc_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	protocol "github.com/stellar/go-stellar-sdk/protocols/rpc"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc/rpctest"
)

const (
	// signedMs is the StellarValueType arm that carries a close time in milliseconds.
	signedMs = 3

	// latestLedgerFile is the result of a getLatestLedger on the mainnet RPC at ledger 65874894,
	// with its metadataXdr member removed for size; every other member is as the RPC sent it.
	latestLedgerFile   = "testdata/getLatestLedger-65874894.json"
	latestLedgerSHA256 = "b03f83863abe73ace376bfb74e1144e4b67d5ef31b8ec22f24a9809279fc58f1"
)

// latest is the mainnet's latest ledger as the RPC answered it, a Protocol 30 ledger.
type latest struct {
	*rpctest.Fake
	resp protocol.GetLatestLedgerResponse
	err  error
}

func (l latest) GetLatestLedger(context.Context) (protocol.GetLatestLedgerResponse, error) {
	return l.resp, l.err
}

func protocol30Ledger(t *testing.T) protocol.GetLatestLedgerResponse {
	t.Helper()
	raw, err := os.ReadFile(latestLedgerFile)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != latestLedgerSHA256 {
		t.Fatalf("%s is not what the RPC answered", latestLedgerFile)
	}
	var resp protocol.GetLatestLedgerResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAProtocol30HeaderIsDecoded(t *testing.T) {
	resp := protocol30Ledger(t)
	var header xdr.LedgerHeader
	if err := xdr.SafeUnmarshalBase64(resp.LedgerHeader, &header); err != nil {
		t.Fatal(err)
	}
	if header.LedgerVersion != 30 || resp.ProtocolVersion != 30 {
		t.Fatalf("ledger version %d, protocol version %d", header.LedgerVersion, resp.ProtocolVersion)
	}
	if uint32(header.LedgerSeq) != resp.Sequence || int64(header.ScpValue.CloseTime) != resp.LedgerCloseTime {
		t.Fatalf("header at ledger %d closing at %d, the RPC says %d at %d", header.LedgerSeq, header.ScpValue.CloseTime, resp.Sequence, resp.LedgerCloseTime)
	}
	if int32(header.ScpValue.Ext.V) != signedMs {
		t.Fatalf("value type %v", header.ScpValue.Ext.V)
	}
}

func TestTheBaseReserveIsReadFromAProtocol30Header(t *testing.T) {
	resp := protocol30Ledger(t)
	var header xdr.LedgerHeader
	if err := xdr.SafeUnmarshalBase64(resp.LedgerHeader, &header); err != nil {
		t.Fatal(err)
	}
	got, err := rpc.BaseReserve(context.Background(), latest{Fake: rpctest.New(passphrase, resp.Sequence), resp: resp})
	if err != nil || got != int64(header.BaseReserve) {
		t.Fatalf("base reserve %d, the header says %d: %v", got, header.BaseReserve, err)
	}
}
