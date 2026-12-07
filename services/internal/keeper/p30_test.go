package keeper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	protocol "github.com/stellar/go-stellar-sdk/protocols/rpc"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

const (
	// latestLedgerFile is the result of a getLatestLedger on the mainnet RPC at ledger 65874894,
	// with its metadataXdr member removed for size; every other member is as the RPC sent it.
	latestLedgerFile   = "../rpc/testdata/getLatestLedger-65874894.json"
	latestLedgerSHA256 = "b03f83863abe73ace376bfb74e1144e4b67d5ef31b8ec22f24a9809279fc58f1"
)

// latestLedger answers getLatestLedger with a fixed result and everything else as the harness's
// RPC does.
type latestLedger struct {
	rpc.Client
	resp protocol.GetLatestLedgerResponse
	err  error
}

func (l latestLedger) GetLatestLedger(context.Context) (protocol.GetLatestLedgerResponse, error) {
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

func TestAClaimThatCreatesAnAccountIsSentOnTheBaseReserveOfAProtocol30Header(t *testing.T) {
	h := newHarness(t)
	h.chain.Shield(vaulttest.Depositor, 50_000_000)
	h.chain.Attest(1)
	h.chain.Admit(1)
	// Exit 1 pays 2 XLM to an account that does not exist.
	h.strand(1, 20_000_000, vaulttest.Depositor)
	h.status.ExitHead, h.status.ExitTail = 2, 2
	h.sync()
	h.k.rpc = latestLedger{Client: h.fake, resp: protocol30Ledger(t)}
	if err := h.k.Claims(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := h.claims(1); n != 1 || h.has("creating_claims_wait") {
		t.Fatalf("%d claims, pages %+v", n, h.pages)
	}
}

func TestAClaimThatCreatesAnAccountWaitsWhenTheLatestLedgerCannotBeRead(t *testing.T) {
	h := newHarness(t)
	h.chain.Shield(vaulttest.Depositor, 50_000_000)
	h.chain.Attest(1)
	h.chain.Admit(1)
	h.strand(1, 20_000_000, vaulttest.Depositor)
	h.status.ExitHead, h.status.ExitTail = 2, 2
	h.sync()
	h.k.rpc = latestLedger{Client: h.fake, err: errors.New("down")}
	if err := h.k.Claims(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := h.claims(1); n != 0 || !h.has("creating_claims_wait") {
		t.Fatalf("%d claims, pages %+v", n, h.pages)
	}
}
