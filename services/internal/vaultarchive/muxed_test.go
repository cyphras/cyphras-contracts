package vaultarchive

import (
	"context"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/cyphras/cyphras-contracts/services/internal/chainstate"
	"github.com/cyphras/cyphras-contracts/services/internal/vault"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

// The chain has no muxed contract address to copy, so the recipient is built from a contract and an
// ID.
func muxedContract(t *testing.T) string {
	t.Helper()
	raw, err := strkey.Decode(strkey.VersionByteContract, vaulttest.Token)
	if err != nil {
		t.Fatal(err)
	}
	w, err := strkey.Encode(strkey.VersionByteMuxedContract, append(raw, 0, 0, 0, 0, 0, 0, 0, 42))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestAMuxedContractRecipientDoesNotStopTheReplayOrTheArchive(t *testing.T) {
	w := muxedContract(t)
	c := vaulttest.New(deploy, 1_728_000_000)
	c.Shield(vaulttest.Depositor, 10_000_000)
	c.NextLedger(5)
	c.Shield(vaulttest.Depositor, 20_000_000)
	c.NextLedger(5)
	c.Attest(2)
	c.NextLedger(5)
	c.Admit(1, 2)
	c.NextLedger(5)
	c.Transact(-1_000_000, 100_000, w)
	c.NextLedger(5)
	c.QueueExit(1, -2_000_000, 100_000, w)
	c.NextLedger(5)

	var events []vault.Event
	for _, raw := range c.Events {
		if raw.Contract != vaulttest.Vault {
			continue
		}
		e, err := vault.Decode(raw)
		if err != nil {
			t.Fatalf("%s event: %v", raw.Topics[0], err)
		}
		events = append(events, e)
	}
	txs, err := vault.ParseTxs(events)
	if err != nil {
		t.Fatal(err)
	}
	state := chainstate.New()
	delta, err := state.Apply(txs)
	if err != nil {
		t.Fatal(err)
	}
	if len(delta.Settlements) != 1 || delta.Settlements[0].Recipient != w || state.Exits[1] == nil || state.Exits[1].Recipient != w {
		t.Fatalf("the recipient was lost: %+v, exits %+v", delta.Settlements, state.Exits)
	}

	dir := t.TempDir()
	if _, err := Build(context.Background(), memSource{c.Events, WindowLedgers}, dir, head(), 0, WindowLedgers-1); err != nil {
		t.Fatal(err)
	}
}
