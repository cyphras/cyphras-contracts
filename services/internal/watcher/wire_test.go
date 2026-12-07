package watcher

import (
	"context"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/cyphras/cyphras-contracts/services/internal/chainstate"
	"github.com/cyphras/cyphras-contracts/services/internal/follow"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc/rpctest"
	"github.com/cyphras/cyphras-contracts/services/internal/vault"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

func wireWatcher(wire *rpctest.Wire) *Watcher {
	return &Watcher{
		rpc: rpc.Dial(wire.URL),
		cfg: Config{
			Vault: vaulttest.Vault, Lumens: strkey.MustEncode(strkey.VersionByteContract, make([]byte, 32)),
			HotAccounts: []HotAccount{
				{Name: "channel-1", Address: vaulttest.Depositor},
				{Name: "channel-2", Address: vaulttest.Relayer},
				{Name: "channel-3", Address: hotAccount},
			},
		},
		inst: &vault.Instance{Config: vault.Config{Token: vaulttest.Token}},
	}
}

func TestTransferEventsAreAskedForOnTheWire(t *testing.T) {
	wire := rpctest.NewWire(t, 1_500)
	w := wireWatcher(wire)
	if err := w.checkTransfers(context.Background(), follow.Batch{From: 100, To: 120}, chainstate.Delta{}); err != nil {
		t.Fatal(err)
	}
	wire.Matches(t, "testdata/get_events_transfers.json")
}

func TestHotAccountEventsAreAskedForOnTheWire(t *testing.T) {
	wire := rpctest.NewWire(t, 1_500)
	w := wireWatcher(wire)
	if err := w.checkHotTransfers(context.Background(), follow.Batch{From: 100, To: 120}); err != nil {
		t.Fatal(err)
	}
	wire.Matches(t, "testdata/get_events_hot.json")
}
