package follow

import (
	"context"
	"testing"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc/rpctest"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

func TestVaultEventsAreAskedForOnTheWire(t *testing.T) {
	wire := rpctest.NewWire(t, 1_500)
	src := RPCSource{Client: rpc.Dial(wire.URL), Contract: vaulttest.Vault, PageLimit: 50}
	if _, err := src.Events(context.Background(), 100, 120); err != nil {
		t.Fatal(err)
	}
	wire.Matches(t, "testdata/get_events_vault.json")
}
