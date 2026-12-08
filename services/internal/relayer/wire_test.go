package relayer

import (
	"context"
	"testing"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc/rpctest"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

func TestNullifierEventsAreAskedForOnTheWire(t *testing.T) {
	wire := rpctest.NewWire(t, 1_500)
	r := &Relayer{rpc: rpc.Dial(wire.URL), cfg: Config{Vault: vaulttest.Vault}}
	if err := r.FollowNullifiers(context.Background()); err != nil {
		t.Fatal(err)
	}
	wire.Matches(t, "testdata/get_events_nullifiers.json")
}
