package follow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	protocol "github.com/stellar/go-stellar-sdk/protocols/rpc"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/cyphras/cyphras-contracts/services/internal/rpc"
	"github.com/cyphras/cyphras-contracts/services/internal/rpc/rpctest"
)

const (
	// The StellarValueType arms of a ledger's consensus value; the Protocol 30 arms are numbered
	// after the older ones.
	valueSigned   = 1
	valueSignedMs = 3

	pubnet       = "Public Global Stellar Network ; September 2015"
	mainnetVault = "CDE6MIQAS4P3YXAH6SFFYUP5XPPVPXXAVCTO5ATEUUTJW376KUTKQK7Z"
)

// Each fixture is an object of the public ledger archive, byte for byte, which keeps its keys
// forever; Content-Length and the sha256 identify it.
var archiveFixtures = []struct {
	ledger uint32
	key    string
	sha256 string
	// valueType is how the ledger's consensus value is encoded: the Protocol 30 ledgers carry the
	// close time in milliseconds too.
	valueType int32
}{
	{65633432, "FC1705FF--65600000-65663999/FC168367--65633432.xdr.zst", "7eb3662b9b8188759367aa57b547f07e2aabaefc73ad89bd47cd2d46cddff205", valueSigned},
	{65633433, "FC1705FF--65600000-65663999/FC168366--65633433.xdr.zst", "db55a36ee7e50980b602107f8b8878ae9b7feabca50363a40f8bff187126319b", valueSignedMs},
	{65633434, "FC1705FF--65600000-65663999/FC168365--65633434.xdr.zst", "d679a11cb8df399c8bd43bc7c6d5e32fa1e136c5e8cd526f0ddb09c1aa7d2d86", valueSignedMs},
}

const archiveConfigSHA256 = "9d702724e906490cf21369eef44f821e675a4ee04855dc53b331a6ad969040df"

func checkedFile(t *testing.T, path, want string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != want {
		t.Fatalf("%s is not the archive object it was taken from", path)
	}
	return raw
}

func archiveBatch(t *testing.T, key, want string) xdr.LedgerCloseMetaBatch {
	t.Helper()
	compressed := checkedFile(t, filepath.Join("testdata", "pubnet", key), want)
	dec, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	raw, err := io.ReadAll(dec)
	if err != nil {
		t.Fatal(err)
	}
	var batch xdr.LedgerCloseMetaBatch
	if err := batch.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	return batch
}

func TestTheArchiveFixturesSitWhereTheLayoutPutsThem(t *testing.T) {
	var schema archiveSchema
	if err := json.Unmarshal(checkedFile(t, "testdata/pubnet/.config.json", archiveConfigSHA256), &schema); err != nil {
		t.Fatal(err)
	}
	for _, f := range archiveFixtures {
		if got := schema.objectKey(f.ledger); got != f.key {
			t.Fatalf("ledger %d is at %s, not %s", f.ledger, got, f.key)
		}
	}
}

func TestLedgersAcrossTheProtocol30BoundaryAreRebuiltFromTheArchive(t *testing.T) {
	for _, f := range archiveFixtures {
		checkedFile(t, filepath.Join("testdata", "pubnet", f.key), f.sha256)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir("testdata/pubnet")))
	defer srv.Close()
	a := &LedgerArchive{BaseURL: srv.URL, Passphrase: pubnet, Vault: mainnetVault, HTTP: srv.Client(), Workers: 2}
	if _, err := a.Events(context.Background(), 65633432, 65633434); err != nil {
		t.Fatal(err)
	}
}

func TestTheProtocol30LedgersHoldTheirSequenceAndCloseTime(t *testing.T) {
	next := uint32(65633432)
	for _, f := range archiveFixtures {
		batch := archiveBatch(t, f.key, f.sha256)
		if len(batch.LedgerCloseMetas) != 1 {
			t.Fatalf("%d ledgers in the batch of %d", len(batch.LedgerCloseMetas), f.ledger)
		}
		lcm := batch.LedgerCloseMetas[0]
		if lcm.LedgerSequence() != f.ledger || f.ledger != next {
			t.Fatalf("ledger %d where %d belongs", lcm.LedgerSequence(), next)
		}
		next++
		header := lcm.LedgerHeaderHistoryEntry().Header
		if int32(header.ScpValue.Ext.V) != f.valueType || header.LedgerVersion != 30 {
			t.Fatalf("ledger %d: value type %v, ledger version %d", f.ledger, header.ScpValue.Ext.V, header.LedgerVersion)
		}
		if lcm.LedgerCloseTime() != int64(header.ScpValue.CloseTime) {
			t.Fatalf("ledger %d closes at %d, its value says %d", f.ledger, lcm.LedgerCloseTime(), header.ScpValue.CloseTime)
		}
	}
}

// headerClient answers getLatestLedger with a header and nothing else.
type headerClient struct {
	*rpctest.Fake
	header string
}

func (c headerClient) GetLatestLedger(context.Context) (protocol.GetLatestLedgerResponse, error) {
	return protocol.GetLatestLedgerResponse{LedgerHeader: c.header}, nil
}

func TestTheBaseReserveOfAnArchivedHeaderIsReadInBothFormsOfTheHeader(t *testing.T) {
	for _, f := range archiveFixtures {
		lcm := archiveBatch(t, f.key, f.sha256).LedgerCloseMetas[0]
		entry := lcm.LedgerHeaderHistoryEntry()
		withHash, err := xdr.MarshalBase64(entry)
		if err != nil {
			t.Fatal(err)
		}
		bare, err := xdr.MarshalBase64(entry.Header)
		if err != nil {
			t.Fatal(err)
		}
		for _, header := range []string{withHash, bare} {
			got, err := rpc.BaseReserve(context.Background(), headerClient{rpctest.New(pubnet, f.ledger), header})
			if err != nil || got != int64(entry.Header.BaseReserve) {
				t.Fatalf("ledger %d: base reserve %d, want %d: %v", f.ledger, got, entry.Header.BaseReserve, err)
			}
		}
	}
}
