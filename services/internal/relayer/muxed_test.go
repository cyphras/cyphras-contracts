package relayer

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/cyphras/cyphras-contracts/services/internal/vault"
	"github.com/cyphras/cyphras-contracts/services/internal/vault/vaulttest"
)

// muxedContract is a W address of the asset contract with the given ID.
func muxedContract(t *testing.T, id byte) string {
	t.Helper()
	raw, err := strkey.Decode(strkey.VersionByteContract, vaulttest.Token)
	if err != nil {
		t.Fatal(err)
	}
	w, err := strkey.Encode(strkey.VersionByteMuxedContract, append(raw, 0, 0, 0, 0, 0, 0, 0, id))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// parseWith reads the fixture, replaces ext.recipient and parses the result as the handler does.
func parseWith(t *testing.T, recipient string) error {
	t.Helper()
	body := fixture(t, "unshield_muxed")
	body["ext"].(map[string]any)["recipient"] = recipient
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var sb SubmitBody
	if err := json.Unmarshal(raw, &sb); err != nil {
		t.Fatal(err)
	}
	_, err = sb.Parse()
	return err
}

func TestARequestParsedForAMuxedContractRecipientIsABadRequest(t *testing.T) {
	if err := parseWith(t, muxedContract(t, 7)); err == nil || err.Error() != CodeBadRequest {
		t.Fatalf("a W recipient parsed with %v, want %s", err, CodeBadRequest)
	}
	if err := parseWith(t, vaulttest.Token); err != nil {
		t.Fatalf("a C recipient is a bad request: %v", err)
	}
}

func TestARelayToAMuxedContractRecipientIsRefusedBeforeAnythingElse(t *testing.T) {
	h := newHarness(t, vault.Status{})
	body := fixture(t, "unshield_muxed")
	body["ext"].(map[string]any)["recipient"] = muxedContract(t, 7)
	code, out := h.post(body)
	if code != http.StatusBadRequest || out["error"] != CodeBadRequest {
		t.Fatalf("a relay to a W recipient: %d %v", code, out)
	}
	if len(h.screen.asked) != 0 || h.fake.CallCount("simulateTransaction") != 0 {
		t.Fatal("a refused relay reached screening or simulation")
	}
}
