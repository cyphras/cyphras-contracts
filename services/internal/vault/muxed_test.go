package vault

import (
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// muxedContractVal builds the ScVal of a muxed contract address from its XDR types, as the host
// writes it, since the chain has no sample to copy.
func muxedContractVal(contract xdr.ContractId, id uint64) xdr.ScVal {
	a := xdr.ScAddress{
		Type:          xdr.ScAddressTypeScAddressTypeMuxedContract,
		MuxedContract: &xdr.MuxedContract{Id: xdr.Uint64(id), ContractId: contract},
	}
	return xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &a}
}

func TestAMuxedContractAddressIsDecodedAndKeptWhole(t *testing.T) {
	raw, err := strkey.Decode(strkey.VersionByteContract, "CBYJTWEOBJL52FA7J7JNDVM65TW64PXO2EIQBF5YVEE3OROZSBVMP2N5")
	if err != nil {
		t.Fatal(err)
	}
	var contract xdr.ContractId
	copy(contract[:], raw)
	val := muxedContractVal(contract, 0x0102030405060708)

	got, err := addressOf(val)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != 'W' {
		t.Fatalf("decoded as %q", got)
	}
	back, err := Address(got)
	if err != nil || !back.Equals(val) {
		t.Fatalf("%s does not encode back to the value it came from: %v", got, err)
	}
	base, err := AccountOf(got)
	if err != nil || base != "CBYJTWEOBJL52FA7J7JNDVM65TW64PXO2EIQBF5YVEE3OROZSBVMP2N5" {
		t.Fatalf("base of %s is %q: %v", got, base, err)
	}
	for _, bad := range []string{"W", "WAAAA", "G" + got[1:]} {
		if _, err := ScAddress(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
