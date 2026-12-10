import { StrKey, hash, xdr } from "@stellar/stellar-sdk/base";
import { bytesToHex } from "../../src/bytes.ts";
import {
  type ExtData,
  extDataFromJson,
  extDataHash,
  extDataToJson,
  extDataXdr,
} from "../../src/extdata.ts";
import { decodeMuxedContract, encodeMuxedContract } from "../../src/strkey.ts";
import { decodeVaultEvent } from "../../src/vault/events.ts";
import { addressOf } from "../../src/vault/scval.ts";

export interface ProbeInput {
  readonly vault: string;
  readonly events: readonly { topic: readonly string[]; value: string }[];
  readonly muxed: { contract: string; id: string; scAddressXdr: string };
}

const filler = (seed: number): Uint8Array =>
  Uint8Array.from({ length: 181 }, (_, i) => (i * 31 + seed) & 255);
const plain = (value: unknown): string =>
  JSON.stringify(value, (_, v: unknown) =>
    typeof v === "bigint" ? `${v}n` : v instanceof Uint8Array ? bytesToHex(v) : v,
  );

// Returns JSON so the result crosses a vm realm boundary unchanged.
export function probe(input: ProbeInput): string {
  const ext: ExtData = {
    vault: input.vault,
    networkId: new Uint8Array(hash("Test SDF Network ; September 2015")),
    deadline: 6_200_000,
    extAmount: -20_000_000n,
    fee: 1_100_000n,
    recipient: "GASESTUM5MWHUE6OESJD42VG23DBJQ65KTJL6C747P75APZV5YEYCAUK",
    relayer: "GADSGBX5QLRTGUBAMQYNMZPSAZWYF5LR32XPEYDLOV3ZOJCD4GSNOVIJ",
    encryptedOutput0: filler(1),
    encryptedOutput1: filler(2),
  };
  const w = xdr.ScVal.scvAddress(xdr.ScAddress.fromXDR(input.muxed.scAddressXdr, "base64"));
  const recipient = addressOf(w, "recipient");
  return plain({
    hasBuffer: typeof (globalThis as { Buffer?: unknown }).Buffer,
    extDataXdr: extDataXdr(ext),
    extDataHash: extDataHash(ext),
    fromJsonHash: extDataHash(extDataFromJson(extDataToJson(ext))),
    events: input.events.map((e) =>
      decodeVaultEvent({
        topic: e.topic.map((t) => xdr.ScVal.fromXDR(t, "base64")),
        value: xdr.ScVal.fromXDR(e.value, "base64"),
      }),
    ),
    recipient,
    decoded: decodeMuxedContract(recipient),
    encoded: encodeMuxedContract(
      StrKey.decodeContract(input.muxed.contract),
      BigInt(input.muxed.id),
    ),
  });
}
