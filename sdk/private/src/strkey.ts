import { base32nopad } from "@scure/base";
import { StrKey } from "@stellar/stellar-sdk/base";

// A muxed contract address, W...: the version byte 22 << 3, the contract ID, the mux ID as a
// big-endian u64, and a CRC16-XModem checksum, little-endian, in unpadded base32. The Stellar
// library's StrKey has no encoder for it in the release line the SDK runs on.
const MUXED_CONTRACT = 22 << 3;
const PAYLOAD = 1 + 32 + 8;
const LENGTH = 69;

function crc16(bytes: Uint8Array): number {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : crc << 1;
  }
  return crc & 0xffff;
}

export function encodeMuxedContract(contractId: Uint8Array, id: bigint): string {
  const raw = new Uint8Array(PAYLOAD + 2);
  raw[0] = MUXED_CONTRACT;
  raw.set(contractId, 1);
  new DataView(raw.buffer).setBigUint64(33, id, false);
  const crc = crc16(raw.subarray(0, PAYLOAD));
  raw[PAYLOAD] = crc & 0xff;
  raw[PAYLOAD + 1] = crc >> 8;
  return base32nopad.encode(raw);
}

/** The contract, as a C... strkey, and the mux ID of a muxed contract address; undefined for any other string. */
export function decodeMuxedContract(
  address: string,
): { readonly contract: string; readonly id: bigint } | undefined {
  if (address.length !== LENGTH || address[0] !== "W") return undefined;
  let raw: Uint8Array;
  try {
    raw = base32nopad.decode(address);
  } catch {
    return undefined;
  }
  const crc = crc16(raw.subarray(0, PAYLOAD));
  if (
    raw.length !== PAYLOAD + 2 ||
    raw[0] !== MUXED_CONTRACT ||
    raw[PAYLOAD] !== (crc & 0xff) ||
    raw[PAYLOAD + 1] !== crc >> 8
  ) {
    return undefined;
  }
  const contractId = raw.slice(1, 33);
  return {
    contract: StrKey.encodeContract(contractId as Parameters<typeof StrKey.encodeContract>[0]),
    id: new DataView(raw.buffer, raw.byteOffset).getBigUint64(33, false),
  };
}

export const isMuxedContractId = (address: string): boolean =>
  decodeMuxedContract(address) !== undefined;
