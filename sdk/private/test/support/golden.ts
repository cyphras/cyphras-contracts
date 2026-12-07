// The bytes the SDK's Stellar encoding gives for fixed inputs: ExtData and proof ScVals, the ledger
// keys the state code builds, and every transaction and ledger key the wallet sends to RPC in a run
// of its flows with seeded randomness. Nothing here imports the Stellar library itself, so the
// pinned bytes are the SDK's own output whichever library version it runs on.
import { mock } from "node:test";
import { sha256 } from "@noble/hashes/sha2";
import { bigIntToBytesBE, bytesToHex, concatBytes, le32, utf8 } from "../../src/bytes.ts";
import {
  type ExtData,
  type TxProof,
  extDataHash,
  extDataXdr,
  txProofToScVal,
} from "../../src/extdata.ts";
import { P } from "../../src/field.ts";
import type { FetchLike } from "../../src/net/http.ts";
import { keyId } from "../../src/net/rpc.ts";
import {
  accountKey,
  balanceKey,
  exitKey,
  nullifierKey,
  payKeys,
  pendingKey,
  strandedKey,
  vaultKeys,
} from "../../src/vault/state.ts";
import { testBytes } from "../helpers.ts";
import { XLM, createWorld } from "./network.ts";
import { confirmAll, openWallet } from "./wallets.ts";

// Strkeys and the passphrase the encodings take, generated once with the Stellar library and kept
// in the fixture, so this file holds no address of its own.
export interface GoldenInputs {
  readonly networkPassphrase: string;
  readonly vault: string;
  readonly token: string;
  readonly account: string;
  readonly muxed: string;
  readonly contract: string;
  readonly relayer: string;
  readonly issuer: string;
}

export interface Golden {
  readonly extData: Readonly<Record<string, { readonly xdr: string; readonly hash: string }>>;
  readonly proof: string;
  readonly keys: Readonly<Record<string, readonly string[]>>;
  readonly flows: readonly { readonly call: string; readonly value: string }[];
}

type LedgerKey = Parameters<typeof keyId>[0];

const field = (label: string): bigint =>
  BigInt("0x" + bytesToHex(testBytes(`golden ${label}`, 0, 32))) % P;

function extData(inputs: GoldenInputs, recipient: string, relayer: string): ExtData {
  return {
    vault: inputs.vault,
    networkId: sha256(utf8(inputs.networkPassphrase)),
    deadline: 65_700_000,
    extAmount: -1_234_567_890n,
    fee: 1_000_000n,
    recipient,
    relayer,
    encryptedOutput0: testBytes("golden ciphertext", 0, 181),
    encryptedOutput1: testBytes("golden ciphertext", 1, 181),
  };
}

const proof: TxProof = {
  proof: {
    a: testBytes("golden a", 0, 64),
    b: testBytes("golden b", 0, 128),
    c: testBytes("golden c", 0, 64),
  },
  root: field("root"),
  publicAmount: field("public amount"),
  extDataHash: field("ext data hash"),
  inputNullifiers: [field("nullifier 0"), field("nullifier 1")],
  outputCommitments: [field("commitment 0"), field("commitment 1")],
};

const ids = (keys: readonly LedgerKey[]): string[] => keys.map(keyId);

function encodings(inputs: GoldenInputs): Omit<Golden, "flows"> {
  const parties: Record<string, [string, string]> = {
    "G recipient, G relayer": [inputs.account, inputs.relayer],
    "M recipient, G relayer": [inputs.muxed, inputs.relayer],
    "C recipient, C relayer": [inputs.contract, inputs.contract],
  };
  const ext: Record<string, { xdr: string; hash: string }> = {};
  for (const [name, [recipient, relayer]] of Object.entries(parties)) {
    const value = extData(inputs, recipient, relayer);
    ext[name] = {
      xdr: Buffer.from(extDataXdr(value)).toString("base64"),
      hash: bytesToHex(bigIntToBytesBE(extDataHash(value), 32)),
    };
  }
  const issued = `USDC:${inputs.issuer}`;
  const wasm = bytesToHex(sha256(utf8("golden wasm")));
  return {
    extData: ext,
    proof: txProofToScVal(proof).toXDR("base64"),
    keys: {
      "account G": ids([accountKey(inputs.account)]),
      "account M": ids([accountKey(inputs.muxed)]),
      "pay native G": ids(payKeys(inputs.token, "native", inputs.account)),
      "pay native M": ids(payKeys(inputs.token, "native", inputs.muxed)),
      "pay native C": ids(payKeys(inputs.token, "native", inputs.contract)),
      "pay issued G": ids(payKeys(inputs.token, issued, inputs.account)),
      "pay issued M": ids(payKeys(inputs.token, issued, inputs.muxed)),
      "pay issued issuer": ids(payKeys(inputs.token, issued, inputs.issuer)),
      balance: ids([balanceKey(inputs.token, inputs.contract)]),
      exit: ids([exitKey(inputs.vault, 7n), exitKey(inputs.vault, 2n ** 64n - 1n)]),
      stranded: ids([strandedKey(inputs.vault, 7n)]),
      pending: ids([pendingKey(inputs.vault, 7n)]),
      nullifier: ids([nullifierKey(inputs.vault, field("nullifier 0"))]),
      vault: ids(vaultKeys(inputs.vault, wasm, inputs.token)),
    },
  };
}

// Every byte noble's randomBytes and the test vault's fillers draw comes from this counter, so a
// run of the flows sends the same transactions every time.
function seedRandom(label: string): void {
  let counter = 0;
  mock.method(globalThis.crypto, "getRandomValues", <T extends ArrayBufferView | null>(a: T): T => {
    if (a === null) return a;
    const out = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
    for (let i = 0; i < out.length; i += 32) {
      const block = sha256(concatBytes(utf8(label), le32(counter++)));
      out.set(block.subarray(0, Math.min(32, out.length - i)), i);
    }
    return a;
  });
}

// A deposit, a private send through the relayer, a self-relayed unshield, and one in a fee bump:
// every transaction the wallet asks RPC to simulate or send, every ledger key it first reads, and
// the relayer submissions, in order.
async function flows(): Promise<Golden["flows"]> {
  seedRandom("golden flows");
  try {
    const world = await createWorld();
    // The builder's time bounds count from the wall clock; the world's clock keeps them fixed.
    mock.method(Date, "now", world.clock);
    const log: { call: string; value: string }[] = [];
    const seen = new Set<string>();
    const fetch: FetchLike = async (input, init) => {
      const body =
        init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      const method: unknown = body?.method;
      const params = (body?.params ?? {}) as { transaction?: string; keys?: string[] };
      if (method === "simulateTransaction" || method === "sendTransaction") {
        log.push({ call: method, value: String(params.transaction) });
      }
      for (const key of method === "getLedgerEntries" ? (params.keys ?? []) : []) {
        if (!seen.has(key)) log.push({ call: "getLedgerEntries", value: key });
        seen.add(key);
      }
      if (new URL(input).pathname === "/v1/submit") {
        log.push({ call: "submit", value: String(init?.body) });
      }
      return world.fetch(input, init);
    };
    const alice = await openWallet(world, 0, undefined, undefined, { fetch });
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1, undefined, undefined, { fetch });
    await alice.send({ to: bob.generateAddress(), amount: 10n * XLM, maxFee: XLM });
    const me = world.signer("my account");
    const merchant = world.signer("merchant").publicKey;
    await alice.unshield({ to: merchant, amount: 5n * XLM, selfRelay: me, confirm: confirmAll });
    const [, instance, roots] = vaultKeys(
      world.vault.address,
      world.vault.wasmHash,
      world.deployment.asset.contract,
    ) as [LedgerKey, LedgerKey, LedgerKey];
    world.rpc.archived.add(keyId(instance));
    world.rpc.simulated = {
      readOnly: [],
      readWrite: [instance, roots],
      instructions: 1_000_000,
      readBytes: 1_000,
      writeBytes: 1_000,
      fee: 5_000_000_000,
    };
    await alice.unshield({
      to: merchant,
      amount: 3n * XLM,
      selfRelay: { ...me, signsFeeBumps: true },
      confirm: confirmAll,
      networkFeeCaps: { restore: 1_000n * XLM },
    });
    return log;
  } finally {
    mock.restoreAll();
  }
}

export async function golden(inputs: GoldenInputs): Promise<Golden> {
  return { ...encodings(inputs), flows: await flows() };
}
