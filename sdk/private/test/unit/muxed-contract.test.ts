import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { checkWindow } from "../../src/net/archive.ts";
import { decodeMuxedContract, encodeMuxedContract, isMuxedContractId } from "../../src/strkey.ts";
import { decodeVaultEvent } from "../../src/vault/events.ts";
import { balanceKey, payKeys } from "../../src/vault/state.ts";
import { fixture } from "../helpers.ts";
import { WINDOW_LEDGERS, windowBytes } from "../support/archive.ts";
import { XLM, createWorld } from "../support/network.ts";
import { map } from "../support/vault.ts";
import { openWallet } from "../support/wallets.ts";

interface Vector {
  readonly contract: string;
  readonly id: string;
  readonly muxed: string;
  readonly scAddressXdr: string;
}

const VECTORS = fixture<{ vectors: Vector[] }>("muxed-contracts.json").vectors;
const [FIRST, SECOND] = VECTORS as [Vector, Vector];

// Constructed XDR: no muxed contract recipient has reached the vault on any network, so these
// events carry the ScAddress the vectors give, in the shape the vault emits.
const recipientOf = (v: Vector): xdr.ScVal =>
  xdr.ScVal.scvAddress(xdr.ScAddress.fromXDR(v.scAddressXdr, "base64"));
const i128 = (n: bigint): xdr.ScVal => nativeToScVal(n, { type: "i128" });
const relayer = StrKey.encodeEd25519PublicKey(createHash("sha256").update("relayer").digest());
const settled = (v: Vector): [string, xdr.ScVal][] => [
  ["ext_amount", i128(-5n * XLM)],
  ["fee", i128(0n)],
  ["recipient", recipientOf(v)],
  ["relayer", nativeToScVal(relayer, { type: "address" })],
  ["exit_id", xdr.ScVal.scvVoid()],
];
const queued = (v: Vector): [string, xdr.ScVal][] => [
  ["id", xdr.ScVal.scvU64(new xdr.Uint64(7n))],
  ["ext_amount", i128(-5n * XLM)],
  ["fee", i128(0n)],
  ["recipient", recipientOf(v)],
  ["relayer", nativeToScVal(relayer, { type: "address" })],
];

describe("muxed contract addresses", () => {
  it("encodes and decodes them as go-stellar-sdk and stellar-sdk 17 do", () => {
    for (const v of VECTORS) {
      assert.equal(encodeMuxedContract(StrKey.decodeContract(v.contract), BigInt(v.id)), v.muxed);
      assert.deepEqual(decodeMuxedContract(v.muxed), { contract: v.contract, id: BigInt(v.id) });
      assert.equal(isMuxedContractId(v.muxed), true);
    }
  });

  it("refuses any other string", () => {
    const w = FIRST.muxed;
    const flipped = w.slice(0, -1) + (w.endsWith("A") ? "B" : "A");
    for (const s of [
      FIRST.contract,
      relayer,
      "MDBJHZOFQOLT6LVCSXF4VJ5SHLTD7XBDVEF25OXLC6SM665BPFYJIAAAAEPXD6YEZORLI",
      flipped,
      w.toLowerCase(),
      w.slice(0, -1),
      `${w}=`,
      "",
    ]) {
      assert.equal(decodeMuxedContract(s), undefined, s);
    }
  });

  it("reads a muxed contract recipient from settled and exit_queued events", () => {
    for (const [topic, fields] of [
      ["settled", settled(SECOND)],
      ["exit_queued", queued(SECOND)],
    ] as const) {
      const event = decodeVaultEvent({ topic: [xdr.ScVal.scvSymbol(topic)], value: map(fields) });
      assert.ok(event.kind === "settled" || event.kind === "exit_queued");
      assert.equal(event.recipient, SECOND.muxed);
    }
  });

  it("pays a muxed contract recipient's contract balance", () => {
    const token = FIRST.contract;
    assert.deepEqual(
      payKeys(token, "native", SECOND.muxed).map((k) => k.toXDR("base64")),
      [balanceKey(token, SECOND.contract).toXDR("base64")],
    );
  });

  it("verifies an archive window whose exits pay a muxed contract", async () => {
    const vault = FIRST.contract;
    const start = 10 * WINDOW_LEDGERS;
    const line = (index: number, topic: string, fields: [string, xdr.ScVal][]) => ({
      ledger: start + 5,
      closed_at: 1_759_000_000,
      tx_hash: "ab".repeat(32),
      tx: 1,
      op: 0,
      index,
      contract: vault,
      topics: [xdr.ScVal.scvSymbol(topic).toXDR("base64")],
      value: map(fields).toXDR("base64"),
    });
    const data = windowBytes(start, [
      line(0, "exit_queued", queued(SECOND)),
      line(1, "settled", settled(SECOND)),
    ]);
    const w = {
      start,
      end: start + WINDOW_LEDGERS - 1,
      events: 2,
      leaves: [0, 0] as const,
      nullifiers: 0,
      bytes: data.length,
      sha256: createHash("sha256").update(data).digest("hex"),
    };
    const pin = {
      vault,
      networkPassphrase: "Test SDF Network ; September 2015",
      deployLedger: start,
    };
    const content = await checkWindow(w, gzipSync(data), pin);
    assert.deepEqual(content, { leaves: [], nullifiers: [] });
  });

  it("syncs and releases an exit another wallet queued to a muxed contract", async () => {
    const world = await createWorld({ limits: { maxDailyOutflow: 50n * XLM, tvlCap: 350n * XLM } });
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const fee = world.signer("other relayer").publicKey;
    world.rpc.run("e".repeat(64), () => world.vault.queueOther(SECOND.muxed, 2n * XLM, fee));
    await alice.sync();
    await alice.releaseExits(world.signer("anyone"));
    assert.deepEqual(world.vault.transfers.at(-1), {
      from: world.vault.address,
      to: SECOND.contract,
      amount: 2n * XLM,
    });
    await alice.sync();
    assert.equal((await alice.balance()).spendable, 100n * XLM);
  });
});
