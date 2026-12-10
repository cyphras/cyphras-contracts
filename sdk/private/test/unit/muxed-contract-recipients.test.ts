import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Address, StrKey, type Transaction, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { CyphrasError } from "../../src/errors.ts";
import {
  type ExtData,
  checkExtData,
  extDataFromJson,
  extDataHash,
  extDataToJson,
  extDataXdr,
} from "../../src/extdata.ts";
import { decodeMuxedContract, encodeMuxedContract, isMuxedContractId } from "../../src/strkey.ts";
import type { NetworkFee, TransactionSigner } from "../../src/vault/invoke.ts";
import { balanceKey } from "../../src/vault/state.ts";
import { fixture } from "../helpers.ts";
import { XLM, type World, createWorld } from "../support/network.ts";
import { confirmAll, isError, openWallet } from "../support/wallets.ts";

interface Cross {
  readonly vectors: readonly { contract: string; id: string; muxed: string }[];
  readonly accepted: readonly string[];
  readonly rejected: readonly string[];
}

const CROSS = fixture<Cross>("muxed-contracts-cross.json");
const SMALL = { maxDailyOutflow: 50n * XLM, tvlCap: 350n * XLM };
const id = (k: xdr.LedgerKey): string => k.toXDR("base64");

async function funded(limits = SMALL) {
  const world = await createWorld({ limits });
  const alice = await openWallet(world, 0);
  await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
  world.advance(3_601);
  world.admitAll();
  await alice.sync();
  return { world, alice };
}

describe("muxed contract strkeys against independent implementations", () => {
  it("encodes and decodes every vector the other implementations agree on", () => {
    assert.ok(CROSS.vectors.length >= 60);
    for (const v of CROSS.vectors) {
      assert.equal(encodeMuxedContract(StrKey.decodeContract(v.contract), BigInt(v.id)), v.muxed);
      assert.deepEqual(decodeMuxedContract(v.muxed), { contract: v.contract, id: BigInt(v.id) });
    }
  });

  it("accepts exactly the strings those implementations accept", () => {
    assert.deepEqual(
      [...CROSS.accepted].sort(),
      CROSS.vectors
        .map((v) => v.muxed)
        .filter((m) => CROSS.accepted.includes(m))
        .sort(),
    );
    for (const s of CROSS.accepted) assert.equal(isMuxedContractId(s), true, s);
    for (const s of CROSS.rejected) {
      assert.equal(decodeMuxedContract(s), undefined, JSON.stringify(s));
      assert.equal(isMuxedContractId(s), false, JSON.stringify(s));
    }
  });
});

describe("a muxed contract recipient is refused wherever a user or a stored plan names one", () => {
  const w = CROSS.vectors[1]?.muxed as string;
  const base = CROSS.vectors[1]?.contract as string;

  const ext = (recipient: string): ExtData => ({
    vault: base,
    networkId: new Uint8Array(32),
    deadline: 1_000,
    extAmount: -XLM,
    fee: 0n,
    recipient,
    relayer: StrKey.encodeContract(Buffer.alloc(32, 9)),
    encryptedOutput0: new Uint8Array(181),
    encryptedOutput1: new Uint8Array(181),
  });

  it("fails ExtData validation, hashing, encoding and the relayer JSON with invalid_argument", () => {
    const refusal = (err: unknown): boolean =>
      err instanceof CyphrasError && err.code === "invalid_argument";
    assert.throws(() => checkExtData(ext(w)), refusal);
    assert.throws(() => extDataToJson(ext(w)), refusal);
    assert.throws(() => extDataXdr(ext(w)), refusal);
    assert.throws(() => extDataHash(ext(w)), refusal);
    const json = extDataToJson(ext(base));
    assert.throws(() => extDataFromJson({ ...json, recipient: w }), refusal);
  });

  for (const [name, selfRelay, split] of [
    ["relayed", false, false],
    ["self-relayed", true, false],
    ["split", false, true],
  ] as const) {
    it(`refuses an ${name} unshield to a muxed contract before anything is proved or sent`, async () => {
      const { world, alice } = await funded();
      world.rpc.contracts.add(base);
      const before = world.requests.length;
      const sent = world.rpc.sent.length;
      const request = {
        to: w,
        amount: split ? 90n * XLM : 5n * XLM,
        confirm: confirmAll,
        ...(split ? { split: true as const } : {}),
        ...(selfRelay ? { selfRelay: world.signer("my account") } : { maxFee: 2n * XLM }),
      };
      await assert.rejects(alice.unshield(request), isError("destination_invalid"));
      assert.equal(world.rpc.sent.length, sent);
      assert.equal(world.relayer.submissions.length, 0);
      assert.equal(world.requests.slice(before).filter((r) => r.endsWith("/v1/submit")).length, 0);
      assert.deepEqual(await alice.plans(), []);
      assert.deepEqual(await alice.continueOperations(), []);
    });
  }

  it("refuses a muxed contract as a shielded address", async () => {
    const { alice } = await funded();
    await assert.rejects(
      alice.send({ to: w, amount: 1n, maxFee: 2n * XLM }),
      isError("invalid_address"),
    );
  });
});

describe("an exit another wallet queued to a muxed contract", () => {
  const SECOND = CROSS.vectors[2] as { contract: string; id: string; muxed: string };

  const balanceOf = (world: World, holder: string): xdr.LedgerKey =>
    balanceKey(world.deployment.asset.contract, holder);
  const plant = (world: World, holder: string): xdr.LedgerKey => {
    const key = balanceOf(world, holder);
    world.rpc.extraEntries.set(
      id(key),
      xdr.LedgerEntryData.contractData(
        new xdr.ContractDataEntry({
          ext: new xdr.ExtensionPoint(0),
          contract: key.contractData().contract(),
          key: key.contractData().key(),
          durability: key.contractData().durability(),
          val: nativeToScVal(1n, { type: "i128" }),
        }),
      ),
    );
    return key;
  };
  const exitAt = (world: World, n: bigint): xdr.LedgerKey =>
    xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(world.vault.address).toScAddress(),
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Exit"), xdr.ScVal.scvU64(new xdr.Uint64(n))]),
        durability: xdr.ContractDataDurability.persistent(),
      }),
    );
  const instanceAt = (contract: string): xdr.LedgerKey =>
    xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(contract).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent(),
      }),
    );
  const showing = (world: World, shown: NetworkFee[]): TransactionSigner => {
    const account = world.signer("releaser");
    return {
      publicKey: account.publicKey,
      signTransaction: (x, p) => account.signTransaction(x, p),
      confirmFee: (fee) => {
        shown.push(fee);
        return true;
      },
    };
  };
  const written = (world: World): string[] =>
    (
      world.rpc.sent[world.rpc.sent.length - 1]
        ?.toEnvelope()
        .v1()
        .tx()
        .ext()
        .sorobanData()
        .resources()
        .footprint()
        .readWrite() ?? []
    ).map(id);

  it("restores the archived balance of its contract when it is the head of the queue", async () => {
    const { world, alice } = await funded();
    world.vault.outflowDay = world.vault.timestamp / 86_400n;
    world.vault.outflow = 50n * XLM;
    const other = world.signer("other relayer").publicKey;
    world.rpc.run("e".repeat(64), () => world.vault.queueOther(SECOND.muxed, 2n * XLM, other));
    await alice.sync();
    world.advance(86_400);
    plant(world, world.vault.address);
    const theirs = plant(world, SECOND.contract);
    world.rpc.archived.add(id(theirs));
    world.rpc.simulated = {
      readOnly: [],
      readWrite: [instanceAt(world.vault.address), exitAt(world, 1n), theirs],
      instructions: 1_000_000,
      readBytes: 1_000,
      writeBytes: 1_000,
      fee: 1_000,
    };
    const shown: NetworkFee[] = [];
    await alice.releaseExits(showing(world, shown), 1, { restore: 200n * XLM });
    assert.deepEqual(
      shown.map((f) => [f.reason, f.entries]),
      [["restore", ["asset Balance"]]],
    );
    assert.equal(world.rpc.archived.has(id(theirs)), false);
    assert.deepEqual(world.vault.transfers.at(-1), {
      from: world.vault.address,
      to: SECOND.contract,
      amount: 2n * XLM,
    });
  });

  it("gives a release the balance of the contract of an exit after the ones it handles", async () => {
    const { world, alice } = await funded();
    world.vault.outflowDay = world.vault.timestamp / 86_400n;
    world.vault.outflow = 50n * XLM;
    const parties = [0, 1].map((i) => world.signer(`other ${i}`).publicKey);
    world.rpc.run("e".repeat(64), () => {
      world.vault.queueOther(parties[0] as string, 1n * XLM);
      world.vault.queueOther(SECOND.muxed, 2n * XLM, parties[1]);
    });
    await alice.sync();
    world.advance(86_400);
    await alice.releaseExits(world.signer("anyone"), 1);
    const keys = written(world);
    assert.ok(keys.includes(id(balanceOf(world, SECOND.contract))));
  });

  it("restores the archived balance of the contract of an exit after the ones it handles", async () => {
    const { world, alice } = await funded();
    world.vault.outflowDay = world.vault.timestamp / 86_400n;
    world.vault.outflow = 50n * XLM;
    const parties = [0, 1].map((i) => world.signer(`other ${i}`).publicKey);
    world.rpc.run("e".repeat(64), () => {
      world.vault.queueOther(parties[0] as string, 1n * XLM);
      world.vault.queueOther(SECOND.muxed, 2n * XLM, parties[1]);
    });
    await alice.sync();
    world.advance(86_400);
    const theirs = plant(world, SECOND.contract);
    world.rpc.archived.add(id(theirs));
    const shown: NetworkFee[] = [];
    await alice.releaseExits(showing(world, shown), 1, { restore: 200n * XLM });
    assert.deepEqual(
      shown.map((f) => [f.reason, f.entries]),
      [["restore", ["asset Balance"]]],
    );
    assert.equal(world.rpc.archived.has(id(theirs)), false);
  });

  it("refuses to restore the balance of the muxed contract's mux id as if it were an account", async () => {
    const { world, alice } = await funded();
    world.vault.outflowDay = world.vault.timestamp / 86_400n;
    world.vault.outflow = 50n * XLM;
    const other = world.signer("other relayer").publicKey;
    world.rpc.run("e".repeat(64), () => world.vault.queueOther(SECOND.muxed, 2n * XLM, other));
    await alice.sync();
    world.advance(86_400);
    const stranger = plant(world, StrKey.encodeContract(Buffer.alloc(32, 5)));
    world.rpc.archived.add(id(stranger));
    world.rpc.simulated = {
      readOnly: [],
      readWrite: [instanceAt(world.vault.address), exitAt(world, 1n), stranger],
      instructions: 1_000_000,
      readBytes: 1_000,
      writeBytes: 1_000,
      fee: 1_000,
    };
    const sent: Transaction[] = [];
    const before = world.rpc.sent.length;
    await assert.rejects(
      alice.releaseExits(showing(world, []), 1, { restore: 200n * XLM }),
      isError("rpc_error"),
    );
    sent.push(...world.rpc.sent.slice(before));
    assert.deepEqual(sent, []);
    assert.equal(world.rpc.archived.has(id(stranger)), true);
  });
});
