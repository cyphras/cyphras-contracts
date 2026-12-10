import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  Account,
  Address,
  MuxedAccount,
  Networks,
  StrKey,
  type Transaction,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk/base";
import type { ArtifactName, ArtifactSource } from "../../src/artifacts.ts";
import { utf8 } from "../../src/bytes.ts";
import { type Deployment, PINNED_DEPLOYMENTS } from "../../src/deployments.ts";
import { CyphrasError } from "../../src/errors.ts";
import type { FetchLike } from "../../src/net/http.ts";
import { keySource } from "../../src/keysource.ts";
import { type KeyValueStore, MemoryStore, SealedStore } from "../../src/storage.ts";
import {
  type Deposit,
  type Plan,
  StateStore,
  type WalletState,
  emptyState,
  loadState,
  saveState,
} from "../../src/wallet/state.ts";
import type { Prover } from "../../src/prover.ts";
import type { TransactionSigner } from "../../src/vault/invoke.ts";
import type { HistoryEntry } from "../../src/wallet/history.ts";
import type { Submission } from "../../src/wallet/spend.ts";
import { PrivateWallet } from "../../src/wallet/wallet.ts";
import {
  INDEXER,
  RELAYER,
  RPC,
  type World,
  XLM,
  createWorld,
  rewritingFetch,
} from "../support/network.ts";
import { MNEMONIC } from "../helpers.ts";
import { decodeExtData, decodeTxProof, keypairFor } from "../support/rpc.ts";
import { ERROR, VaultError } from "../support/vault.ts";
import { TrapdoorProver, trapdoorArtifacts } from "../support/trapdoor.ts";
import {
  confirmAll,
  isError,
  openWallet,
  sealedState,
  shielded,
  storeKeyOf,
} from "../support/wallets.ts";

async function funded(amount = 100n * XLM) {
  const world = await createWorld();
  const alice = await openWallet(world, 0);
  const depositor = world.signer("alice depositor");
  const receipt = await alice.shield({ amount, signer: depositor });
  world.advance(3_601);
  world.admitAll();
  await alice.sync();
  return { world, alice, depositor, receipt };
}

describe("wallet: opening", () => {
  it("refuses a deployment this release does not pin", async () => {
    const world = await createWorld();
    await assert.rejects(
      PrivateWallet.open({
        deployment: world.deployment,
        keys: (await import("../../src/keysource.ts")).keySource.random(),
        prover: { prove: async () => assert.fail("no proof expected") },
        artifacts: { load: async () => new Uint8Array() },
        storage: new MemoryStore(),
        rpcUrl: RPC,
        fetch: world.fetch,
      }),
      isError("deployment_not_pinned"),
    );
  });

  it("checks the RPC, the vault and every service against the pinned deployment", async () => {
    const world = await createWorld();
    const wallet = await openWallet(world, 0);
    const v = wallet.verification();
    assert.equal(v.state, "verified");
    assert.deepEqual(
      [v.rpc, v.vault, v.indexers[0]?.state, v.relayers[0]?.state],
      ["ok", "ok", "ok", "ok"],
    );
    assert.match(wallet.generateAddress(), /^cyt1/);
    assert.notEqual(wallet.generateAddress(5), wallet.generateAddress());
  });

  it("gives an account's addresses from its key source alone", async () => {
    const world = await createWorld();
    const wallet = await openWallet(world, 0);
    const storage = new MemoryStore();
    const keys = keySource.mnemonic(MNEMONIC, { account: 0 });
    const address = (network: "testnet" | "mainnet", index?: number) =>
      PrivateWallet.address({
        network,
        keys,
        storage,
        ...(index === undefined ? {} : { index }),
      });
    assert.equal(await address("testnet"), wallet.generateAddress());
    assert.equal(await address("testnet", 5), wallet.generateAddress(5));
    assert.notEqual(await address("mainnet"), wallet.generateAddress());
    assert.deepEqual(storage.keys(), []);
    await assert.rejects(address("testnet", -1), isError("invalid_argument"));
    // An unknown network is refused before the key source is asked.
    const untouched = {
      mode: "signature" as const,
      resolve: async () => assert.fail("the key source was asked"),
    };
    await assert.rejects(
      PrivateWallet.address({ network: "devnet" as "testnet", keys: untouched, storage }),
      isError("invalid_argument"),
    );
  });

  it("opens without waiting long for services that do not answer, unverified while the vault does not, and asks again before a quote or a sync", async () => {
    const world = await createWorld();
    let hanging = true;
    // Whether a request reads the vault's instance alone, as the open-time check does.
    const instanceRead = (body: { method?: string; params?: { keys?: string[] } }): boolean =>
      body.method === "getLedgerEntries" &&
      body.params?.keys?.length === 1 &&
      xdr.LedgerKey.fromXDR(body.params.keys[0] as string, "base64")
        .contractData()
        .key()
        .switch().name === "scvLedgerKeyContractInstance";
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      const service = url.origin === INDEXER || url.origin === RELAYER;
      const health = service && url.pathname === "/v1/health";
      if (hanging && (health || (body !== undefined && instanceRead(body)))) {
        return new Promise<Response>((_resolve, reject) =>
          init?.signal?.addEventListener("abort", () =>
            reject(new DOMException("the request was cut", "AbortError")),
          ),
        );
      }
      return world.fetch(input, init);
    };
    const start = Date.now();
    const alice = await openWallet({ ...world, fetch }, 0);
    const took = Date.now() - start;
    assert.ok(took >= 4_500 && took < 9_000, `took ${took} ms`);
    const v = alice.verification();
    assert.deepEqual(
      [v.state, v.rpc, v.vault, v.indexers[0]?.state, v.relayers[0]?.state],
      ["unverified", "ok", "unavailable", "unavailable", "unavailable"],
    );
    hanging = false;
    await alice.quote({ kind: "send" });
    assert.equal(alice.verification().state, "verified");
    const summary = await alice.sync();
    assert.equal(summary.source, "indexer");
    assert.equal(alice.verification().state, "verified");
    assert.equal(alice.verification().indexers[0]?.state, "ok");
  });

  it("refuses to sync with an indexer that answers, once asked again, for another vault", async () => {
    const world = await createWorld();
    world.indexer.down = true;
    let elsewhere = false;
    const fetch = rewritingFetch(world, {
      "/v1/health": (body) =>
        elsewhere ? { ...body, vault: StrKey.encodeContract(Buffer.alloc(32, 7)) } : body,
    });
    const alice = await openWallet({ ...world, fetch }, 0);
    assert.equal(alice.verification().indexers[0]?.state, "unavailable");
    world.indexer.down = false;
    elsewhere = true;
    await assert.rejects(alice.sync(), isError("deployment_mismatch"));
    assert.equal(alice.verification().state, "mismatch");
  });
});

// Whether a JSON-RPC request reads the vault's entry queue.
const readsQueue = (body: { method?: string; params?: { keys?: string[] } }): boolean =>
  body.method === "getLedgerEntries" &&
  (body.params?.keys ?? []).some((k) => {
    const key = xdr.LedgerKey.fromXDR(k, "base64");
    return (
      key.switch().name === "contractData" &&
      key.contractData().key().vec()?.[0]?.sym().toString() === "Pending"
    );
  });

// Whether a JSON-RPC request reads the vault's view: its instance, roots and next leaf.
const readsView = (body: { method?: string; params?: { keys?: string[] } }): boolean =>
  body.method === "getLedgerEntries" &&
  (body.params?.keys ?? []).some((k) => {
    const key = xdr.LedgerKey.fromXDR(k, "base64");
    return (
      key.switch().name === "contractData" &&
      key.contractData().key().switch().name === "scvVec" &&
      key.contractData().key().vec()?.[0]?.sym().toString() === "Roots"
    );
  });

// A busy RPC's reply to a JSON-RPC request.
const busyReply = (id: number): Response =>
  new Response(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32603, message: "busy" } }));

const bodyOf = (init: RequestInit | undefined) =>
  init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));

// An RPC's reply to a JSON-RPC request with this result.
const rpcResult = (id: number, result: unknown): Response =>
  new Response(JSON.stringify({ jsonrpc: "2.0", id, result }));

describe("wallet: a vault whose events span more ledgers than RPC scans at once", () => {
  it("syncs a fresh wallet over them, cross-checked against RPC and from RPC alone", async () => {
    const world = await createWorld();
    for (let i = 0; i < 3; i++) {
      world.fill(1);
      world.advance(15_000 * 5);
    }
    const alice = await openWallet(world, 0);
    const checked = await alice.sync();
    assert.equal(checked.source, "indexer");
    assert.equal(checked.crossChecked, true);
    assert.equal(checked.leafCount, 6);
    world.indexer.down = true;
    const bob = await openWallet(world, 1);
    const read = await bob.sync();
    assert.equal(read.source, "rpc");
    assert.equal(read.leafCount, 6);
    assert.equal(read.rootVerified, true);
  });
});

describe("wallet: deposits", () => {
  it("shields, follows the deposit through the queue and spends it once admitted", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("alice depositor");
    const receipt = await alice.shield({ amount: 100n * XLM, signer: depositor });
    assert.equal(receipt.depositId, 1);
    assert.equal(world.vault.pending.size, 1);
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.attested, false);
    assert.equal((await alice.balance()).pendingDeposits, 100n * XLM);
    assert.equal((await alice.balance()).spendable, 0n);

    world.advance(3_601);
    world.admitAll();
    const summary = await alice.sync();
    assert.equal(summary.source, "indexer");
    assert.equal(summary.rootVerified, true);
    assert.equal(summary.newNotes, 1);
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
    const balance = await alice.balance();
    assert.equal(balance.spendable, 100n * XLM);
    assert.equal(balance.pendingDeposits, 0n);
    const history = await alice.history();
    assert.equal(history[0]?.kind, "shield");
    assert.equal(history[0]?.amount, 100n * XLM);
  });

  it("reads no artifact but the verifying key, leaving the circuit to the prover", async () => {
    const world = await createWorld();
    const read: ArtifactName[] = [];
    const artifacts: ArtifactSource = {
      load: async (name) => {
        read.push(name);
        return trapdoorArtifacts.load(name);
      },
    };
    const alice = await openWallet(world, 0, undefined, undefined, { artifacts });
    const depositor = world.signer("depositor");
    await alice.shield({ amount: 10n * XLM, signer: depositor });
    await alice.shield({ amount: 20n * XLM, signer: depositor });
    assert.deepEqual(read, ["vkey"]);
  });

  it("shows the vault's limits as the chain holds them, and what is left of them today", async () => {
    const world = await createWorld({
      limits: { maxDailyOutflow: 50n * XLM, tvlCap: 200n * XLM, maxDailyPerDepositor: 150n * XLM },
    });
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    await shielded(alice, 100n * XLM, depositor);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const unshield = (amount: bigint) =>
      alice.unshield({
        to: world.signer("merchant").publicKey,
        amount,
        selfRelay: world.signer("my account"),
        confirm: confirmAll,
      });
    await unshield(20n * XLM);
    // The window has 30 left, so this one waits in the exit queue.
    await unshield(40n * XLM);
    const limits = await alice.vaultLimits(depositor.publicKey);
    assert.equal(limits.ledger, world.vault.ledger);
    assert.equal(limits.minDeposit, 1n * XLM);
    assert.equal(limits.maxDeposit, 2_500n * XLM);
    assert.equal(limits.tvlRoom, 120n * XLM);
    assert.equal(limits.maxDailyPerDepositor, 150n * XLM);
    assert.equal(limits.depositorRoomToday, 50n * XLM);
    assert.equal(limits.depositRoom, 50n * XLM);
    assert.equal(limits.largeDepositThreshold, 500n * XLM);
    assert.equal(limits.delaySmall, 3_600);
    assert.equal(limits.delayLarge, 86_400);
    assert.equal(limits.maxDailyOutflow, 50n * XLM);
    assert.equal(limits.outflowLeftToday, 30n * XLM);
    assert.equal(limits.queuedExits, 1);
    assert.equal(limits.maxFee, 5n * XLM);
    assert.deepEqual([limits.depositsPaused, limits.transfersPaused], [false, false]);
    assert.equal(limits.haltedUntil, undefined);
    // Without a depositor, or for one with all of its day left, the TVL room bounds a deposit.
    const general = await alice.vaultLimits();
    assert.equal(general.depositorRoomToday, undefined);
    assert.equal(general.depositRoom, 120n * XLM);
    const fresh = await alice.vaultLimits(world.signer("another depositor").publicKey);
    assert.equal(fresh.depositorRoomToday, 150n * XLM);
    assert.equal(fresh.depositRoom, 120n * XLM);
    // A new day opens the outflow window again; pauses and halts show as the vault sets them.
    world.advance(86_400);
    world.vault.depositsPaused = true;
    world.vault.transfersPaused = true;
    world.vault.haltedUntil = world.vault.timestamp + 600n;
    const later = await alice.vaultLimits();
    assert.equal(later.outflowLeftToday, 50n * XLM);
    assert.deepEqual([later.depositsPaused, later.transfersPaused], [true, true]);
    assert.equal(later.haltedUntil, Number(world.vault.timestamp) + 600);
    await assert.rejects(alice.vaultLimits("not an account"), isError("invalid_argument"));
  });

  it("refuses a deposit below the vault's minimum before proving", async () => {
    const world = await createWorld({ limits: { minDeposit: 10n * XLM } });
    const alice = await openWallet(world, 0);
    await assert.rejects(
      alice.shield({ amount: 5n * XLM, signer: world.signer("d") }),
      (err: unknown) =>
        err instanceof CyphrasError &&
        err.code === "limit_exceeded" &&
        err.details["minDeposit"] === (10n * XLM).toString(),
    );
    assert.equal(world.vault.pending.size, 0);
  });

  it("cancels a pending deposit and refunds a flagged one only a day after the flag", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("alice depositor");
    const first = await shielded(alice, 10n * XLM, depositor);
    const second = await shielded(alice, 20n * XLM, depositor);
    const stranger = world.signer("anyone");
    await assert.rejects(
      alice.cancelDeposit(first.depositId, stranger),
      isError("invalid_argument"),
    );
    await alice.cancelDeposit(first.depositId, depositor);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(second.depositId, 1));
    await alice.sync();
    const flagged = (await alice.deposits()).find((d) => d.id === second.depositId);
    assert.equal(flagged?.flag?.reason, 1);
    assert.equal(flagged?.flag?.kind, "refused");
    assert.equal(flagged?.refundableAt, Number(world.vault.timestamp) + 86_400);
    await assert.rejects(
      alice.refundDeposit(second.depositId, stranger),
      isError("vault_unavailable"),
    );
    world.advance(86_400);
    await alice.refundDeposit(second.depositId, stranger);
    await alice.sync();
    const states = (await alice.deposits()).map((d) => d.state);
    assert.deepEqual(states, ["cancelled", "refunded"]);
    const kinds = (await alice.history()).map((h) => h.kind).sort();
    assert.deepEqual(kinds, ["cancel", "refund", "shield", "shield"]);
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.from === world.vault.address).map((t) => t.to),
      [depositor.publicKey, depositor.publicKey],
    );
  });
});

describe("wallet: a shield whose sending goes wrong", () => {
  // A fetch that answers the shield's first sendTransaction with `answer`, given the request and
  // the transaction's hash, and passes everything else to the world.
  function sending(
    world: Awaited<ReturnType<typeof createWorld>>,
    answer: (
      body: { id: number },
      hash: string,
      init: RequestInit | undefined,
    ) => Promise<Response>,
  ): FetchLike {
    let first = true;
    return async (input, init) => {
      const body = bodyOf(init);
      if (first && new URL(input).origin === RPC && body?.method === "sendTransaction") {
        first = false;
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        return answer(body, tx.hash().toString("hex"), init);
      }
      return world.fetch(input, init);
    };
  }

  it("stays submitting when the reply is lost after the envelope left, and a sync finds it", async () => {
    const world = await createWorld();
    const fetch = sending(world, async (_body, _hash, init) => {
      await world.fetch(RPC, init);
      throw new TypeError("connection reset");
    });
    const alice = await openWallet({ ...world, fetch }, 0);
    await assert.rejects(
      alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") }),
      isError("service_unavailable"),
    );
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "submitting");
    assert.notEqual(deposit?.txHash, undefined);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
  });

  it("stays submitting when the RPC answers that the network refused the envelope, and fails once every provider shows it can no longer land", async () => {
    for (const answer of ["ERROR", "TRY_AGAIN_LATER"] as const) {
      const world = await createWorld();
      const second = "http://rpc2.test";
      // The first provider takes the shield to no one, and gives this answer every time.
      const fetch: FetchLike = async (input, init) => {
        const url = new URL(input);
        const body = bodyOf(init);
        if (url.origin === RPC && body?.method === "sendTransaction") {
          const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
          const hash = tx.hash().toString("hex");
          return rpcResult(body.id, { status: answer, hash, latestLedger: world.vault.ledger });
        }
        return world.fetch(url.origin === second ? RPC : input, init);
      };
      const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
        secondRpcUrl: second,
        sleep: async (ms) => {
          world.advance(Math.ceil(ms / 1000));
        },
      });
      await assert.rejects(
        alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") }),
        (err: unknown) => err instanceof CyphrasError && err.details["refused"] === true,
      );
      assert.equal((await alice.deposits())[0]?.state, "submitting", answer);
      world.advance(121 * 5);
      await alice.sync();
      assert.equal((await alice.deposits())[0]?.state, "failed", answer);
    }
  });

  it("fails once every provider reports its transaction failed, past its proof's deadline", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    world.rpc.failNext = 1;
    await assert.rejects(
      alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") }),
      isError("transaction_failed"),
    );
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    world.advance(121 * 5);
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "failed");
  });

  it("does not fail on one provider's word while events cannot be checked", async () => {
    // The second provider cannot answer reads of events or of the entry queue; the first then
    // reports the shield's transaction failed, or denies the transaction the second holds.
    for (const first of ["failed", "denied"] as const) {
      const world = await createWorld();
      const second = "http://rpc2.test";
      let shieldHash: string | undefined;
      let answered = false;
      const fetch: FetchLike = async (input, init) => {
        const url = new URL(input);
        const body = bodyOf(init);
        const reads = body?.method === "getEvents" || (body !== undefined && readsQueue(body));
        if (url.origin === second && reads) return busyReply(body.id);
        if (body?.method === "sendTransaction") {
          const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
          shieldHash = tx.hash().toString("hex");
        }
        const asked = body?.method === "getTransaction" && body.params.hash === shieldHash;
        if (first === "denied" && asked && url.origin === RPC) {
          if (!answered) {
            answered = true;
            return world.fetch(input, init);
          }
          const ledger = world.vault.ledger;
          return rpcResult(body.id, { status: "NOT_FOUND", latestLedger: ledger, oldestLedger: 1 });
        }
        return world.fetch(url.origin === second ? RPC : input, init);
      };
      const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
        secondRpcUrl: second,
      });
      world.indexer.down = true;
      if (first === "failed") world.rpc.failNext = 1;
      await alice
        .shield({ amount: 10n * XLM, signer: world.signer("depositor") })
        .catch(() => undefined);
      world.advance(121 * 5);
      await alice.sync();
      const [deposit] = await alice.deposits();
      // A transaction every provider reports failed did fail; one only the first denies did not.
      assert.equal(deposit?.state, first === "failed" ? "failed" : "submitting", first);
    }
  });

  it("stays submitting past its deadline while a provider holds part of the ledgers it could have been made in", async () => {
    const world = await createWorld();
    const fetch = sending(world, async (body, hash) =>
      rpcResult(body.id, { status: "ERROR", hash, latestLedger: world.vault.ledger }),
    );
    const alice = await openWallet({ ...world, fetch }, 0);
    await assert.rejects(alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") }));
    const deadline = world.vault.ledger + 120;
    world.rpc.oldestLedger = world.vault.ledger + 2;
    world.advance(121 * 5);
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    // Holding the deadline's ledger alone is still holding one it could have been made in.
    world.rpc.oldestLedger = deadline;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    // Once it holds none of them, nothing can tell whether the deposit landed.
    world.rpc.oldestLedger = deadline + 1;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "unresolved");
  });

  it("follows a shield the RPC took on though it answered that the network refused it", async () => {
    const world = await createWorld();
    const fetch = sending(world, async (body, hash, init) => {
      await world.fetch(RPC, init);
      return rpcResult(body.id, { status: "ERROR", hash, latestLedger: world.vault.ledger });
    });
    const alice = await openWallet({ ...world, fetch }, 0);
    const depositor = world.signer("depositor");
    await assert.rejects(alice.shield({ amount: 100n * XLM, signer: depositor }));
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    // Another deposit goes only on the caller's word, while the first may yet land.
    await assert.rejects(
      alice.shield({ amount: 100n * XLM, signer: depositor }),
      isError("deposit_submitting"),
    );
    assert.equal(world.vault.pending.size, 1);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    for (let i = 0; i < 3; i++) {
      world.advance(3_600);
      world.fill(1);
      await alice.sync();
    }
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    assert.equal((await alice.history()).filter((h) => h.kind === "shield").length, 1);
  });

  it("fails a shield whose signer refused it, which holds no later shield back", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    const refusing = {
      publicKey: depositor.publicKey,
      signTransaction: async (): Promise<string> => {
        throw new Error("the user refused to sign");
      },
    };
    await assert.rejects(alice.shield({ amount: 10n * XLM, signer: refusing }), /refused to sign/);
    assert.equal((await alice.deposits())[0]?.state, "failed");
    const receipt = await alice.shield({ amount: 10n * XLM, signer: depositor });
    assert.equal(receipt.depositId, 1);
  });

  it("makes another deposit while one is being submitted on the caller's word", async () => {
    const world = await createWorld();
    const fetch = sending(world, async (body, hash, init) => {
      await world.fetch(RPC, init);
      return rpcResult(body.id, { status: "ERROR", hash, latestLedger: world.vault.ledger });
    });
    const alice = await openWallet({ ...world, fetch }, 0);
    const depositor = world.signer("depositor");
    await assert.rejects(alice.shield({ amount: 10n * XLM, signer: depositor }));
    const again = await alice.shield({
      amount: 20n * XLM,
      signer: depositor,
      whileSubmitting: true,
    });
    assert.equal(again.depositId, 2);
    assert.equal(world.vault.pending.size, 2);
  });
});

describe("wallet: deposits other deposits race in the same ledger", () => {
  const DAY = 86_400n;

  // Other wallets' deposits, each its own transaction, put in the entry queue before this wallet's
  // next shield is applied.
  const othersFirst =
    (world: World, count: number): (() => void) =>
    () => {
      for (let i = 0; i < count; i++) {
        world.rpc.run(String(i).padStart(64, "d"), () =>
          world.vault.shieldOther(world.signer(`other ${i}`).publicKey, 1n * XLM),
        );
      }
    };

  // The contract call each transaction this wallet sent carries, as XDR.
  const sentCalls = (world: World): string[] =>
    world.rpc.sent.flatMap((tx) => {
      const op = tx.operations[0];
      return op?.type === "invokeHostFunction" ? [op.func.invokeContract().toXDR("base64")] : [];
    });

  const callArgs = (world: World, nth: number): xdr.ScVal[] => {
    const op = world.rpc.sent[nth]?.operations[0];
    return op?.type === "invokeHostFunction" ? op.func.invokeContract().args() : [];
  };

  const mine = (world: World, depositor: string): number =>
    [...world.vault.pending.values()].filter((p) => p.depositor === depositor).length;

  const paid = (world: World, depositor: string): number =>
    world.vault.transfers.filter((t) => t.from === depositor).length;

  // The entry-queue IDs a shield's footprint declares, and how many entries it declares in all.
  const declared = (world: World, nth: number): { ids: bigint[]; entries: number } => {
    const keys =
      world.rpc.sent[nth]?.toEnvelope().v1().tx().ext().sorobanData().resources().footprint() ??
      new xdr.LedgerFootprint({ readOnly: [], readWrite: [] });
    const ids = keys
      .readWrite()
      .filter((k) => k.switch().name === "contractData")
      .map((k) => k.contractData().key())
      .filter((k) => k.switch().name === "scvVec" && k.vec()?.[0]?.sym().toString() === "Pending")
      .map((k) => BigInt((k.vec()?.[1] as xdr.ScVal).u64().toString()));
    return { ids, entries: keys.readWrite().length + keys.readOnly().length };
  };

  it("gives a deposit room for the entry queue's next IDs, and no more", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") });
    // The ID the simulation took and the four after it, beside this depositor's day total.
    assert.deepEqual(declared(world, 0), { ids: [1n, 2n, 3n, 4n, 5n], entries: 6 });
    // The simulated 1,000 stroops, four entries written more at 2,500, and 336 bytes of keys sent
    // at 406 and kept at 4,059 per 1,024, over the 150 stroops quoted for inclusion.
    assert.deepEqual(world.rpc.sentFees, [12_616n]);
  });

  it("lands a deposit the entry queue moved one ID past its simulation, in one submission", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    world.rpc.enforceFootprint = true;
    world.rpc.beforeApply = othersFirst(world, 1);
    const receipt = await alice.shield({ amount: 10n * XLM, signer: depositor });
    assert.equal(receipt.depositId, 2);
    assert.equal(world.rpc.sent.length, 1);
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 2);
    assert.equal(mine(world, depositor.publicKey), 1);
    assert.equal(paid(world, depositor.publicKey), 1);
  });

  it("sends the same proof again after a fresh simulation when the queue moved past its room", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    world.rpc.enforceFootprint = true;
    world.rpc.beforeApply = othersFirst(world, 5);
    const receipt = await alice.shield({ amount: 10n * XLM, signer: depositor });
    assert.equal(receipt.depositId, 6);
    assert.equal(world.rpc.sent.length, 2);
    assert.deepEqual(declared(world, 1).ids, [6n, 7n, 8n, 9n, 10n]);
    // Both attempts carry the one proof, so the vault's nullifiers let at most one of them land.
    const [first, second] = sentCalls(world);
    assert.equal(first, second);
    assert.equal(mine(world, depositor.publicKey), 1);
    assert.equal(paid(world, depositor.publicKey), 1);
    const args = callArgs(world, 1);
    assert.throws(
      () =>
        world.vault.shield(
          decodeTxProof(args[0] as xdr.ScVal),
          decodeExtData(args[1] as xdr.ScVal),
          depositor.publicKey,
        ),
      (err: unknown) => err instanceof VaultError && err.code === ERROR.NullifierSpent,
    );
  });

  it("sends a deposit again when the UTC day turned between its simulation and its ledger", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    world.advance(Number(DAY - (world.vault.timestamp % DAY) - 1n));
    world.rpc.enforceFootprint = true;
    world.rpc.beforeApply = () => world.advance(2);
    const receipt = await alice.shield({ amount: 10n * XLM, signer: depositor });
    assert.equal(receipt.depositId, 1);
    assert.equal(world.rpc.sent.length, 2);
    assert.equal(mine(world, depositor.publicKey), 1);
  });

  it("gives up after two attempts that fail on the host's storage, and makes no deposit", async () => {
    const world = await createWorld();
    const store = new MemoryStore();
    const alice = await openWallet(world, 0, store);
    const depositor = world.signer("depositor");
    world.rpc.enforceFootprint = true;
    const always = (): void => {
      othersFirst(world, 5)();
      world.rpc.beforeApply = always;
    };
    world.rpc.beforeApply = always;
    await assert.rejects(
      alice.shield({ amount: 50n * XLM, signer: depositor }),
      (err: unknown) =>
        err instanceof CyphrasError &&
        err.code === "transaction_failed" &&
        err.details["conflict"] === true,
    );
    world.rpc.beforeApply = undefined;
    assert.equal(world.rpc.sent.length, 2);
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "submitting");
    assert.notEqual(deposit?.txHash, undefined);
    assert.equal(deposit?.id, undefined);
    // Only the ten deposits of other wallets landed, and nothing left this depositor.
    assert.equal(world.vault.pending.size, 10);
    assert.equal(world.vault.tvl, 10n * XLM);
    assert.equal(paid(world, depositor.publicKey), 0);
    // Reopened from the same store, a second deposit of the same amount is refused while the first
    // may yet land, and once its proof's deadline has passed the record settles as failed.
    const resumed = await openWallet(world, 0, store);
    await assert.rejects(
      resumed.shield({ amount: 50n * XLM, signer: depositor }),
      isError("deposit_submitting"),
    );
    assert.equal(paid(world, depositor.publicKey), 0);
    world.advance(121 * 5);
    await resumed.sync();
    assert.equal((await resumed.deposits())[0]?.state, "failed");
    assert.equal(world.vault.pending.size, 10);
  });

  it("sends a deposit again only once a second RPC provider reports its failure too", async () => {
    const second = "http://rpc2.test";
    const world = await createWorld();
    // The second provider holds the failure but returns no diagnostic events to show why.
    const fetch: FetchLike = async (input, init) => {
      if (new URL(input).origin !== second) return world.fetch(input, init);
      const res = await world.fetch(RPC, init);
      const body = bodyOf(init);
      if (body?.method !== "getTransaction") return res;
      const reply = await res.json();
      if (reply.result?.status !== "FAILED") return new Response(JSON.stringify(reply));
      return rpcResult(reply.id, { ...reply.result, diagnosticEventsXdr: undefined });
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    world.rpc.enforceFootprint = true;
    world.rpc.beforeApply = othersFirst(world, 5);
    await assert.rejects(
      alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") }),
      (err: unknown) =>
        err instanceof CyphrasError && err.details["secondProvider"] === "no_diagnostics",
    );
    assert.equal(world.rpc.sent.length, 1);
  });
});

describe("wallet: a deposit's ID that some sources hide", () => {
  const second = "http://rpc2.test";

  // A wallet whose indexer lists no deposit and whose first provider denies the shield's
  // transaction once it has answered the shield's own wait, and which `withheld` lets deny the
  // events of either provider, or the transaction on the second provider too, after the shield. A
  // `flooding` first provider lists the events of one request, as of a ledger short of the latest
  // and with three hundred made-up deposit_pending events that hold the deposit's commitments
  // before the real one, and denies its events after that.
  async function hidden(
    withheld: { events: "first" | "second" | "both" | "none"; secondReport: boolean },
    flooding = false,
  ) {
    const world = await createWorld();
    let shieldHash: string | undefined;
    let answered = false;
    let shielding = true;
    let flooded = false;
    const reads = { keys: 0 };
    const indexer = rewritingFetch(world, { "/v1/deposits": (body) => ({ ...body, pending: [] }) });
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body?.method === "sendTransaction") {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        shieldHash = tx.hash().toString("hex");
      }
      if (body !== undefined && readsQueue(body)) reads.keys += body.params.keys.length;
      const asked = body?.method === "getTransaction" && body.params.hash === shieldHash;
      if (asked && url.origin === RPC && !answered) {
        answered = true;
        return world.fetch(input, init);
      }
      const deniedBySecond = url.origin === second && withheld.secondReport && !shielding;
      if (asked && (url.origin === RPC || deniedBySecond)) {
        return rpcResult(body.id, { status: "NOT_FOUND", latestLedger: world.vault.ledger });
      }
      if (body?.method === "getEvents") {
        const first = url.origin === RPC;
        if (flooding && first && !flooded) {
          flooded = true;
          return floodedEvents(await world.fetch(input, init), world.vault.ledger - 1);
        }
        const denied =
          withheld.events === "both" ||
          withheld.events === (first ? "first" : "second") ||
          (flooding && first);
        if (denied) {
          const error = { code: -32600, message: "startLedger must be within the ledger range" };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error }));
        }
      }
      return indexer(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const receipt = await alice.shield({ amount: 100n * XLM, signer: world.signer("depositor") });
    shielding = false;
    assert.equal(receipt.depositId, undefined);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    return { world, alice, reads };
  }

  // A page of events with three hundred made-up deposit_pending events, each like the first real
  // one but under another ID, listed before it, as of `latestLedger`.
  async function floodedEvents(res: Response, latestLedger: number): Promise<Response> {
    const page = (await res.json()) as {
      result: { events: { topic: string[]; value: string }[]; latestLedger: number };
    };
    const { events } = page.result;
    const at = events.findIndex(
      (e) =>
        xdr.ScVal.fromXDR(e.topic[0] as string, "base64")
          .sym()
          .toString() === "deposit_pending",
    );
    const real = events[at];
    if (real !== undefined) {
      const fields = xdr.ScVal.fromXDR(real.value, "base64").map() ?? [];
      const fakes = Array.from({ length: 300 }, (_, i) => {
        const id = xdr.ScVal.scvU64(new xdr.Uint64(BigInt(1000 + i)));
        const value = xdr.ScVal.scvMap(
          fields.map((f) =>
            f.key().sym().toString() === "id" ? new xdr.ScMapEntry({ key: f.key(), val: id }) : f,
          ),
        );
        return { ...real, value: value.toXDR("base64") };
      });
      events.splice(at, 0, ...fakes);
    }
    page.result.latestLedger = latestLedger;
    return new Response(JSON.stringify(page));
  }

  for (const [source, withheld] of [
    ["the second provider's events", { events: "first", secondReport: true }],
    ["the first provider's events", { events: "second", secondReport: true }],
    ["the second provider's report", { events: "both", secondReport: false }],
  ] as const) {
    it(`takes the ID from ${source} alone, once every provider's entry holds the deposit`, async () => {
      const { world, alice } = await hidden(withheld);
      for (let i = 0; i < 2; i++) {
        world.advance(3_600);
        world.fill(1);
        await alice.sync();
      }
      const [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "pending", source);
      assert.equal(deposit?.id, 1, source);
      assert.equal(deposit?.flag?.kind, "legal_hold", source);
    });
  }

  it("takes the ID from the second provider's events, and reads one of the hundreds the first makes up before it", async () => {
    const { world, alice, reads } = await hidden({ events: "none", secondReport: true }, true);
    world.advance(3_600);
    world.fill(1);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    // The first ID each provider's events give, on each provider.
    assert.equal(reads.keys, 2 * 2);
  });
});

describe("wallet: reads of the entry queue", () => {
  const second = "http://rpc2.test";
  const tooMany = (id: number): Response =>
    new Response(
      JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32602, message: "too many keys" } }),
    );

  it("read a few of the IDs an indexer lists for a deposit, and every deposit followed, though it lists hundreds", async () => {
    const world = await createWorld();
    let lagging = false;
    let flood = false;
    let keysRead = 0;
    const depositor = world.signer("depositor");
    const dropped = new Set<string>();
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      const provider = url.origin === RPC || url.origin === second;
      if (provider && body?.method === "getTransaction") {
        if (dropped.has(body.params.hash) || (url.origin === second && lagging)) {
          return rpcResult(body.id, { status: "NOT_FOUND", latestLedger: world.vault.ledger });
        }
      }
      if (provider && body !== undefined && readsQueue(body)) {
        if (body.params.keys.length > 200) return tooMany(body.id);
        keysRead += body.params.keys.length;
      }
      const res = await world.fetch(url.origin === second ? RPC : input, init);
      if (!flood || url.origin !== INDEXER || url.pathname !== "/v1/deposits") return res;
      // Three hundred made-up entries like the unnamed deposit, made after it and listed before it,
      // other depositors' entries of its amount, made with it and listed first, and the held
      // deposit refunded.
      const listed = (await res.json()) as { pending: Record<string, unknown>[] } & Record<
        string,
        unknown
      >;
      const mine = listed.pending.find((d) => d["id"] === 2) as Record<string, unknown>;
      const fakes = Array.from({ length: 300 }, (_, i) => ({
        ...mine,
        id: 1000 + i,
        created_at: (mine["created_at"] as number) + 60 * (i + 1),
      }));
      const others = Array.from({ length: 4 }, (_, i) => ({
        ...mine,
        id: 2000 + i,
        depositor: keypairFor(`other depositor ${i}`).publicKey(),
      }));
      const refunded = {
        id: 1,
        depositor: depositor.publicKey,
        amount: (10n * XLM).toString(),
        created_at: 1,
        outcome: "refunded",
        reason: 1,
        resolved_at: 1,
        leaf_index0: null,
        leaf_index1: null,
      };
      return new Response(
        JSON.stringify({
          ...listed,
          pending: [...others, ...fakes, ...listed.pending.filter((d) => d["id"] !== 1)],
          resolved: [...(listed["resolved"] as unknown[]), refunded],
        }),
      );
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 10n * XLM, depositor);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    await alice.sync();
    lagging = true;
    const unnamed = await alice.shield({ amount: 20n * XLM, signer: depositor });
    assert.equal(unnamed.depositId, undefined);
    lagging = false;
    // The app is closed for eight days; RPC keeps seven days of events and transactions.
    world.advance(8 * 86_400);
    world.rpc.oldestLedger = world.vault.ledger - 120_960;
    dropped.add(unnamed.txHash);
    flood = true;
    keysRead = 0;
    world.fill(1);
    await alice.sync();
    const [held, other] = await alice.deposits();
    assert.equal(held?.state, "pending");
    assert.equal(held?.flag?.kind, "legal_hold");
    assert.equal(held?.confirmed, true);
    assert.equal(other?.id, 2);
    assert.ok(keysRead <= 2 * (1 + 4), `${keysRead} keys read`);
  });

  it("follows every deposit in requests of at most 200 keys, each on its own", async () => {
    const world = await createWorld();
    const store = new MemoryStore();
    const wallet = await openWallet(world, 0, store);
    await shielded(wallet, 10n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    // Two hundred more deposits to follow, kept before it, as a wallet with many could have.
    const sealed = sealedState(store, world);
    const kept = (await loadState(sealed)) as WalletState;
    const own = kept.deposits[0] as Deposit;
    const others = Array.from({ length: 200 }, (_, i) => ({
      ...own,
      id: 1000 + i,
      commitments: [BigInt(i + 1), BigInt(i + 2)] as const,
    }));
    kept.deposits = [...others, own];
    await saveState(sealed, kept);
    // Every provider refuses a request of more than 200 keys, and the first refuses any request
    // that reads deposit 1000.
    const refused = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(world.vault.address).toScAddress(),
        key: xdr.ScVal.scvVec([
          xdr.ScVal.scvSymbol("Pending"),
          xdr.ScVal.scvU64(new xdr.Uint64(1000n)),
        ]),
        durability: xdr.ContractDataDurability.persistent(),
      }),
    ).toXDR("base64");
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body !== undefined && readsQueue(body)) {
        const keys = body.params.keys as string[];
        if (keys.length > 200 || (url.origin === RPC && keys.includes(refused))) {
          return tooMany(body.id);
        }
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, store, undefined, {
      secondRpcUrl: second,
    });
    await alice.sync();
    const deposit = (await alice.deposits()).find((d) => d.id === 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    assert.equal(deposit?.confirmed, true);
  });
  it("reads the deposits it follows before any candidate, in requests of at most 200 keys", async () => {
    const world = await createWorld();
    const store = new MemoryStore();
    const wallet = await openWallet(world, 0, store);
    await shielded(wallet, 10n * XLM, world.signer("depositor"));
    // Deposit 1 first, then 199 more deposits to follow, and one being submitted whose only
    // candidate is an entry the indexer makes up.
    const sealed = sealedState(store, world);
    const kept = (await loadState(sealed)) as WalletState;
    const own = kept.deposits[0] as Deposit;
    const others = Array.from({ length: 199 }, (_, i) => ({
      ...own,
      id: 1000 + i,
      commitments: [BigInt(i + 1), BigInt(i + 2)] as const,
    }));
    const unnamed = {
      ...own,
      id: undefined,
      amount: own.amount + 1n,
      state: "submitting" as const,
      txHash: undefined,
      commitments: [7n, 8n] as const,
    };
    kept.deposits = [own, ...others, unnamed];
    await saveState(sealed, kept);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    const candidate = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(world.vault.address).toScAddress(),
        key: xdr.ScVal.scvVec([
          xdr.ScVal.scvSymbol("Pending"),
          xdr.ScVal.scvU64(new xdr.Uint64(5000n)),
        ]),
        durability: xdr.ContractDataDurability.persistent(),
      }),
    ).toXDR("base64");
    // The first provider refuses any request that reads the made-up candidate.
    const indexer = rewritingFetch(world, {
      "/v1/deposits": (body) => {
        const pending = body["pending"] as Record<string, unknown>[];
        const first = pending.find((d) => d["id"] === 1) as Record<string, unknown>;
        const madeUp = { ...first, id: 5000, amount: unnamed.amount.toString() };
        return { ...body, pending: [...pending, madeUp] };
      },
    });
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (url.origin === RPC && body !== undefined && readsQueue(body)) {
        if ((body.params.keys as string[]).includes(candidate)) return tooMany(body.id);
      }
      return indexer(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, store, undefined, {
      secondRpcUrl: second,
    });
    await alice.sync();
    const deposit = (await alice.deposits()).find((d) => d.id === 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    assert.equal(deposit?.confirmed, true);
  });
});

describe("wallet: a deposit taken for failed", () => {
  it("is being submitted again once the vault's events show it made", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    let busy = false;
    let shieldHash: string | undefined;
    let answered = false;
    // Both providers deny the shield's transaction once the first has answered the shield's own
    // wait for it, and cannot answer reads of events while busy; the indexer lists no deposit.
    const indexer = rewritingFetch(world, { "/v1/deposits": (body) => ({ ...body, pending: [] }) });
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body?.method === "sendTransaction") {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        shieldHash = tx.hash().toString("hex");
      }
      const denied = body?.method === "getTransaction" && body.params.hash === shieldHash;
      if (denied && url.origin === RPC && !answered) {
        answered = true;
        return world.fetch(input, init);
      }
      if (denied) {
        return rpcResult(body.id, {
          status: "NOT_FOUND",
          latestLedger: world.vault.ledger,
          oldestLedger: 1,
        });
      }
      if (busy && body?.method === "getEvents") return busyReply(body.id);
      return indexer(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const receipt = await alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") });
    assert.equal(receipt.depositId, undefined);
    world.advance(121 * 5);
    busy = true;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "failed");
    busy = false;
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
  });

  // A wallet whose only deposit is kept as failed and without its ID, as a sync that every provider
  // deceived would have left it, past the ledgers whose events show it made.
  async function keptFailed(world: Awaited<ReturnType<typeof createWorld>>) {
    const store = new MemoryStore();
    const alice = await openWallet(world, 0, store);
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    await alice.sync();
    const sealed = sealedState(store, world);
    const kept = (await loadState(sealed)) as WalletState;
    (kept.deposits[0] as Deposit).state = "failed";
    (kept.deposits[0] as Deposit).id = undefined;
    await saveState(sealed, kept);
    return openWallet(world, 0, store);
  }

  it("takes the ID the indexer gives once every provider's entry under it holds the deposit", async () => {
    const world = await createWorld();
    const alice = await keptFailed(world);
    world.fill(1);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
  });

  it("is admitted once its notes are in the confirmed tree", async () => {
    const world = await createWorld();
    const store = new MemoryStore();
    const alice = await openWallet(world, 0, store);
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    // A deposit kept as failed, as a sync that every provider deceived would have left it.
    const sealed = sealedState(store, world);
    const kept = (await loadState(sealed)) as WalletState;
    (kept.deposits[0] as Deposit).state = "failed";
    (kept.deposits[0] as Deposit).id = undefined;
    await saveState(sealed, kept);
    const reopened = await openWallet(world, 0, store);
    world.advance(3_601);
    world.admitAll();
    await reopened.sync();
    const [deposit] = await reopened.deposits();
    assert.equal(deposit?.state, "admitted");
    assert.equal(deposit?.confirmed, true);
  });
});

describe("wallet: a shield no source can tell of any more", () => {
  const second = "http://rpc2.test";

  // The vault function a transaction envelope calls.
  const fnOf = (envelope: string): string => {
    const op = (TransactionBuilder.fromXDR(envelope, Networks.TESTNET) as Transaction)
      .operations[0];
    return op?.type === "invokeHostFunction"
      ? op.func.invokeContract().functionName().toString()
      : "";
  };

  it("is unresolved once the network dropped it and retention passed, and holds no later shield back", async () => {
    const world = await createWorld();
    let drop = true;
    const dropped = new Set<string>();
    // The first provider takes the shield's envelope on and drops it; the time bound passes while
    // the wallet waits for it.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (
        url.origin === RPC &&
        drop &&
        body?.method === "sendTransaction" &&
        fnOf(body.params.transaction) === "shield"
      ) {
        drop = false;
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        const hash = tx.hash().toString("hex");
        dropped.add(hash);
        return rpcResult(body.id, { status: "PENDING", hash, latestLedger: world.vault.ledger });
      }
      if (body?.method === "getTransaction" && dropped.has(body.params.hash)) world.advance(400);
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const depositor = world.signer("depositor");
    await assert.rejects(alice.shield({ amount: 100n * XLM, signer: depositor }));
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    // Eight days pass with the app closed; RPC keeps seven.
    world.advance(8 * 86_400);
    world.rpc.oldestLedger = world.vault.ledger - 120_960;
    world.fill(1);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "unresolved");
    assert.equal((await alice.balance()).pendingDeposits, 0n);
    const again = await alice.shield({ amount: 100n * XLM, signer: depositor });
    assert.equal(again.depositId, 1);
  });

  // A wallet with two providers whose shield never lands, or lands without the second provider
  // reporting its transaction in time, and an indexer that lists no deposit. Past the deadline, no
  // provider holds the transaction any more, though both still serve the vault's events, and
  // neither lists events in the first sync after.
  async function forgottenShield(lands: boolean) {
    const world = await createWorld();
    let shieldHash: string | undefined;
    let shielding = true;
    let forgotten = false;
    let busy = false;
    const indexer = rewritingFetch(world, { "/v1/deposits": (body) => ({ ...body, pending: [] }) });
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body?.method === "sendTransaction" && shieldHash === undefined) {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        shieldHash = tx.hash().toString("hex");
        if (!lands) {
          return rpcResult(body.id, {
            status: "ERROR",
            hash: shieldHash,
            latestLedger: world.vault.ledger,
          });
        }
      }
      const asked = body?.method === "getTransaction" && body.params.hash === shieldHash;
      if (asked && ((shielding && url.origin === second) || forgotten)) {
        return rpcResult(body.id, {
          status: "NOT_FOUND",
          latestLedger: world.vault.ledger,
          oldestLedger: world.vault.ledger,
        });
      }
      if (busy && body?.method === "getEvents") return busyReply(body.id);
      return indexer(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await alice
      .shield({ amount: 100n * XLM, signer: world.signer("depositor") })
      .catch(() => undefined);
    shielding = false;
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    world.advance(121 * 5);
    forgotten = true;
    busy = true;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "unresolved");
    busy = false;
    world.fill(1);
    await alice.sync();
    return (await alice.deposits())[0];
  }

  it("takes an unresolved deposit for failed once a recheck shows no deposit of it up to its deadline", async () => {
    const deposit = await forgottenShield(false);
    assert.equal(deposit?.state, "failed");
  });

  it("follows an unresolved deposit again once a recheck shows it made", async () => {
    const deposit = await forgottenShield(true);
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
  });

  it("stays submitting while one provider still holds the ledgers it could have been made in", async () => {
    const world = await createWorld();
    let shieldHash: string | undefined;
    // The shield never lands; the first provider no longer holds its ledgers, nor lists events,
    // while the second holds them all.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body?.method === "sendTransaction" && shieldHash === undefined) {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        shieldHash = tx.hash().toString("hex");
        return rpcResult(body.id, { status: "ERROR", hash: shieldHash, latestLedger: 1 });
      }
      const asked = body?.method === "getTransaction" && body.params.hash === shieldHash;
      if (asked && url.origin === RPC) {
        return rpcResult(body.id, {
          status: "NOT_FOUND",
          latestLedger: world.vault.ledger,
          oldestLedger: world.vault.ledger,
        });
      }
      if (url.origin === RPC && body?.method === "getEvents") return busyReply(body.id);
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await assert.rejects(alice.shield({ amount: 100n * XLM, signer: world.signer("depositor") }));
    world.advance(121 * 5);
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "submitting");
  });

  it("follows an unresolved deposit again once a source shows it landed", async () => {
    const world = await createWorld();
    let shieldHash: string | undefined;
    let shielding = true;
    let forgotten = false;
    let hidden = true;
    // The second provider lags behind the shield's transaction, until neither holds it any more,
    // and the indexer lists no deposit while hidden.
    const indexer = rewritingFetch(world, {
      "/v1/deposits": (body) => (hidden ? { ...body, pending: [] } : body),
    });
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body?.method === "sendTransaction") {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        shieldHash ??= tx.hash().toString("hex");
      }
      const asked = body?.method === "getTransaction" && body.params.hash === shieldHash;
      if (asked && ((shielding && url.origin === second) || forgotten)) {
        return rpcResult(body.id, {
          status: "NOT_FOUND",
          latestLedger: world.vault.ledger,
          oldestLedger: world.rpc.oldestLedger,
        });
      }
      return indexer(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const receipt = await alice.shield({ amount: 100n * XLM, signer: world.signer("depositor") });
    shielding = false;
    assert.equal(receipt.depositId, undefined);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    world.advance(8 * 86_400);
    world.rpc.oldestLedger = world.vault.ledger - 120_960;
    forgotten = true;
    world.fill(1);
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "unresolved");
    hidden = false;
    world.fill(1);
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    assert.equal((await alice.balance()).pendingDeposits, 100n * XLM);
  });
});

describe("wallet: deposits seen through two RPC providers", () => {
  it("moves a deposit along only on what every RPC provider shows of it", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    let busy = false;
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body =
        init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      if (url.origin === second) {
        if (busy && (body?.method === "getEvents" || readsQueue(body ?? {}))) {
          const error = { code: -32603, message: "busy" };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error }));
        }
        return world.fetch(RPC, init);
      }
      // The first provider reports every transaction as failed.
      if (url.origin === RPC && body?.method === "getTransaction") {
        const result = { status: "FAILED", latestLedger: world.vault.ledger };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
      }
      return world.fetch(input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await assert.rejects(
      alice.shield({ amount: 10n * XLM, signer: world.signer("alice depositor") }),
      isError("transaction_failed"),
    );
    // The deposit's event cannot be checked against the second provider, which reports the
    // transaction as a success and cannot answer reads of the entry queue, to verify an ID under.
    busy = true;
    world.indexer.down = true;
    assert.equal((await alice.sync()).crossChecked, false);
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "submitting");
    busy = false;
    world.indexer.down = false;
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
  });
});

describe("wallet: a deposit's ID", () => {
  it("is taken from the shield only as every RPC provider reports it, and never shows another deposit", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    let lying = false;
    // While lying, the first provider reports every deposit's transaction as making deposit 1.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      if (url.origin === second) return world.fetch(RPC, init);
      const res = await world.fetch(input, init);
      const body =
        init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      if (!lying || url.origin !== RPC || body?.method !== "getTransaction") return res;
      const reply = await res.json();
      if (reply.result?.status !== "SUCCESS") return new Response(JSON.stringify(reply));
      const meta = xdr.TransactionMeta.fromXDR(reply.result.resultMetaXdr, "base64");
      meta
        .v4()
        .sorobanMeta()
        ?.returnValue(xdr.ScVal.scvU64(new xdr.Uint64(1n)));
      reply.result.resultMetaXdr = meta.toXDR("base64");
      return new Response(JSON.stringify(reply));
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    // Someone else's deposit 1, which screening flagged.
    const other = await openWallet(world, 1);
    const { depositId: theirs } = await shielded(other, 50n * XLM, world.signer("someone"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(theirs, 1));
    lying = true;
    const receipt = await alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") });
    assert.equal(receipt.depositId, undefined);
    let [mine] = await alice.deposits();
    assert.equal(mine?.state, "submitting");
    assert.equal(mine?.id, undefined);
    await alice.sync();
    [mine] = await alice.deposits();
    assert.equal(mine?.state, "pending");
    assert.equal(mine?.id, 2);
    assert.equal(mine?.flag, undefined);
  });

  it("is taken from the shield once a provider that lags reports it within half a minute", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    let asked = 0;
    let first = 0;
    // The second provider has not taken in the deposit's ledger the first three times it is asked.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body =
        init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      if (url.origin === RPC && body?.method === "getTransaction") first++;
      if (url.origin === second && body?.method === "getTransaction" && ++asked <= 3) {
        const result = { status: "NOT_FOUND", latestLedger: world.vault.ledger };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const receipt = await alice.shield({ amount: 10n * XLM, signer: world.signer("depositor") });
    assert.equal(receipt.depositId, 1);
    assert.equal(asked, 4);
    // The first provider, which held the transaction at once, is not asked again.
    assert.equal(first, 2);
  });

  it("takes the indexer's account of a deposit only for its own depositor and amount", async () => {
    const world = await createWorld();
    let forged: Record<string, unknown> = {};
    // RPC cannot answer reads of the entry queue, so the indexer's account is all there is.
    let busy = true;
    const indexer = rewritingFetch(world, {
      "/v1/deposits": (body) => {
        const pending = body["pending"] as Record<string, unknown>[];
        return { ...body, pending: pending.map((d) => ({ ...d, ...forged })) };
      },
    });
    const fetch: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (busy && body !== undefined && readsQueue(body)) return busyReply(body.id);
      return indexer(input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    const { depositId } = await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 1));
    for (const field of [{ amount: "1" }, { depositor: world.signer("someone").publicKey }]) {
      forged = field;
      await alice.sync();
      const [mine] = await alice.deposits();
      assert.equal(mine?.flag, undefined);
    }
    forged = {};
    await alice.sync();
    let [mine] = await alice.deposits();
    assert.equal(mine?.flag?.reason, 1);
    assert.equal(mine?.confirmed, false);
    busy = false;
    await alice.sync();
    [mine] = await alice.deposits();
    assert.equal(mine?.flag?.reason, 1);
    assert.equal(mine?.confirmed, true);
  });
});

describe("wallet: a deposit whose ID the RPC providers did not report alike at once", () => {
  const second = "http://rpc2.test";

  // A wallet whose second provider has not yet taken in the ledger of the deposit it makes, so the
  // shield returns no ID; then neither provider holds that transaction any more. While `queue` is
  // "busy" the second provider fails its reads of the entry queue, and while it is "behind" it
  // shows no entry there.
  async function lagged(world: Awaited<ReturnType<typeof createWorld>>) {
    let lagging = true;
    const secondProvider = { queue: "honest" as "honest" | "busy" | "behind" };
    const dropped = new Set<string>();
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body =
        init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      if (url.origin === second && secondProvider.queue !== "honest" && readsQueue(body ?? {})) {
        const reply =
          secondProvider.queue === "busy"
            ? { error: { code: -32603, message: "busy" } }
            : { result: { entries: [], latestLedger: world.vault.ledger } };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, ...reply }));
      }
      if ((url.origin === RPC || url.origin === second) && body?.method === "getTransaction") {
        const hash = body.params.hash as string;
        if (dropped.has(hash) || (url.origin === second && lagging)) {
          const result = { status: "NOT_FOUND", latestLedger: world.vault.ledger };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
        }
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const depositor = world.signer("depositor");
    const receipt = await alice.shield({ amount: 100n * XLM, signer: depositor });
    assert.equal(receipt.depositId, undefined);
    lagging = false;
    dropped.add(receipt.txHash);
    return { alice, depositor, second: secondProvider };
  }

  // Eight days pass with the app closed, longer than RPC keeps events and transactions.
  function closedForEightDays(world: Awaited<ReturnType<typeof createWorld>>): void {
    world.advance(8 * 86_400);
    world.rpc.oldestLedger = world.vault.ledger - 120_960;
  }

  it("is admitted once its notes are in the confirmed tree, and no longer counts as pending", async () => {
    const world = await createWorld();
    const { alice } = await lagged(world);
    closedForEightDays(world);
    world.admitAll();
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
    assert.equal(deposit?.confirmed, true);
    const balance = await alice.balance();
    assert.equal(balance.spendable, 100n * XLM);
    assert.equal(balance.pendingDeposits, 0n);
  });

  it("takes the ID the indexer gives once every provider's entry under it holds the deposit", async () => {
    const world = await createWorld();
    const { alice } = await lagged(world);
    closedForEightDays(world);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.flag?.kind, "legal_hold");
    const entry = world.vault.pending.get(1);
    assert.equal(deposit?.earliestAdmission, Number(entry?.createdAt) + Number(entry?.delay));
    assert.equal(deposit?.confirmed, true);
  });

  it("takes the ID the indexer gives only on every provider's entry under it", async () => {
    const world = await createWorld();
    const { alice, second: provider } = await lagged(world);
    closedForEightDays(world);
    for (const queue of ["busy", "behind"] as const) {
      provider.queue = queue;
      await alice.sync();
      assert.equal((await alice.deposits())[0]?.state, "submitting", queue);
    }
    // An entry under the ID with another commitment is not this deposit's.
    const entry = world.vault.pending.get(1) as { commitments: [bigint, bigint] };
    const commitments = entry.commitments;
    entry.commitments = [commitments[0], commitments[1] + 1n];
    provider.queue = "honest";
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    entry.commitments = commitments;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.id, 1);
  });

  it("takes no ID whose entry holds another deposit of the same depositor and amount", async () => {
    const world = await createWorld();
    const other = await openWallet(world, 1);
    await shielded(other, 100n * XLM, world.signer("depositor"));
    const { alice } = await lagged(world);
    closedForEightDays(world);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.id, 2);
    assert.equal(deposit?.state, "pending");
  });

  it("takes the ID a refund names once every provider's entry under it holds the deposit, and no other", async () => {
    const world = await createWorld();
    const other = await openWallet(world, 1);
    const theirs = await shielded(other, 100n * XLM, world.signer("depositor"));
    const { alice, depositor } = await lagged(world);
    // A cancel of the other wallet's deposit names no ID of this one.
    await alice.cancelDeposit(theirs.depositId, depositor);
    assert.equal((await alice.deposits())[0]?.state, "submitting");
    world.rpc.run("ab".repeat(32), () => world.vault.flag(2, 1));
    world.advance(86_400);
    await alice.refundDeposit(2, world.signer("anyone"));
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.id, 2);
    assert.equal(deposit?.state, "refunded");
  });

  it("takes the ID a cancel names once every provider's entry under it holds the deposit", async () => {
    const world = await createWorld();
    const { alice, depositor } = await lagged(world);
    await alice.cancelDeposit(1, depositor);
    assert.equal(world.vault.pending.has(1), false);
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.id, 1);
    assert.equal(deposit?.state, "cancelled");
    assert.equal((await alice.balance()).pendingDeposits, 0n);
  });
});

describe("wallet: deposit status the indexer alone gives", () => {
  // A wallet whose indexer gives every pending deposit the resolution `lie` while it is set, and
  // whose RPC cannot answer reads of the entry queue while `busy` is.
  async function lied() {
    const world = await createWorld();
    const control: { lie: "refunded" | "admitted" | undefined; busy: boolean } = {
      lie: undefined,
      busy: false,
    };
    const indexer = rewritingFetch(world, {
      "/v1/deposits": (body) => {
        if (control.lie === undefined) return body;
        const pending = body["pending"] as Record<string, unknown>[];
        return {
          ...body,
          pending: [],
          resolved: pending.map((d) => ({ ...d, outcome: control.lie, reason: 1, resolved_at: 1 })),
        };
      },
    });
    const fetch: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (control.busy && body !== undefined && readsQueue(body)) return busyReply(body.id);
      return indexer(input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    return { world, alice, control };
  }

  it("is shown as unconfirmed, and the confirmed tree outweighs it", async () => {
    const { world, alice, control } = await lied();
    const depositor = world.signer("depositor");
    const byId = async () => new Map((await alice.deposits()).map((d) => [d.id, d]));
    const first = await shielded(alice, 10n * XLM, depositor);
    assert.equal((await byId()).get(first.depositId)?.confirmed, true);
    control.lie = "refunded";
    control.busy = true;
    await alice.sync();
    let deposits = await byId();
    assert.equal(deposits.get(first.depositId)?.state, "refunded");
    assert.equal(deposits.get(first.depositId)?.confirmed, false);
    control.lie = undefined;
    const second = await shielded(alice, 20n * XLM, depositor);
    assert.equal((await byId()).get(second.depositId)?.confirmed, true);
    await alice.sync();
    deposits = await byId();
    assert.equal(deposits.get(second.depositId)?.state, "pending");
    assert.equal(deposits.get(second.depositId)?.attested, false);
    assert.equal(deposits.get(second.depositId)?.confirmed, false);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    deposits = await byId();
    for (const { depositId } of [first, second]) {
      assert.equal(deposits.get(depositId)?.state, "admitted");
      assert.equal(deposits.get(depositId)?.confirmed, true);
    }
  });

  it("gives way to every provider's entry in the entry queue, which shows the deposit still held", async () => {
    for (const lie of ["refunded", "admitted"] as const) {
      const { world, alice, control } = await lied();
      const { depositId } = await shielded(alice, 10n * XLM, world.signer("depositor"));
      world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 100));
      control.lie = lie;
      control.busy = true;
      await alice.sync();
      let [deposit] = await alice.deposits();
      assert.equal(deposit?.state, lie);
      assert.equal(deposit?.confirmed, false);
      // The indexer lists the deposit again, while RPC still cannot answer.
      control.lie = undefined;
      await alice.sync();
      [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "pending");
      assert.equal(deposit?.confirmed, false);
      // The indexer lies again; the entry queue every provider reads has the final word.
      control.lie = lie;
      control.busy = false;
      world.advance(3 * 86_400);
      await alice.sync();
      [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "pending");
      assert.equal(deposit?.flag?.kind, "legal_hold");
      assert.equal(deposit?.attested, false);
      assert.equal(
        deposit?.earliestAdmission,
        Number(world.vault.pending.get(1)?.createdAt) + 3_600,
      );
      assert.equal(deposit?.confirmed, true);
    }
  });
});

describe("wallet: a cancel or refund every provider does not report", () => {
  const second = "http://rpc2.test";

  it("leaves a deposit whose cancel a first provider made up to the entry queue", async () => {
    const world = await createWorld();
    const swallowed = new Set<string>();
    // The first provider takes no cancel to the network, yet reports it a success.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (url.origin === RPC && body?.method === "sendTransaction") {
        const tx = TransactionBuilder.fromXDR(body.params.transaction, Networks.TESTNET);
        const op = (tx as Transaction).operations[0];
        if (
          op?.type === "invokeHostFunction" &&
          op.func.invokeContract().functionName().toString() === "cancel"
        ) {
          const hash = tx.hash().toString("hex");
          swallowed.add(hash);
          const result = { status: "PENDING", hash, latestLedger: world.vault.ledger };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
        }
      }
      if (
        url.origin === RPC &&
        body?.method === "getTransaction" &&
        swallowed.has(body.params.hash)
      ) {
        const ledger = world.vault.ledger;
        const result = { status: "SUCCESS", ledger, latestLedger: ledger };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const depositor = world.signer("depositor");
    const { depositId } = await shielded(alice, 10n * XLM, depositor);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 100));
    await alice.cancelDeposit(depositId, depositor);
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "cancelled");
    assert.equal(deposit?.confirmed, false);
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(world.vault.pending.has(depositId), true);
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.flag?.kind, "legal_hold");
    assert.equal(deposit?.confirmed, true);
  });

  it("takes a deposit it cancelled, once gone from the entry queue and not in the confirmed tree, as cancelled, for good", async () => {
    const world = await createWorld();
    let hiding = false;
    let queueReads = 0;
    // While hiding, the second provider reports no transaction at all.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body !== undefined && readsQueue(body)) queueReads++;
      if (hiding && url.origin === second && body?.method === "getTransaction") {
        const result = { status: "NOT_FOUND", latestLedger: world.vault.ledger };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const depositor = world.signer("depositor");
    const { depositId } = await shielded(alice, 10n * XLM, depositor);
    hiding = true;
    await alice.cancelDeposit(depositId, depositor);
    hiding = false;
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.confirmed, false);
    // Past its proof's deadline, by which the deposit was made.
    world.advance(121 * 5);
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "cancelled");
    assert.equal(deposit?.refundKind, "cancelled");
    assert.equal(deposit?.confirmed, true);
    // Every source confirmed it, so no later sync reads the entry queue for it.
    queueReads = 0;
    world.advance(60);
    await alice.sync();
    assert.equal(queueReads, 0);
  });
});

describe("wallet: a deposit gone from the entry queue", () => {
  const second = "http://rpc2.test";

  // A wallet with two providers, whose reads of the entry queue `answer` replaces, given the
  // provider, with no entry as of the ledger it returns, while it returns one.
  async function readsOfQueue(
    world: Awaited<ReturnType<typeof createWorld>>,
    answer: (provider: string) => number | undefined,
  ) {
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      const ledger = body !== undefined && readsQueue(body) ? answer(url.origin) : undefined;
      if (ledger !== undefined) return rpcResult(body.id, { entries: [], latestLedger: ledger });
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    return openWallet({ ...world, fetch }, 0, undefined, undefined, { secondRpcUrl: second });
  }

  it("is not gone on reads of providers behind the ledger it was last shown at", async () => {
    // Both providers answer from a ledger before the deposit, or the first claims it gone at the
    // latest ledger while the second answers from before it.
    for (const lying of [false, true]) {
      const world = await createWorld();
      let hideAt: number | undefined;
      const alice = await readsOfQueue(world, (provider) =>
        hideAt === undefined ? undefined : lying && provider === RPC ? world.vault.ledger : hideAt,
      );
      const before = world.vault.ledger;
      const { depositId } = await shielded(alice, 100n * XLM, world.signer("depositor"));
      world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 100));
      world.advance(121 * 5);
      world.fill(1);
      await alice.sync();
      hideAt = before;
      world.fill(1);
      await alice.sync();
      hideAt = undefined;
      for (let i = 0; i < 3; i++) {
        world.fill(1);
        await alice.sync();
      }
      const [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "pending");
      assert.equal(deposit?.flag?.kind, "legal_hold");
      assert.equal(deposit?.confirmed, true);
    }
  });

  it("is not gone on reads from before its proof's deadline, though no provider showed it yet", async () => {
    const world = await createWorld();
    let hideAt: number | undefined;
    const alice = await readsOfQueue(world, () => hideAt);
    hideAt = world.vault.ledger;
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    await alice.sync();
    assert.notEqual((await alice.deposits())[0]?.state, "refunded");
  });

  it("is not gone on reads from before the ledger it was last shown at, past its deadline", async () => {
    const world = await createWorld();
    let hideAt: number | undefined;
    const alice = await readsOfQueue(world, () => hideAt);
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.advance(121 * 5);
    world.fill(1);
    await alice.sync();
    hideAt = world.vault.ledger - 1;
    world.fill(1);
    await alice.sync();
    assert.notEqual((await alice.deposits())[0]?.state, "refunded");
  });

  it("is settled only by a sync whose reads still show it gone", async () => {
    const world = await createWorld();
    let mode: "gone" | "busy" | "honest" = "honest";
    let goneLedger = 0;
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body !== undefined && readsQueue(body)) {
        if (mode === "gone") return rpcResult(body.id, { entries: [], latestLedger: goneLedger });
        if (mode === "busy" && url.origin === second) return busyReply(body.id);
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.advance(121 * 5);
    await alice.sync();
    // Both claim it gone as of a ledger the tree has not reached; then the tree passes it while
    // the second provider cannot answer.
    mode = "gone";
    goneLedger = world.vault.ledger + 50;
    await alice.sync();
    mode = "busy";
    for (let i = 0; i < 60; i++) world.fill(1);
    await alice.sync();
    assert.notEqual((await alice.deposits())[0]?.state, "refunded");
    mode = "honest";
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "pending");
  });

  it("is not gone while one provider shows it, though another provider once answered from behind it", async () => {
    const world = await createWorld();
    let firstLies = false;
    let secondStaleAt: number | undefined;
    let firstLedger = 0;
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body !== undefined && readsQueue(body)) {
        if (url.origin === RPC && firstLies) {
          return rpcResult(body.id, { entries: [], latestLedger: firstLedger });
        }
        if (url.origin === second && secondStaleAt !== undefined) {
          const stale = secondStaleAt;
          secondStaleAt = undefined;
          return rpcResult(body.id, { entries: [], latestLedger: stale });
        }
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const before = world.vault.ledger;
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    await alice.sync();
    // The first provider claims the deposit gone as of a ledger past the wallet's tree, while the
    // second answers once from a node behind the deposit, then shows it again.
    firstLies = true;
    firstLedger = world.vault.ledger + 50;
    secondStaleAt = before;
    await alice.sync();
    for (let i = 0; i < 60; i++) world.fill(1);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.flag?.kind, "legal_hold");
  });

  it("is not gone once every provider showed it again, while they then disagree", async () => {
    const world = await createWorld();
    let mode: "gone" | "split" | "honest" = "honest";
    let goneLedger = 0;
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      const split = mode === "split" && url.origin === RPC;
      if (body !== undefined && readsQueue(body) && (mode === "gone" || split)) {
        return rpcResult(body.id, { entries: [], latestLedger: goneLedger });
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 100));
    world.advance(121 * 5);
    await alice.sync();
    // Both show it gone as of a ledger the tree has not reached; then both show it again.
    mode = "gone";
    goneLedger = world.vault.ledger + 50;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.confirmed, false);
    mode = "honest";
    await alice.sync();
    // Then they disagree while the tree passes the old ledger.
    mode = "split";
    goneLedger = world.vault.ledger;
    for (let i = 0; i < 60; i++) world.fill(1);
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.state, "pending");
  });

  it("is gone by the ledger of the read that shows it gone, not by one a later read undid", async () => {
    // The second provider shows it again while the first still claims it gone, or both do.
    for (const undone of ["split", "honest"] as const) {
      const world = await createWorld();
      let mode: "gone" | "split" | "honest" = "honest";
      let goneLedger = 0;
      let admitting = false;
      const fetch: FetchLike = async (input, init) => {
        const url = new URL(input);
        const body = bodyOf(init);
        if (body !== undefined && readsQueue(body)) {
          const split = mode === "split" && url.origin === RPC;
          if (mode === "gone" || split) {
            return rpcResult(body.id, { entries: [], latestLedger: goneLedger });
          }
          if (admitting) {
            admitting = false;
            world.admitAll();
          }
        }
        return world.fetch(url.origin === second ? RPC : input, init);
      };
      const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
        secondRpcUrl: second,
      });
      await shielded(alice, 10n * XLM, world.signer("depositor"));
      world.advance(121 * 5);
      await alice.sync();
      mode = "gone";
      goneLedger = world.vault.ledger + 50;
      await alice.sync();
      mode = undone;
      await alice.sync();
      mode = "honest";
      // The tree passes that ledger, and the deposit is admitted after a sync's views, before its
      // reads of the entry queue.
      for (let i = 0; i < 60; i++) world.fill(1);
      world.advance(3_601);
      admitting = true;
      await alice.sync();
      let [deposit] = await alice.deposits();
      assert.notEqual(deposit?.state, "refunded", undone);
      await alice.sync();
      [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "admitted", undone);
    }
  });

  // A wallet whose deposit 1 is flagged and then refunded, with the indexer down, and whose first
  // provider labels its reads of one sync a million ledgers past the chain's: its read of the entry
  // queue while the deposit is still there, or once it is gone, and with `views`, its view of the
  // vault too.
  async function inflated(when: "seen" | "gone", views: boolean) {
    const world = await createWorld();
    let inflate = false;
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      const res = await world.fetch(url.origin === second ? RPC : input, init);
      const read = body !== undefined && (readsQueue(body) || (views && readsView(body)));
      if (!inflate || url.origin !== RPC || !read) return res;
      if (readsQueue(body)) inflate = false;
      const reply = (await res.json()) as { result: { latestLedger: number } };
      reply.result.latestLedger = world.vault.ledger + 1_000_000;
      return new Response(JSON.stringify(reply));
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 1));
    world.indexer.down = true;
    await alice.sync();
    if (when === "seen") {
      inflate = true;
      world.fill(1);
      await alice.sync();
    }
    world.advance(86_400);
    world.rpc.run("ac".repeat(32), () => world.vault.refund(1));
    if (when === "gone") inflate = true;
    for (let i = 0; i < 2; i++) {
      world.fill(1);
      await alice.sync();
    }
    return alice;
  }

  for (const [when, views] of [
    ["seen", false],
    ["seen", true],
    ["gone", false],
    ["gone", true],
  ] as const) {
    const label = `${when}${views ? ", with the view of the vault," : ""}`;
    it(`settles a refund though one read showed it ${label} at a ledger the chain has not reached`, async () => {
      const alice = await inflated(when, views);
      const [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "refunded", label);
      assert.equal(deposit?.refundKind, "refused", label);
      assert.equal(deposit?.confirmed, true, label);
      assert.equal((await alice.balance()).pendingDeposits, 0n, label);
    });
  }

  it("is no longer confirmed while every provider shows no entry, before it counts as gone", async () => {
    const world = await createWorld();
    let staleAt: number | undefined;
    const alice = await readsOfQueue(world, () => staleAt);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.advance(121 * 5);
    // Only the chain speaks.
    world.indexer.down = true;
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.confirmed, true);
    // Both providers answer as of the ledger the deposit was last shown at.
    staleAt = world.vault.ledger;
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.confirmed, false);
    staleAt = undefined;
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.confirmed, true);
  });

  it("settles a refund though the read that found its ID showed it at a ledger the chain has not reached", async () => {
    const world = await createWorld();
    let hiding = true;
    let inflate = false;
    // While hiding, the second provider neither reports the shield's transaction nor lists events,
    // so the deposit's ID comes from a candidate; the first provider labels one read of the entry
    // queue a million ledgers past the chain's.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (hiding && url.origin === second && body?.method === "getTransaction") {
        return rpcResult(body.id, { status: "NOT_FOUND", latestLedger: world.vault.ledger });
      }
      if (hiding && url.origin === second && body?.method === "getEvents") {
        return busyReply(body.id);
      }
      const res = await world.fetch(url.origin === second ? RPC : input, init);
      if (!inflate || url.origin !== RPC || body === undefined || !readsQueue(body)) return res;
      inflate = false;
      const reply = (await res.json()) as { result: { latestLedger: number } };
      reply.result.latestLedger = world.vault.ledger + 1_000_000;
      return new Response(JSON.stringify(reply));
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    const receipt = await alice.shield({ amount: 100n * XLM, signer: world.signer("depositor") });
    assert.equal(receipt.depositId, undefined);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(1, 1));
    world.indexer.down = true;
    inflate = true;
    await alice.sync();
    hiding = false;
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.id, 1);
    world.advance(86_400);
    world.rpc.run("ac".repeat(32), () => world.vault.refund(1));
    for (let i = 0; i < 2; i++) {
      world.fill(1);
      await alice.sync();
    }
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "refunded");
    assert.equal(deposit?.confirmed, true);
  });

  it("is not gone while one provider shows it at a ledger past the sync's views, whatever the others show", async () => {
    const world = await createWorld();
    let lying = false;
    // While lying, the second provider shows no entry, and the chain moves on by a ledger before the
    // first provider answers a read of the entry queue.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (lying && body !== undefined && readsQueue(body)) {
        if (url.origin === second) {
          return rpcResult(body.id, { entries: [], latestLedger: world.vault.ledger });
        }
        world.fill(1);
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.indexer.down = true;
    world.advance(121 * 5);
    await alice.sync();
    lying = true;
    for (let i = 0; i < 3; i++) {
      world.advance(60);
      await alice.sync();
      const [deposit] = await alice.deposits();
      assert.equal(deposit?.state, "pending");
    }
  });

  it("went back to its depositor when its notes are not in the confirmed tree of a later ledger", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const { depositId } = await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 1));
    await alice.sync();
    // Refunded by someone else, while no indexer gives the deposit's resolution.
    world.advance(86_400);
    world.rpc.run("ac".repeat(32), () => world.vault.refund(depositId));
    world.indexer.down = true;
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "refunded");
    assert.equal(deposit?.refundKind, "refused");
    assert.equal(deposit?.confirmed, true);
  });

  it("waits for the confirmed tree of the latest ledger any provider showed the deposit gone at", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    let reading = false;
    // The first provider shows the entry queue without the deposit while it is still there; the
    // deposit is admitted before the second provider reads the queue.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (reading && body !== undefined && readsQueue(body)) {
        if (url.origin === RPC) {
          const result = { entries: [], latestLedger: world.vault.ledger };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
        }
        reading = false;
        world.admitAll();
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.advance(3_601);
    reading = true;
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.notEqual(deposit?.state, "refunded");
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
    assert.equal(deposit?.confirmed, true);
  });

  // A fetch that answers the vault reads of a sync, while `stale` names a ledger for a provider,
  // with what the vault showed when `capture` was last called, as of that ledger.
  function staleViews(world: Awaited<ReturnType<typeof createWorld>>, second: string) {
    const nextLeaf = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("NextLeaf")]);
    const isView = (body: { method?: string; params?: { keys?: string[] } }): boolean =>
      body.method === "getLedgerEntries" &&
      (body.params?.keys ?? []).some((k) => {
        const key = xdr.LedgerKey.fromXDR(k, "base64");
        return (
          key.switch().name === "contractData" &&
          key.contractData().key().toXDR("base64") === nextLeaf.toXDR("base64")
        );
      });
    let captured: Record<string, unknown> | undefined;
    const control = {
      stale: new Map<string, number>(),
      capture: async () => {
        const keys = (await lastView)?.params.keys;
        const res = await world.fetch(RPC, {
          method: "POST",
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 0,
            method: "getLedgerEntries",
            params: { keys },
          }),
        });
        captured = ((await res.json()) as { result: Record<string, unknown> }).result;
      },
    };
    let lastView: Promise<{ params: { keys: string[] } } | undefined> = Promise.resolve(undefined);
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      if (body !== undefined && isView(body)) {
        lastView = Promise.resolve(body);
        const ledger = control.stale.get(url.origin);
        if (ledger !== undefined && captured !== undefined) {
          const result = { ...captured, latestLedger: ledger };
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
        }
      }
      return world.fetch(url.origin === second ? RPC : input, init);
    };
    return { fetch, control };
  }

  it("never takes a deposit gone from the queue for refunded on a tree an indexer that lags left short", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    await alice.sync();
    world.advance(3_601);
    // The indexer serves the leaves, and is complete to the ledgers, from before the admission.
    world.indexer.leafLimit = world.vault.tree.leafCount;
    world.indexer.completeTo = world.vault.ledger;
    world.admitAll();
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.notEqual(deposit?.state, "refunded");
    world.indexer.leafLimit = undefined;
    world.indexer.completeTo = undefined;
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
  });

  it("never takes a deposit gone from the queue for refunded on a tree that holds only part of a ledger", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    await alice.sync();
    world.advance(3_601);
    // One ledger adds another payment's pair, then the deposit's; the indexer serves the first.
    world.indexer.leafLimit = world.vault.tree.leafCount + 2;
    world.indexer.completeTo = world.vault.ledger;
    world.rpc.run("ad".repeat(32), () => {
      world.vault.insertFiller(1);
      world.vault.attest(1);
      world.vault.admit([1]);
    });
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.notEqual(deposit?.state, "refunded");
    world.indexer.leafLimit = undefined;
    world.indexer.completeTo = undefined;
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
  });

  it("takes a deposit as attested only once every provider's view shows it", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    const { fetch, control } = staleViews(world, second);
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    await alice.sync();
    await control.capture();
    world.rpc.run("ae".repeat(32), () => world.vault.attest(1));
    control.stale.set(second, world.vault.ledger);
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.attested, false);
    control.stale.clear();
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.attested, true);
  });

  it("takes a deposit gone from the queue, and not in a tree with a checked leaf of a later ledger, for refunded", async () => {
    const world = await createWorld();
    let refunding = false;
    const fetch: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (refunding && body !== undefined && readsQueue(body)) {
        refunding = false;
        world.rpc.run("ac".repeat(32), () => world.vault.refund(1));
      }
      return world.fetch(input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    const { depositId } = await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.rpc.run("ab".repeat(32), () => world.vault.flag(depositId, 1));
    world.advance(86_400);
    // Refunded after the views of a sync, which then sees the deposit gone from the queue.
    refunding = true;
    await alice.sync();
    assert.equal((await alice.deposits())[0]?.confirmed, false);
    // Other payments add leaves; the next sync checks the first of them, while the view already
    // shows more.
    world.fill(1);
    world.indexer.leafLimit = world.vault.tree.leafCount;
    world.indexer.completeTo = world.vault.ledger;
    world.fill(1);
    await alice.sync();
    const [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "refunded");
    assert.equal(deposit?.refundKind, "refused");
    assert.equal(deposit?.confirmed, true);
  });

  it("never takes a deposit gone from the queue for refunded on a view of the tree older than it", async () => {
    const world = await createWorld();
    const second = "http://rpc2.test";
    const { fetch, control } = staleViews(world, second);
    let admitting = false;
    const admitted: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (admitting && body !== undefined && readsQueue(body)) {
        admitting = false;
        world.admitAll();
      }
      return fetch(input, init);
    };
    const alice = await openWallet({ ...world, fetch: admitted }, 0, undefined, undefined, {
      secondRpcUrl: second,
    });
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.advance(3_601);
    await alice.sync();
    await control.capture();
    // Admitted after the views of a sync, which then sees the deposit gone from the queue.
    const before = world.vault.ledger;
    admitting = true;
    await alice.sync();
    // The views of the tree as it was: the first provider's at a later ledger, the second's at the
    // ledger before the admission.
    control.stale.set(RPC, world.vault.ledger + 10);
    control.stale.set(second, before);
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.notEqual(deposit?.state, "refunded");
    control.stale.clear();
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
  });

  it("was admitted when it left the queue after the confirmed tree was read", async () => {
    const world = await createWorld();
    let admitting = false;
    // The deposit is admitted between the sync's reads of the tree and of the entry queue.
    const fetch: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (admitting && body !== undefined && readsQueue(body)) {
        admitting = false;
        world.admitAll();
      }
      return world.fetch(input, init);
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    world.advance(3_601);
    admitting = true;
    world.indexer.down = true;
    await alice.sync();
    let [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "pending");
    assert.equal(deposit?.confirmed, false);
    await alice.sync();
    [deposit] = await alice.deposits();
    assert.equal(deposit?.state, "admitted");
    assert.equal(deposit?.confirmed, true);
  });
});

describe("wallet: screening", () => {
  it("presents a deposit held for review, which may still be admitted, apart from refusals", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("alice depositor");
    const held = await shielded(alice, 10n * XLM, depositor);
    const refused = await shielded(alice, 20n * XLM, depositor);
    const ordered = await shielded(alice, 30n * XLM, depositor);
    world.rpc.run("ab".repeat(32), () => world.vault.flag(held.depositId, 6));
    world.rpc.run("ac".repeat(32), () => world.vault.flag(refused.depositId, 5));
    world.rpc.run("ad".repeat(32), () => world.vault.flag(ordered.depositId, 100));
    await alice.sync();
    const byId = async () => new Map((await alice.deposits()).map((d) => [d.id, d]));
    let deposits = await byId();
    assert.equal(deposits.get(held.depositId)?.flag?.kind, "held_for_review");
    assert.equal(deposits.get(held.depositId)?.flag?.reason, 6);
    assert.equal(
      deposits.get(held.depositId)?.refundableAt,
      Number(world.vault.timestamp) + 86_400,
    );
    assert.equal(deposits.get(refused.depositId)?.flag?.kind, "refused_by_reviewer");
    assert.equal(deposits.get(ordered.depositId)?.flag?.kind, "legal_hold");
    // The review clears the held deposit, which is then admitted.
    world.rpc.run("ae".repeat(32), () => world.vault.unflag(held.depositId));
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    deposits = await byId();
    assert.equal(deposits.get(held.depositId)?.state, "admitted");
    assert.equal(deposits.get(held.depositId)?.flag, undefined);
    // A refused deposit goes back with the reason it was refused for.
    world.advance(86_400);
    await alice.refundDeposit(refused.depositId, world.signer("anyone"));
    await alice.cancelDeposit(ordered.depositId, depositor);
    // Their own transactions, which every provider reports, now say what became of them.
    deposits = await byId();
    assert.equal(deposits.get(refused.depositId)?.confirmed, true);
    assert.equal(deposits.get(ordered.depositId)?.confirmed, true);
    await alice.sync();
    deposits = await byId();
    assert.equal(deposits.get(refused.depositId)?.state, "refunded");
    assert.equal(deposits.get(refused.depositId)?.refundKind, "refused_by_reviewer");
    assert.equal(deposits.get(ordered.depositId)?.state, "cancelled");
    assert.equal(deposits.get(ordered.depositId)?.refundKind, "cancelled");
  });

  it("presents every refusal code of the policy as a refusal, and a code it does not know as unknown", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("alice depositor");
    const codes = [1, 2, 3, 4, 99, 7, 101];
    const ids: number[] = [];
    for (const [i, code] of codes.entries()) {
      const { depositId } = await shielded(alice, 10n * XLM, depositor);
      world.rpc.run(String(i).padStart(64, "f"), () => world.vault.flag(depositId, code));
      ids.push(depositId);
    }
    await alice.sync();
    const kinds = new Map((await alice.deposits()).map((d) => [d.id, d.flag?.kind]));
    assert.deepEqual(
      ids.map((id) => kinds.get(id)),
      ["refused", "refused", "refused", "refused", "refused", "unknown", "unknown"],
    );
  });
});

describe("wallet: spends", () => {
  it("refuses a quote above the vault's max fee before the first sync, whatever cap the caller gives", async () => {
    const world = await createWorld();
    // A relayer that quotes more than the vault lets a transaction pay.
    const fetch: FetchLike = async (input, init) => {
      const res = await world.fetch(input, init);
      const url = new URL(input);
      if (url.origin !== RELAYER || url.pathname !== "/v1/quote") return res;
      return new Response(JSON.stringify({ ...(await res.json()), fee: String(6n * XLM) }));
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    await assert.rejects(
      alice.quote({ kind: "send", maxFee: 10n * XLM }),
      isError("fee_above_cap"),
    );
  });

  it("quotes a spend's fee and the most the notes can pay with it, which a spend of that much pays", async () => {
    const world = await createWorld({ limits: { maxDailyOutflow: 25n * XLM } });
    const alice = await openWallet(world, 0);
    // Before a sync, the fee alone.
    const early = await alice.quote({ kind: "send" });
    assert.deepEqual(
      [early.relayer, early.fee, early.maxAmount, early.spendable],
      [RELAYER, 1n * XLM, undefined, undefined],
    );
    assert.ok(early.validUntil !== undefined && early.validUntil > Number(world.vault.timestamp));
    await assert.rejects(alice.quote({ kind: "send", maxFee: 1n }), isError("fee_above_cap"));
    const depositor = world.signer("depositor");
    for (const amount of [10n, 20n, 30n]) await shielded(alice, amount * XLM, depositor);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const send = await alice.quote({ kind: "send" });
    assert.equal(send.relayer, RELAYER);
    assert.equal(send.fee, 1n * XLM);
    assert.ok(send.validUntil !== undefined && send.validUntil > Number(world.vault.timestamp));
    assert.equal(send.maxAmount, 49n * XLM);
    assert.equal(send.spendable, 59n * XLM);
    // An unshield stays within the vault's cap for one exit, whoever pays its fee.
    const relayed = await alice.quote({ kind: "unshield" });
    assert.equal(relayed.maxAmount, 24n * XLM);
    const self = await alice.quote({ kind: "unshield", selfRelay: true });
    assert.deepEqual(
      [self.relayer, self.fee, self.validUntil, self.maxAmount, self.spendable],
      [undefined, 0n, undefined, 25n * XLM, 60n * XLM],
    );
    await assert.rejects(
      alice.quote({ kind: "send", selfRelay: true }),
      isError("invalid_argument"),
    );
    await assert.rejects(alice.quote({ kind: "send", maxFee: 1n }), isError("fee_above_cap"));
    const bob = await openWallet(world, 1);
    const sent = await alice.send({
      to: bob.generateAddress(),
      amount: send.maxAmount,
      maxFee: send.fee,
    });
    assert.equal(sent.fee, send.fee);
  });

  it("shows a relayer's quote again while it holds for another minute, asking neither the relayer nor RPC", async () => {
    const { world, alice } = await funded();
    const asked = () => world.requests.filter((r) => r.startsWith(RELAYER)).length;
    const first = await alice.quote({ kind: "send" });
    world.advance(200);
    const [relayer, rpc] = [asked(), world.rpc.calls.length];
    const again = await alice.quote({ kind: "unshield" });
    assert.deepEqual([asked(), world.rpc.calls.length], [relayer, rpc]);
    assert.deepEqual([again.fee, again.validUntil], [first.fee, first.validUntil]);
    // A lower cap than the quote, or a call that asks for a fresh one, asks the relayer.
    await assert.rejects(alice.quote({ kind: "send", maxFee: 1n }), isError("fee_above_cap"));
    assert.equal(asked(), relayer + 2);
    const fresh = await alice.quote({ kind: "send", fresh: true });
    assert.equal(asked(), relayer + 4);
    assert.ok((fresh.validUntil as number) > (first.validUntil as number));
    // So does one once the quote holds for less than a minute.
    world.advance((fresh.validUntil as number) - Number(world.vault.timestamp) - 59);
    await alice.quote({ kind: "send" });
    assert.equal(asked(), relayer + 6);
  });

  it("holds each relayer's quote apart, and takes a fresh one for every spend", async () => {
    const { world } = await funded();
    const other = "http://relayer2.test";
    const asked: string[] = [];
    // A second relayer, which the first one's service answers for.
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      if (url.origin === RELAYER || url.origin === other) asked.push(url.origin + url.pathname);
      return world.fetch(url.origin === other ? `${RELAYER}${url.pathname}` : input, init);
    };
    const wallet = await openWallet({ ...world, fetch }, 0);
    await wallet.sync();
    await wallet.quote({ kind: "send" });
    const quoted = await wallet.quote({ kind: "send", relayer: other });
    assert.equal(quoted.relayer, other);
    assert.deepEqual(
      asked.filter((r) => r.endsWith("/v1/quote")),
      [`${RELAYER}/v1/quote`, `${other}/v1/quote`],
    );
    const bob = await openWallet(world, 1);
    for (const amount of [5n * XLM, 6n * XLM]) {
      await wallet.send({ to: bob.generateAddress(), amount, maxFee: 2n * XLM });
    }
    assert.equal(asked.filter((r) => r === `${RELAYER}/v1/quote`).length, 3);
  });

  it("pays a shielded address through a relayer, which names no party but itself", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const sent = await alice.send({
      to: bob.generateAddress(),
      amount: 30n * XLM,
      maxFee: 2n * XLM,
    });
    assert.equal(sent.state, "submitted");
    assert.equal(sent.fee, 1n * XLM);
    const [submission] = world.relayer.submissions;
    assert.equal(submission?.ext.ext_amount, "0");
    assert.equal(submission?.ext.recipient, world.relayer.feeAddress);
    assert.equal(submission?.ext.relayer, world.relayer.feeAddress);

    await alice.sync();
    const [plan] = await alice.plans();
    assert.equal(plan?.state, "settled");
    assert.equal(plan?.txHash, sent.txHash);
    assert.equal((await alice.balance()).spendable, 69n * XLM);
    await bob.sync();
    assert.equal((await bob.balance()).spendable, 30n * XLM);
    const received = (await bob.history()).find((h) => h.kind === "receive");
    assert.equal(received?.amount, 30n * XLM);
  });

  it("unshields only after the user confirms the warnings", async () => {
    const { world, alice } = await funded();
    const destination = world.signer("exchange").publicKey;
    await assert.rejects(
      alice.unshield({ to: destination, amount: 40n * XLM, maxFee: 2n * XLM }),
      (err: unknown) =>
        err instanceof CyphrasError &&
        err.code === "not_confirmed" &&
        String(err.details["warnings"]).includes("recent_shield"),
    );
    const reviews: string[][] = [];
    const result = await alice.unshield({
      to: destination,
      amount: 40n * XLM,
      maxFee: 2n * XLM,
      confirm: (review) => {
        reviews.push(review.warnings.map((w) => w.code));
        return true;
      },
    });
    assert.ok("planId" in result);
    assert.ok(reviews[0]?.includes("small_anonymity_set"));
    assert.ok(reviews[0]?.includes("new_destination_account"));
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
    assert.deepEqual(
      world.vault.transfers
        .filter((t) => t.from === world.vault.address)
        .map((t) => [t.to, t.amount]),
      [
        [destination, 40n * XLM],
        [world.relayer.feeAddress, 1n * XLM],
      ],
    );
    assert.equal((await alice.balance()).spendable, 59n * XLM);
  });

  it("sends nothing on a valid proof of other public inputs", async () => {
    const { world } = await funded();
    const honest = new TrapdoorProver();
    const prover: Prover = {
      prove: (witness, circuit) =>
        honest.prove({ ...witness, extDataHash: witness.extDataHash ^ 1n }, circuit),
    };
    const alice = await openWallet(world, 0, undefined, undefined, { prover });
    await alice.sync();
    const bob = await openWallet(world, 1);
    await assert.rejects(
      alice.send({ to: bob.generateAddress(), amount: 10n * XLM, maxFee: 2n * XLM }),
      isError("proof_invalid"),
    );
    assert.equal(world.relayer.submissions.length, 0);
    assert.deepEqual(await alice.plans(), []);
  });

  it("retries a payment the way it went unless told otherwise", async () => {
    const world = await createWorld();
    const other = "http://relayer2.test";
    const submitted: string[] = [];
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      if (url.pathname === "/v1/submit") submitted.push(url.origin);
      return world.fetch(input.replace(other, RELAYER), init);
    };
    const alice = await openWallet({ ...world, fetch }, 0, undefined, undefined, {
      relayers: [RELAYER, other],
    });
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const merchant = world.signer("merchant").publicKey;
    world.relayer.failures.push({ error: "unavailable" });
    await assert.rejects(
      alice.unshield({
        to: merchant,
        amount: 10n * XLM,
        maxFee: 2n * XLM,
        relayer: other,
        confirm: confirmAll,
      }),
    );
    const [relayed] = await alice.plans();
    assert.deepEqual(relayed?.route, { kind: "relayer", url: other });
    const again: Submission = await alice.retry(relayed?.planId as string, { confirm: confirmAll });
    assert.equal(again.state, "submitted");
    assert.deepEqual(submitted, [other, other]);
    await alice.sync();
    // A self-relayed payment goes self-relayed again, which needs its signer.
    const me = world.signer("my account");
    world.rpc.failNext = 1;
    await assert.rejects(
      alice.unshield({ to: merchant, amount: 10n * XLM, selfRelay: me, confirm: confirmAll }),
    );
    const self = (await alice.plans()).find((p) => p.route.kind === "self");
    assert.deepEqual(self?.route, { kind: "self", account: me.publicKey });
    await assert.rejects(alice.retry(self?.planId as string), isError("invalid_argument"));
    const retried = await alice.retry(self?.planId as string, {
      selfRelay: me,
      confirm: confirmAll,
    });
    assert.equal(retried.state, "submitted");
  });

  it("names the plan in every error once it is among the wallet's, wrapping a signer's or a store's", async () => {
    for (const stop of ["signer", "store of the plan", "store once sent", "meta"] as const) {
      const world = await createWorld();
      const backend = new MemoryStore();
      let failing = false;
      let unshielding = false;
      const storage: KeyValueStore = {
        get: (key) => backend.get(key),
        delete: (key) => backend.delete(key),
        set: async (key, value) => {
          if (failing) throw new Error("the disk is full");
          await backend.set(key, value);
        },
      };
      const trapdoor = new TrapdoorProver();
      const prover: Prover = {
        prove: async (witness, circuit) => {
          const proof = await trapdoor.prove(witness, circuit);
          if (unshielding && stop === "store of the plan") failing = true;
          return proof;
        },
      };
      // The RPC's report of the self-relayed transaction carries a meta that is not XDR.
      const fetch: FetchLike = async (input, init) => {
        const body = bodyOf(init);
        const res = await world.fetch(input, init);
        if (!unshielding || stop !== "meta" || body?.method !== "getTransaction") return res;
        const reply = (await res.json()) as { result: Record<string, unknown> };
        if (reply.result["status"] !== "SUCCESS") return new Response(JSON.stringify(reply));
        return rpcResult(body.id, { ...reply.result, resultMetaXdr: "AAAA" });
      };
      const alice = await openWallet({ ...world, fetch }, 0, storage, undefined, { prover });
      await shielded(alice, 100n * XLM, world.signer("depositor"));
      world.advance(3_601);
      world.admitAll();
      await alice.sync();
      const me = world.signer("my account");
      const signer: TransactionSigner = {
        publicKey: me.publicKey,
        signTransaction: async (envelope, passphrase) => {
          if (stop === "signer") throw new Error("the user closed the window");
          if (stop === "store once sent") failing = true;
          return me.signTransaction(envelope, passphrase);
        },
      };
      unshielding = true;
      const err: unknown = await alice
        .unshield({
          to: world.signer("merchant").publicKey,
          amount: 10n * XLM,
          selfRelay: signer,
          confirm: confirmAll,
        })
        .then(
          () => undefined,
          (e: unknown) => e,
        );
      failing = false;
      assert.ok(err instanceof CyphrasError, stop);
      assert.equal(err.code, stop === "meta" ? "rpc_error" : "unexpected_error", stop);
      if (err.code === "unexpected_error") assert.ok(err.cause instanceof Error, stop);
      const plan = (await alice.plans()).find((p) => p.planId === err.details["planId"]);
      assert.equal(plan?.mustRetry, true, stop);
    }
  });

  it("self-relays an unshield, warning that the account becomes public", async () => {
    const { world, alice } = await funded();
    const me = world.signer("my account");
    let warned = false;
    const result = await alice.unshield({
      to: world.signer("merchant").publicKey,
      amount: 25n * XLM,
      selfRelay: me,
      confirm: (review) => {
        warned = review.warnings.some((w) => w.code === "self_relay_links_account");
        return review.fee === 0n;
      },
    });
    assert.ok(warned);
    // Like a relayed one, it is confirmed by the chain's evidence in a sync, not by RPC's word.
    assert.ok("planId" in result && result.state === "submitted");
    assert.equal(world.relayer.submissions.length, 0);
    // the spent note is locked at once; the change counts once a sync has found its leaf
    assert.equal((await alice.balance()).spendable, 0n);
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
    assert.equal((await alice.balance()).spendable, 75n * XLM);
  });

  it("pays a muxed exchange address, which the vault credits to its base account", async () => {
    const { world, alice } = await funded();
    const exchange = world.signer("exchange");
    const muxed = new MuxedAccount(
      new Account(exchange.publicKey, "0"),
      "1234567890123",
    ).accountId();
    const result = await alice.unshield({
      to: muxed,
      amount: 12n * XLM,
      maxFee: 2n * XLM,
      confirm: confirmAll,
    });
    assert.ok("planId" in result);
    assert.equal(world.relayer.submissions[0]?.ext.recipient, muxed);
    await alice.sync();
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.to === exchange.publicKey).map((t) => t.amount),
      [12n * XLM],
    );
  });

  it("asks the relayer to hold a payment, with a deadline that covers the hold", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 3_600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    const [submission] = world.relayer.submissions;
    assert.equal(submission?.notBefore, notBefore);
    // an hour of five-second ledgers, the relayer's 10-minute jitter and the usual 120 ledgers
    assert.ok((submission?.ext.deadline as number) >= world.vault.ledger + 720 + 120);
    // The relayer builds the transaction only when it sends it, so there is no hash yet; the
    // chain shows the payment once it lands.
    let [plan] = await alice.plans();
    assert.equal(plan?.state, "submitted");
    assert.equal(plan?.txHash, undefined);
    world.advance(3_700);
    world.relayer.releaseHeld();
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "settled");
    assert.match(plan?.txHash ?? "", /^[0-9a-f]{64}$/);
    await assert.rejects(
      alice.send({
        to: bob.generateAddress(),
        amount: 1n * XLM,
        maxFee: 2n * XLM,
        notBefore: notBefore + 2 * 86_400,
      }),
      isError("invalid_argument"),
    );
  });

  it("covers a long hold at the pace at which ledgers close", async () => {
    const world = await createWorld();
    // Ledgers close every four seconds, so the relayer predicts more of them for the hold.
    world.rpc.secondsPerLedger = 4;
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 3_600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    const [submission] = world.relayer.submissions;
    // an hour and the relayer's 10-minute window in four-second ledgers, and the usual 120
    assert.ok((submission?.ext.deadline as number) >= world.vault.ledger + 1_050 + 120);
    assert.equal((await alice.plans())[0]?.state, "submitted");
  });

  it("at most doubles a held payment's validity when close times claim faster ledgers", async () => {
    const world = await createWorld();
    // RPC's close times claim a ledger a second; the relayer goes by five.
    world.rpc.secondsPerLedger = 1;
    world.relayer.pace = 5;
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 3_600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    const deadline = world.relayer.submissions[0]?.ext.deadline as number;
    // the hold and the relayer's window at five seconds a ledger, twice over, and the usual 120
    assert.ok(deadline <= world.vault.ledger + 2 * 840 + 120);
  });

  it("follows a held payment by its ID, sends it again to a relayer that restarted, and takes its hash", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 3_600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    await alice.sync();
    let [plan] = await alice.plans();
    assert.equal(plan?.relayerStatus, "held");
    // A rescan rebuilds the plan's fate from the chain, and the relayer still holds the request.
    await alice.rescan();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "submitted");
    // A restarted relayer has forgotten the request: the same proof goes to it again, still held.
    world.relayer.restart();
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "submitted");
    assert.equal(plan?.relayerStatus, "held");
    const [first, again] = world.relayer.submissions;
    assert.equal(world.relayer.submissions.length, 2);
    assert.deepEqual(again?.proof, first?.proof);
    assert.equal(again?.notBefore, notBefore);
    // Once sent, the request has a hash, which the plan takes before the wallet sees it land: the
    // indexer has not served its leaves yet, and RPC is behind on events.
    world.advance(3_700);
    world.indexer.leafLimit = world.vault.leaves.length;
    world.relayer.releaseHeld();
    world.rpc.oldestLedger = world.vault.ledger + 1;
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "submitted");
    assert.equal(plan?.relayerStatus, "success");
    assert.match(plan?.txHash ?? "", /^[0-9a-f]{64}$/);
    world.indexer.leafLimit = undefined;
    world.rpc.oldestLedger = 1;
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "settled");
    assert.equal(world.relayer.submissions.length, 2);
  });

  it("sends a forgotten held payment again only while its deadline allows", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.restart();
    // Past the deadline the vault refuses the proof, so it goes nowhere again. The indexer has
    // served neither the latest leaves nor the spends up to the deadline, so the plan stays open,
    // and a sync still asks about it.
    const deadline = world.relayer.submissions[0]?.ext.deadline as number;
    world.vault.ledger = deadline + 1;
    world.indexer.leafLimit = world.vault.leaves.length;
    world.indexer.completeTo = deadline - 1;
    world.fill(1);
    const submits = () => world.requests.filter((r) => r === `${RELAYER}/v1/submit`).length;
    const before = submits();
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "submitted");
    assert.equal(submits(), before);
  });

  it("asks the relayer about a held payment while the indexer is down", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.indexer.down = true;
    world.relayer.restart();
    assert.equal((await alice.sync()).source, "rpc");
    assert.equal((await alice.plans())[0]?.relayerStatus, "held");
    assert.equal(world.relayer.submissions.length, 2);
  });

  it("keeps following a held payment the relayer refuses again as a duplicate", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.forgetIds();
    await alice.sync();
    // The proof went again, and the relayer that still holds it answered duplicate.
    assert.equal(world.requests.filter((r) => r.endsWith("/v1/submit")).length, 2);
    assert.equal(world.relayer.submissions.length, 1);
    let [plan] = await alice.plans();
    assert.equal(plan?.state, "submitted");
    assert.equal(plan?.relayerStatus, "held");
    world.advance(700);
    world.relayer.releaseHeld();
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "settled");
  });

  it("sends a forgotten held payment again in the next sync when the relayer is busy", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.restart();
    world.relayer.failures.push({ error: "unavailable" });
    await alice.sync();
    assert.equal((await alice.plans())[0]?.relayerStatus, "unknown");
    await alice.sync();
    assert.equal((await alice.plans())[0]?.relayerStatus, "held");
    assert.equal(world.relayer.submissions.length, 2);
  });

  it("gives a forgotten held payment whose moment has passed a new one at random", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.restart();
    world.advance(700);
    await alice.sync();
    const now = Number(world.vault.timestamp);
    const again = world.relayer.submissions[1]?.notBefore as number;
    // within the relayer's window, so that the deadline still covers it and the relayer's jitter
    assert.ok(again > now && again <= now + 401, `not_before ${again - now} s ahead`);
    assert.equal((await alice.plans())[0]?.relayerStatus, "held");
    // With no time left for a hold before the deadline, the payment waits for its fate instead.
    world.relayer.restart();
    world.advance(600);
    await alice.sync();
    assert.equal(world.relayer.submissions.length, 2);
  });

  it("leaves a forgotten held payment alone once its deadline cannot cover a new window at the pace of ledgers", async () => {
    const world = await createWorld();
    world.rpc.secondsPerLedger = 4;
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    const deadline = world.relayer.submissions[0]?.ext.deadline as number;
    world.relayer.restart();
    // 140 ledgers before the deadline and its margin: at four seconds a ledger, too few for the
    // relayer's 10-minute window, though five-second ledgers would leave room.
    world.advance(5 * (deadline - world.vault.ledger - 160));
    const submits = () => world.requests.filter((r) => r === `${RELAYER}/v1/submit`).length;
    const before = submits();
    await alice.sync();
    assert.equal(submits(), before);
    assert.equal((await alice.plans())[0]?.state, "submitted");
  });

  it("never pays twice when a held payment is sent again, its ID forgotten and then retried", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 10n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.restart();
    await alice.sync();
    // Another instance behind the same address knows no IDs, but still holds the request.
    world.relayer.forgetIds();
    await alice.sync();
    const [held] = await alice.plans();
    assert.equal(held?.mustRetry, true);
    // A retry spends the same notes, which the held request still claims.
    await assert.rejects(
      alice.retry(held?.planId as string, { maxFee: 2n * XLM, confirm: confirmAll }),
      (err: unknown) => err instanceof CyphrasError && err.details["code"] === "duplicate",
    );
    world.advance(700);
    world.relayer.releaseHeld();
    await alice.sync();
    await bob.sync();
    assert.equal((await bob.balance()).spendable, 10n * XLM);
    const states = (await alice.plans()).map((p) => p.state).sort();
    assert.deepEqual(states, ["settled", "superseded"]);
  });

  it("stops following a held payment that was cancelled, and never sends it again", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.cancelHeld();
    await alice.sync();
    assert.equal((await alice.plans())[0]?.relayerStatus, "cancelled");
    world.relayer.restart();
    world.advance(700);
    world.relayer.releaseHeld();
    await alice.sync();
    assert.equal((await alice.plans())[0]?.relayerStatus, "cancelled");
    assert.equal(world.relayer.submissions.length, 1);
    await bob.sync();
    assert.equal((await bob.balance()).spendable, 0n);
  });

  it("stops following a held payment the relayer dropped when it was due", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    await alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM, notBefore });
    world.relayer.refuseHeld = 2;
    world.advance(700);
    world.relayer.releaseHeld();
    await alice.sync();
    let [plan] = await alice.plans();
    // The relayer saw the proof, so its notes stay with the plan until its deadline.
    assert.equal(plan?.state, "submitted");
    assert.equal(plan?.relayerStatus, "failed");
    assert.equal(plan?.mustRetry, true);
    // A request that failed is not sent again, even to a relayer that forgot it.
    world.relayer.restart();
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.relayerStatus, "failed");
    assert.equal(world.relayer.submissions.length, 1);
  });

  it("cancels a held payment, which no one sends then, and keeps its notes until its deadline", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    const sub = await alice.send({
      to: bob.generateAddress(),
      amount: 10n * XLM,
      maxFee: 2n * XLM,
      notBefore,
    });
    assert.equal(await alice.cancelHeld(sub.planId), true);
    let [plan] = await alice.plans();
    assert.equal(plan?.relayerStatus, "cancelled");
    assert.equal(plan?.mustRetry, true);
    // Neither the relayer, once due, nor the wallet, after a restart of the relayer, sends it.
    world.advance(700);
    world.relayer.releaseHeld();
    world.relayer.restart();
    await alice.sync();
    assert.equal(world.relayer.submissions.length, 1);
    assert.equal((await alice.balance()).locked, 100n * XLM);
    world.advance(86_400);
    world.fill(1);
    await alice.sync();
    [plan] = await alice.plans();
    assert.equal(plan?.state, "dead");
    assert.equal((await alice.balance()).spendable, 100n * XLM);
    await bob.sync();
    assert.equal((await bob.balance()).spendable, 0n);
    await assert.rejects(alice.cancelHeld(sub.planId), isError("invalid_argument"));
    await assert.rejects(alice.cancelHeld("00".repeat(16)), isError("not_found"));
  });

  it("reports a held payment the relayer has sent already as not cancelled", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    const sub = await alice.send({
      to: bob.generateAddress(),
      amount: 10n * XLM,
      maxFee: 2n * XLM,
      notBefore,
    });
    world.advance(700);
    world.relayer.releaseHeld();
    assert.equal(await alice.cancelHeld(sub.planId), false);
    const [plan] = await alice.plans();
    assert.equal(plan?.relayerStatus, "success");
    assert.match(plan?.txHash ?? "", /^[0-9a-f]{64}$/);
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
  });

  it("never sends again a held payment the relayer lost once asked to cancel it", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 600;
    const sub = await alice.send({
      to: bob.generateAddress(),
      amount: 10n * XLM,
      maxFee: 2n * XLM,
      notBefore,
    });
    // A relayer that restarted no longer knows the request, so it cannot confirm the cancel.
    world.relayer.restart();
    assert.equal(await alice.cancelHeld(sub.planId), false);
    assert.equal((await alice.plans())[0]?.relayerStatus, "unknown");
    const submits = () => world.requests.filter((r) => r === `${RELAYER}/v1/submit`).length;
    const before = submits();
    await alice.sync();
    assert.equal(submits(), before);
    assert.equal((await alice.plans())[0]?.state, "submitted");
  });

  it("passes over a relayer that has paused relaying, for another one or for self-relay", async () => {
    const { world, alice } = await funded();
    const destination = keypairFor("payee").publicKey();
    world.rpc.account(keypairFor("payee"));
    world.relayer.paused = true;
    await assert.rejects(
      alice.unshield({ to: destination, amount: 5n * XLM, maxFee: 2n * XLM, confirm: confirmAll }),
      (err: unknown) =>
        isError("service_unavailable")(err) && (err as CyphrasError).details["paused"] === true,
    );
    // Another relayer takes the payment.
    const second = "http://relayer2.test";
    const both = await openWallet(
      {
        ...world,
        fetch: async (input, init) => {
          const url = new URL(input);
          if (url.origin !== second) return world.fetch(input, init);
          world.relayer.paused = false;
          try {
            return await world.fetch(`${RELAYER}${url.pathname}${url.search}`, init);
          } finally {
            world.relayer.paused = true;
          }
        },
      },
      0,
      new MemoryStore(),
      undefined,
      { relayers: [RELAYER, second] },
    );
    await both.sync();
    const relayed = await both.unshield({
      to: destination,
      amount: 5n * XLM,
      maxFee: 2n * XLM,
      confirm: confirmAll,
    });
    assert.ok("planId" in relayed);
    // A self-relayed unshield needs no relayer.
    await alice.sync();
    const own = await alice.unshield({
      to: destination,
      amount: 5n * XLM,
      selfRelay: world.signer("my account"),
      confirm: confirmAll,
    });
    assert.ok("planId" in own);
    await alice.sync();
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.to === destination).map((t) => t.amount),
      [5n * XLM, 5n * XLM],
    );
  });

  it("unshields less than 1 XLM to an account that exists", async () => {
    const { world, alice } = await funded();
    const payee = world.signer("small payee").publicKey;
    await alice.unshield({ to: payee, amount: XLM / 2n, maxFee: 2n * XLM, confirm: confirmAll });
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.to === payee).map((t) => t.amount),
      [XLM / 2n],
    );
  });

  it("refuses a destination that does not exist unless the payout can create it, and the vault itself", async () => {
    const { world, alice } = await funded();
    const missing = keypairFor("nobody yet").publicKey();
    // Below the minimum balance of a new account, a payout cannot create it.
    await assert.rejects(
      alice.unshield({ to: missing, amount: XLM / 2n, maxFee: 2n * XLM, confirm: confirmAll }),
      (err: unknown) =>
        err instanceof CyphrasError &&
        err.code === "destination_invalid" &&
        err.details["minimum"] === XLM.toString(),
    );
    // No payment creates a contract.
    const noContract = StrKey.encodeContract(Buffer.alloc(32, 7));
    await assert.rejects(
      alice.unshield({ to: noContract, amount: 5n * XLM, maxFee: 2n * XLM, confirm: confirmAll }),
      isError("destination_invalid"),
    );
    await assert.rejects(
      alice.unshield({
        to: world.vault.address,
        amount: 1n * XLM,
        maxFee: 2n * XLM,
        confirm: confirmAll,
      }),
      isError("destination_invalid"),
    );
    await assert.rejects(
      alice.send({ to: "not an address", amount: 1n, maxFee: 2n * XLM }),
      isError("invalid_address"),
    );
  });

  it("unshields to a native account that does not exist yet, which its payout creates", async () => {
    const { world, alice } = await funded();
    const fresh = keypairFor("fresh account").publicKey();
    const reviews: string[][] = [];
    const result = await alice.unshield({
      to: fresh,
      amount: 5n * XLM,
      maxFee: 2n * XLM,
      confirm: (review) => {
        reviews.push(review.warnings.map((w) => w.code));
        return true;
      },
    });
    assert.ok("planId" in result);
    // The pool funds the account, so no funder links it: the warning explains that instead.
    assert.ok(reviews[0]?.includes("destination_created_by_payout"));
    assert.ok(!reviews[0]?.includes("new_destination_account"));
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
    assert.ok(world.rpc.accounts.has(fresh));
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.to === fresh).map((t) => t.amount),
      [5n * XLM],
    );
    // A muxed address on a missing account creates its base account the same way.
    const base = keypairFor("fresh base account").publicKey();
    const muxed = new MuxedAccount(new Account(base, "0"), "7").accountId();
    await alice.unshield({ to: muxed, amount: 2n * XLM, maxFee: 2n * XLM, confirm: confirmAll });
    await alice.sync();
    assert.ok(world.rpc.accounts.has(base));
  });

  it("shows each plan's line of retries, what its notes hold and give back, and its deadline", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    await shielded(alice, 100n * XLM, depositor);
    await shielded(alice, 30n * XLM, depositor);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    // A send the relayer refuses for its fee goes again with the same note; a stalled unshield
    // is retried.
    world.relayer.failures.push({ error: "fee_too_low" });
    await alice.send({
      to: bob.generateAddress(),
      amount: 10n * XLM,
      maxFee: 2n * XLM,
      confirm: confirmAll,
    });
    world.relayer.failures.push({ error: "unavailable" });
    await assert.rejects(
      alice.unshield({
        to: world.signer("merchant").publicKey,
        amount: 5n * XLM,
        maxFee: 2n * XLM,
        confirm: confirmAll,
      }),
    );
    const [, , stalled] = await alice.plans();
    world.relayer.failures.push({ error: "unavailable" });
    const retried = await alice
      .retry(stalled?.planId as string, { confirm: confirmAll })
      .catch((err: CyphrasError) => err.details["planId"]);
    const [, , , pending] = await alice.plans();
    await alice.retry(pending?.planId as string, { confirm: confirmAll });
    const [refused, sent, unshield, again, last] = await alice.plans();
    assert.deepEqual(
      [refused, sent, unshield, again, last].map((p) => [p?.retryOf, p?.familyId]),
      [
        [undefined, refused?.planId],
        [refused?.planId, refused?.planId],
        [undefined, unshield?.planId],
        [unshield?.planId, unshield?.planId],
        [again?.planId, unshield?.planId],
      ],
    );
    assert.equal(again?.planId, retried);
    assert.deepEqual(
      [sent?.inputValue, sent?.amount, sent?.fee, sent?.change],
      [30n * XLM, 10n * XLM, 1n * XLM, 19n * XLM],
    );
    // The unshield spends the send's change, the smallest note that covers it.
    assert.deepEqual(
      [again?.inputValue, again?.amount, again?.fee, again?.change],
      [19n * XLM, 5n * XLM, 1n * XLM, 13n * XLM],
    );
    // At the pace of the RPC's close times, the deadline's ledger closes by its own close time.
    for (const plan of [refused, sent, unshield, again]) {
      assert.equal(plan?.deadlineBy, world.rpc.closeTime(plan?.deadline as number) * 1000);
    }
  });

  it("puts a plan's deadline no earlier than the sync saw ledgers close, whatever RPC says of when", async () => {
    const world = await createWorld();
    let early = false;
    // RPC says every ledger closed an hour before it did.
    const fetch: FetchLike = async (input, init) => {
      const res = await world.fetch(input, init);
      if (!early || new URL(input).origin !== RPC || bodyOf(init)?.method !== "getEvents") {
        return res;
      }
      const reply = await res.json();
      const shift = (iso: string) => new Date(Date.parse(iso) - 3_600_000).toISOString();
      for (const e of reply.result.events) e.ledgerClosedAt = shift(e.ledgerClosedAt);
      for (const key of ["latestLedgerCloseTime", "oldestLedgerCloseTime"]) {
        reply.result[key] = String(Number(reply.result[key]) - 3_600);
      }
      return new Response(JSON.stringify(reply));
    };
    const alice = await openWallet({ ...world, fetch }, 0);
    await alice.shield({ amount: 50n * XLM, signer: world.signer("depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    early = true;
    world.relayer.failures.push({ error: "unavailable" });
    const bob = await openWallet(world, 1);
    await assert.rejects(
      alice.send({ to: bob.generateAddress(), amount: 10n * XLM, maxFee: 2n * XLM }),
    );
    world.advance(400);
    world.fill(1);
    const [seen, head] = [world.clock(), world.vault.ledger];
    await alice.sync();
    const [plan] = await alice.plans();
    // The newest ledger had closed when the sync read it, and each ledger after it takes at least
    // five seconds by the wallet's account.
    assert.ok(plan !== undefined && plan.deadline > head);
    assert.ok((plan.deadlineBy as number) >= seen + 5_000 * (plan.deadline - head));
  });

  it("counts every note a plan spends in what its notes hold", async () => {
    const world = await createWorld();
    const alice = await openWallet(world, 0);
    const depositor = world.signer("depositor");
    await shielded(alice, 50n * XLM, depositor);
    await shielded(alice, 30n * XLM, depositor);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    await alice.send({
      to: bob.generateAddress(),
      amount: 70n * XLM,
      maxFee: 2n * XLM,
      confirm: confirmAll,
    });
    const [plan] = await alice.plans();
    assert.deepEqual([plan?.inputValue, plan?.change], [80n * XLM, 9n * XLM]);
  });

  it("refuses a quote above the smallest cap and proves again when the relayer wants more", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    world.relayer.fee = 3n * XLM;
    await assert.rejects(
      alice.send({ to: bob.generateAddress(), amount: 1n * XLM, maxFee: 2n * XLM }),
      isError("fee_above_cap"),
    );
    world.relayer.fee = 1n * XLM;
    world.relayer.failures.push({ error: "fee_too_low" });
    const fees: bigint[] = [];
    const sent = await alice.send({
      to: bob.generateAddress(),
      amount: 1n * XLM,
      maxFee: 2n * XLM,
      confirm: (r) => {
        fees.push(r.fee);
        return true;
      },
    });
    assert.equal(sent.state, "submitted");
    assert.equal(fees.length, 2);
    await alice.sync();
    const states = (await alice.plans()).map((p) => p.state).sort();
    // the refused proof keeps its notes until it is superseded by the one that landed
    assert.deepEqual(states, ["settled", "superseded"]);
  });
});

describe("wallet: a pool of an issued asset", () => {
  it("unshields only to an existing account whose authorized trustline has room", async () => {
    const issuer = keypairFor("issuer").publicKey();
    const world = await createWorld({ asset: `USDC:${issuer}` });
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const unshield = (to: string) =>
      alice.unshield({ to, amount: 5n * XLM, maxFee: 2n * XLM, confirm: confirmAll });
    // No payment of an issued asset creates an account, however large.
    await assert.rejects(
      unshield(keypairFor("nobody yet").publicKey()),
      isError("destination_invalid"),
    );
    const holder = world.signer("holder").publicKey;
    await assert.rejects(unshield(holder), isError("destination_invalid"));
    world.rpc.trustlines.set(holder, { authorized: false, limit: 1_000n * XLM, balance: 0n });
    await assert.rejects(unshield(holder), isError("destination_invalid"));
    world.rpc.trustlines.set(holder, { authorized: true, limit: 10n * XLM, balance: 6n * XLM });
    await assert.rejects(unshield(holder), isError("destination_invalid"));
    world.rpc.trustlines.set(holder, { authorized: true, limit: 10n * XLM, balance: 5n * XLM });
    assert.ok("planId" in (await unshield(holder)));
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
  });

  it("burns a payout to the asset's issuer only when the caller agrees to it", async () => {
    const issuer = keypairFor("issuer").publicKey();
    const world = await createWorld({
      asset: `USDC:${issuer}`,
      limits: { maxDailyOutflow: 50n * XLM, tvlCap: 350n * XLM },
    });
    world.signer("issuer");
    const alice = await openWallet(world, 0);
    await alice.shield({ amount: 100n * XLM, signer: world.signer("alice depositor") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const burned = (err: unknown) =>
      err instanceof CyphrasError &&
      err.code === "destination_is_issuer" &&
      err.details["payout"] === "burned";
    const unshield = (to: string, burnToIssuer?: boolean) =>
      alice.unshield({
        to,
        amount: 5n * XLM,
        maxFee: 2n * XLM,
        confirm: confirmAll,
        ...(burnToIssuer === undefined ? {} : { burnToIssuer }),
      });
    await assert.rejects(unshield(issuer), burned);
    // A split is refused before its operation starts.
    await assert.rejects(
      alice.unshield({
        to: issuer,
        amount: 90n * XLM,
        maxFee: 2n * XLM,
        split: true,
        confirm: confirmAll,
      }),
      burned,
    );
    assert.deepEqual(await alice.continueOperations(), []);
    // Nor through a muxed address on the issuer's account.
    await assert.rejects(
      unshield(new MuxedAccount(new Account(issuer, "0"), "3").accountId()),
      burned,
    );
    assert.deepEqual(await alice.plans(), []);
    // The issuer holds no trustline for its own asset, so none is asked for.
    assert.ok("planId" in (await unshield(issuer, true)));
    await alice.sync();
    assert.equal((await alice.plans())[0]?.state, "settled");
    assert.deepEqual(
      world.vault.transfers.filter((t) => t.to === issuer).map((t) => t.amount),
      [5n * XLM],
    );
  });
});

describe("wallet: state kept per vault", () => {
  // Moves the account's state into the unscoped records, which every vault of the network shares,
  // as `edit` changes it.
  async function toShared(
    storage: KeyValueStore,
    world: World,
    edit: (state: WalletState) => void = () => {},
  ): Promise<WalletState> {
    const scoped = sealedState(storage, world);
    const state = (await loadState(scoped)) as WalletState;
    await scoped.remove("state");
    await scoped.remove("revision");
    edit(state);
    state.revision = 0;
    await new StateStore(new SealedStore(storage, storeKeyOf(0))).save(state);
    return state;
  }

  const shared = async (storage: KeyValueStore): Promise<WalletState | undefined> =>
    loadState(new SealedStore(storage, storeKeyOf(0)));

  const elsewhere = StrKey.encodeContract(Buffer.alloc(32, 7));

  // A wallet whose state holds a deposit and a plan for the world's vault.
  async function withPlan(storage: KeyValueStore) {
    const world = await createWorld();
    const alice = await openWallet(world, 0, storage);
    await shielded(alice, 100n * XLM, world.signer("depositor"));
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    await alice.send({ to: bob.generateAddress(), amount: 10n * XLM, maxFee: 2n * XLM });
    return { world, alice };
  }

  it("keeps the state of each vault of a network apart, a vault deployed again included", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const alice = await openWallet(world, 0, storage);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    for (const deployment of [
      { ...world.deployment, vault: elsewhere },
      { ...world.deployment, deployLedger: world.deployment.deployLedger + 1 },
    ]) {
      const wallet = await openWallet({ ...world, deployment }, 0, storage);
      assert.deepEqual(await wallet.deposits(), []);
    }
    const reopened = await openWallet(world, 0, storage);
    assert.equal((await reopened.deposits()).length, 1);
  });

  it("takes a shared state into the vault its plans name, and leaves it to that vault", async () => {
    const storage = new MemoryStore();
    const { world } = await withPlan(storage);
    const { lastLeafLedger } = await toShared(storage, world);
    // Another vault opens afresh; the same vault deployed after the state's last leaf cannot tell.
    const other = await openWallet(
      { ...world, deployment: { ...world.deployment, vault: elsewhere } },
      0,
      storage,
    );
    assert.deepEqual(await other.plans(), []);
    const later = { ...world.deployment, deployLedger: lastLeafLedger + 1 };
    await assert.rejects(
      openWallet({ ...world, deployment: later }, 0, storage),
      isError("state_unassigned"),
    );
    assert.equal((await shared(storage))?.plans.length, 1);
    const reopened = await openWallet(world, 0, storage);
    assert.equal((await reopened.plans()).length, 1);
    assert.equal((await reopened.deposits()).length, 1);
    assert.equal(await shared(storage), undefined);
    const redeployed = { ...world.deployment, deployLedger: world.deployment.deployLedger + 1 };
    const again = await openWallet({ ...world, deployment: redeployed }, 0, storage);
    assert.deepEqual(await again.plans(), []);
  });

  it("refuses a shared state whose plans name several vaults, and leaves it as it is unless told to start afresh", async () => {
    const storage = new MemoryStore();
    const world = await createWorld();
    const alice = await openWallet(world, 0, storage);
    const depositor = world.signer("depositor");
    await shielded(alice, 11n * XLM, depositor);
    await shielded(alice, 70n * XLM, depositor);
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const bob = await openWallet(world, 1);
    const notBefore = Number(world.vault.timestamp) + 3_600;
    await alice.send({
      to: bob.generateAddress(),
      amount: 10n * XLM,
      maxFee: 2n * XLM,
      notBefore,
      confirm: confirmAll,
    });
    // A payment held until later, and a plan for another vault beside it.
    await toShared(storage, world, (state) => {
      const copy = structuredClone(state.plans[0] as Plan);
      state.plans.push({ ...copy, id: "other", ext: { ...copy.ext, vault: elsewhere } });
    });
    await assert.rejects(openWallet(world, 0, storage), isError("state_unassigned"));
    assert.equal((await shared(storage))?.plans.length, 2);
    const fresh = await openWallet(world, 0, storage, undefined, { resetUnassignedState: true });
    assert.equal(fresh.stateReset()?.reason, "unassigned");
    assert.match(fresh.stateReset()?.warning ?? "", /before paying again/);
    assert.deepEqual(await fresh.plans(), []);
    assert.equal((await shared(storage))?.plans.length, 2);
    const reopened = await openWallet(world, 0, storage);
    assert.equal(reopened.stateReset(), undefined);
  });

  it("takes a shared state with no plan only into the one pinned vault its ledgers fit", async () => {
    const pinned = PINNED_DEPLOYMENTS["testnet/xlm"] as Deployment;
    const storage = new MemoryStore();
    const template: Deposit = {
      id: 1,
      depositor: keypairFor("depositor").publicKey(),
      amount: 10n * XLM,
      commitments: [1n, 2n],
      createdAt: 0,
      builtAt: pinned.deployLedger + 100,
      deadline: pinned.deployLedger + 220,
      txHash: "ab".repeat(32),
      state: "pending",
      attested: false,
      earliestAdmission: undefined,
      flag: undefined,
      leafIndices: undefined,
      refundReason: undefined,
      confirmed: true,
      seenAt: undefined,
      goneAt: undefined,
      ownReturn: undefined,
    };
    const state = emptyState(pinned.deployLedger + 1_000);
    state.deposits = [1, 2, 3].map((id) => ({
      ...template,
      id,
      commitments: [BigInt(2 * id), BigInt(2 * id + 1)] as const,
      flag: id === 3 ? { reason: 100, flaggedAt: 1 } : undefined,
    }));
    await new StateStore(new SealedStore(storage, storeKeyOf(0))).save(state);
    const world = await createWorld();
    // A vault this release does not pin cannot tell whether the state is its own.
    for (const deployment of [
      { ...pinned, id: "testnet/other", vault: elsewhere, deployLedger: 5 },
      world.deployment,
    ]) {
      await assert.rejects(
        openWallet({ ...world, deployment }, 0, storage),
        isError("state_unassigned"),
      );
    }
    assert.equal((await shared(storage))?.deposits.length, 3);
    const wallet = await PrivateWallet.open({
      deployment: "testnet/xlm",
      keys: keySource.mnemonic(MNEMONIC, { account: 0 }),
      prover: new TrapdoorProver(),
      artifacts: trapdoorArtifacts,
      storage,
      rpcUrl: "https://rpc.test",
      fetch: async () => {
        throw new TypeError("offline");
      },
    });
    assert.deepEqual(
      (await wallet.deposits()).map((d) => [d.id, d.flag?.kind]),
      [
        [1, undefined],
        [2, undefined],
        [3, "legal_hold"],
      ],
    );
    assert.equal(await shared(storage), undefined);
  });

  it("drops a shared state that records nothing worth keeping, whichever vault opens", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const alice = await openWallet(world, 0, storage);
    await alice.sync();
    await toShared(storage, world);
    await openWallet(
      { ...world, deployment: { ...world.deployment, vault: elsewhere } },
      0,
      storage,
    );
    assert.equal(await shared(storage), undefined);
  });

  it("leaves a shared state to a vault it holds ledgers from before this one was deployed of", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const alice = await openWallet(world, 0, storage);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    await alice.sync();
    const { nullifierSince } = await toShared(storage, world);
    const later = { ...world.deployment, deployLedger: nullifierSince + 1 };
    const wallet = await openWallet({ ...world, deployment: later }, 0, storage);
    assert.deepEqual(await wallet.deposits(), []);
    assert.equal((await shared(storage))?.deposits.length, 1);
  });

  // A store whose next writes or deletes, from a count of them on, fail as a closed app's would.
  function faulty() {
    const backend = new MemoryStore();
    const plan = { sets: Infinity, deletes: Infinity };
    const store: KeyValueStore = {
      get: (key) => backend.get(key),
      set: async (key, value) => {
        if (plan.sets-- <= 0) throw new Error("the app was closed");
        await backend.set(key, value);
      },
      delete: async (key) => {
        if (plan.deletes-- <= 0) throw new Error("the app was closed");
        await backend.delete(key);
      },
    };
    return { store, plan };
  }

  for (const [cut, at] of [
    ["once the mark is written", { sets: 1, deletes: Infinity }],
    ["between the vault's write and the first delete", { sets: Infinity, deletes: 0 }],
    ["between the two deletes", { sets: Infinity, deletes: 1 }],
  ] as const) {
    it(`finishes a move cut off ${cut}, and leaves no copy for another scope to take`, async () => {
      const { store, plan } = faulty();
      const { world } = await withPlan(store);
      await toShared(store, world);
      Object.assign(plan, at);
      await assert.rejects(openWallet(world, 0, store), /the app was closed/);
      Object.assign(plan, { sets: Infinity, deletes: Infinity });
      // The same vault deployed again, which the state's plan would otherwise fit too.
      const again = { ...world.deployment, deployLedger: world.deployment.deployLedger - 1 };
      const other = await openWallet({ ...world, deployment: again }, 0, store);
      assert.deepEqual(await other.plans(), [], cut);
      const reopened = await openWallet(world, 0, store);
      assert.equal((await reopened.plans()).length, 1, cut);
      assert.equal(await shared(store), undefined, cut);
      assert.equal(await new SealedStore(store, storeKeyOf(0)).read("moving"), undefined, cut);
    });
  }

  it("opens past a shared revision record left without its state", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    await new SealedStore(storage, storeKeyOf(0)).write("revision", utf8("3"));
    const wallet = await openWallet(world, 0, storage);
    assert.equal(wallet.stateReset(), undefined);
  });

  it("refuses a shared state that does not decrypt, unless told to start afresh", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const before = new Set(storage.keys());
    await new SealedStore(storage, storeKeyOf(0)).write("state", new Uint8Array([1]));
    const location = storage.keys().find((k) => !before.has(k)) as string;
    await storage.set(location, new Uint8Array(64).fill(9));
    await assert.rejects(openWallet(world, 0, storage), isError("storage_unreadable"));
    const fresh = await openWallet(world, 0, storage, undefined, { resetUnreadableState: true });
    assert.equal(fresh.stateReset()?.reason, "unreadable");
    assert.equal(await storage.get(location), undefined);
  });

  it("keeps the vault's own state when the shared records beside it do not decrypt", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const alice = await openWallet(world, 0, storage);
    await shielded(alice, 10n * XLM, world.signer("depositor"));
    const before = new Set(storage.keys());
    await new SealedStore(storage, storeKeyOf(0)).write("moving", new Uint8Array([1]));
    const location = storage.keys().find((k) => !before.has(k)) as string;
    await storage.set(location, new Uint8Array(64).fill(9));
    await assert.rejects(openWallet(world, 0, storage), isError("storage_unreadable"));
    const kept = await openWallet(world, 0, storage, undefined, { resetUnreadableState: true });
    assert.equal(kept.stateReset(), undefined);
    assert.equal((await kept.deposits()).length, 1);
    assert.equal(await storage.get(location), undefined);
  });
});

describe("wallet: when history entries happened", () => {
  // The close time RPC reports of each entry's ledger, in milliseconds.
  const closedAt = (world: World, entries: readonly HistoryEntry[]) =>
    entries.map((h) => [
      h.kind,
      h.closedAt,
      h.ledger === undefined ? undefined : world.rpc.closeTime(h.ledger) * 1000,
    ]);
  // The start ledgers of the requests that ask RPC, at its newest ledger, for the oldest it holds,
  // with which a read of every ledger it holds starts.
  const watchProbes = (world: World): number[] => {
    const probes: number[] = [];
    const handle = world.rpc.handle.bind(world.rpc);
    world.rpc.handle = (method, params) => {
      const page = params["pagination"] as { limit?: number } | undefined;
      if (method === "getEvents" && page?.limit === 1) probes.push(params["startLedger"] as number);
      return handle(method, params);
    };
    return probes;
  };
  // A connection to the world's services that logs every request a wallet makes, as the services
  // see it, and lets `rewrite` change RPC's replies to getEvents.
  const logged = (world: World, rewrite?: (result: Record<string, unknown>) => void) => {
    const log: [string, unknown][] = [];
    const fetch: FetchLike = async (input, init) => {
      const url = new URL(input);
      const body = bodyOf(init);
      log.push([`${url.origin}${url.pathname}${url.search}`, { ...body, id: undefined }]);
      const res = await world.fetch(input, init);
      if (rewrite === undefined || url.origin !== RPC || body?.method !== "getEvents") return res;
      const reply = await res.json();
      rewrite(reply.result);
      return new Response(JSON.stringify(reply));
    };
    return { log, world: { ...world, fetch } };
  };
  // The start ledger and the page size of each read of the vault's events a log holds.
  const eventReads = (log: readonly [string, unknown][]) =>
    log.flatMap(([, body]) => {
      const b = body as { method?: string; params?: Record<string, unknown> };
      if (b.method !== "getEvents") return [];
      const page = b.params?.["pagination"] as { limit: number };
      return [[b.params?.["startLedger"] as number | undefined, page.limit]];
    });

  it("gives every entry with a ledger the time it closed, through a reopen and a rescan", async () => {
    const { world, alice } = await funded();
    const probes = watchProbes(world);
    const bob = await openWallet(world, 1);
    world.advance(600);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    world.advance(600);
    await alice.unshield({
      to: world.signer("payee").publicKey,
      amount: 20n * XLM,
      maxFee: 2n * XLM,
      confirm: confirmAll,
    });
    await alice.sync();
    await bob.sync();
    const timed = (entries: readonly HistoryEntry[]) => {
      for (const [, at, closed] of closedAt(world, entries)) assert.equal(at, closed);
      return entries.filter((h) => h.closedAt !== undefined).map((h) => h.kind);
    };
    assert.deepEqual(timed(await alice.history()), ["unshield", "send"]);
    assert.deepEqual(timed(await bob.history()), ["receive"]);
    const storage = new MemoryStore();
    const restored = await openWallet(world, 0, storage);
    await restored.sync();
    const recovered = await restored.history();
    assert.deepEqual(timed(recovered), ["unshield", "send", "shield"]);
    assert.ok(recovered.every((h) => h.recovered));
    const reopened = await openWallet(world, 0, storage);
    assert.deepEqual(closedAt(world, await reopened.history()), closedAt(world, recovered));
    await reopened.rescan();
    assert.deepEqual(closedAt(world, await reopened.history()), closedAt(world, recovered));
    // Every time came from the syncs' own reads.
    assert.deepEqual(probes, []);
  });

  it("takes the times another provider's reads give when the first provider's give none", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    const second = "http://rpc2.test";
    // The first provider's events say nothing of when their ledgers closed.
    const fetch: FetchLike = async (input, init) => {
      const origin = new URL(input).origin;
      const res = await world.fetch(origin === second ? RPC : input, init);
      if (origin !== RPC || bodyOf(init)?.method !== "getEvents") return res;
      const reply = await res.json();
      reply.result.events = reply.result.events.map(
        ({ ledgerClosedAt: _closed, ...event }: Record<string, unknown>) => event,
      );
      return new Response(JSON.stringify(reply));
    };
    const restored = await openWallet({ ...world, fetch }, 0, new MemoryStore(), undefined, {
      secondRpcUrl: second,
    });
    await restored.sync();
    const history = await restored.history();
    assert.deepEqual(
      history.map((h) => h.closedAt),
      history.map((h) => world.rpc.closeTime(h.ledger as number) * 1000),
    );
  });

  it("makes the same reads whatever it holds when RPC leaves a ledger's close time out", async () => {
    const world = await createWorld();
    let target: number | undefined;
    // RPC leaves out the close time of the ledger of a payment to one of two wallets.
    const drop = (result: Record<string, unknown>) => {
      for (const e of result["events"] as Record<string, unknown>[]) {
        if (e["ledger"] === target) delete e["ledgerClosedAt"];
      }
    };
    const [a, c] = [logged(world, drop), logged(world, drop)];
    const alice = await openWallet(a.world, 0);
    const carol = await openWallet(c.world, 2);
    const bob = await openWallet(world, 1);
    await bob.shield({ amount: 50n * XLM, signer: world.signer("bob depositor") });
    world.advance(3_601);
    world.admitAll();
    await bob.sync();
    await alice.sync();
    await carol.sync();
    a.log.length = 0;
    c.log.length = 0;
    await bob.send({ to: alice.generateAddress(), amount: 10n * XLM, maxFee: 2n * XLM });
    target = world.vault.ledger;
    world.fill(1);
    await alice.sync();
    await carol.sync();
    assert.equal((await alice.balance()).spendable, 10n * XLM);
    assert.deepEqual(
      (await alice.history()).map((h) => [h.kind, h.closedAt]),
      [["receive", undefined]],
    );
    assert.ok(eventReads(a.log).length > 0);
    assert.deepEqual(a.log, c.log);
  });

  it("reads the times of every ledger RPC holds, whatever it holds, once RPC no longer holds where a sync starts", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    world.advance(7_200);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    const sentAt = world.vault.ledger;
    // RPC holds the payment's ledger and a few before it, but no longer the deposit's.
    world.rpc.oldestLedger = sentAt - 3;
    const [a, c] = [logged(world), logged(world)];
    const restored = await openWallet(a.world, 0);
    const empty = await openWallet(c.world, 2);
    await restored.sync();
    await empty.sync();
    // A wallet that holds nothing reads just as one with a history.
    assert.deepEqual(a.log, c.log);
    const history = await restored.history();
    assert.deepEqual(closedAt(world, history), [
      ["send", world.rpc.closeTime(sentAt) * 1000, world.rpc.closeTime(sentAt) * 1000],
      ["shield", undefined, world.rpc.closeTime(history[1]?.ledger as number) * 1000],
    ]);
    // The sync's own read and the recheck's start where the wallet started, which RPC no longer
    // holds; the newest ledger tells the oldest it holds, from which the times are read.
    const deployed = world.deployment.deployLedger;
    const head = world.vault.ledger;
    assert.deepEqual(
      eventReads(a.log).filter(([start]) => start !== undefined),
      [
        [deployed, 1000],
        [deployed, 1000],
        [head, 1],
        [sentAt - 3, 1000],
      ],
    );
    world.fill(1);
    let before = a.log.length;
    await restored.sync();
    // A later sync reads only its own ledgers: the deposit's time stays unknown.
    assert.equal(eventReads(a.log.slice(before)).length, 1);
    const kept = closedAt(world, await restored.history());
    assert.equal(kept[1]?.[1], undefined);
    // A rescan, whose own read RPC cannot serve either, keeps the times read before and reads for
    // times only past the ledgers read before.
    before = a.log.length;
    await restored.rescan();
    assert.deepEqual(closedAt(world, await restored.history()), kept);
    assert.deepEqual(eventReads(a.log.slice(before)), [
      [deployed, 1000],
      [deployed, 1000],
      [world.vault.ledger, 1],
      [head + 1, 1000],
    ]);
  });

  it("reads close times two pages a sync, going on where the last read stopped, up to where it is due", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    world.advance(20_000);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    const sentAt = world.vault.ledger;
    world.rpc.oldestLedger = sentAt - 2_200;
    world.rpc.scanLedgers = 500;
    let busy = false;
    const { log, world: busyWorld } = logged(world);
    const fetch: FetchLike = async (input, init) => {
      const body = bodyOf(init);
      if (busy && new URL(input).origin === RPC && body?.method === "getEvents") {
        return busyReply(body.id as number);
      }
      return busyWorld.fetch(input, init);
    };
    const restored = await openWallet({ ...world, fetch }, 0);
    const sendTime = async () =>
      (await restored.history()).find((h) => h.kind === "send")?.closedAt;
    // Each sync reads a thousand ledgers on from the last, though the chain goes on far past them.
    await restored.sync();
    world.advance(10_000);
    assert.equal(await sendTime(), undefined);
    // A rescan while RPC is busy leaves the read due.
    busy = true;
    await restored.rescan();
    busy = false;
    await restored.sync();
    assert.equal(await sendTime(), undefined);
    const before = log.length;
    await restored.sync();
    assert.equal(await sendTime(), world.rpc.closeTime(sentAt) * 1000);
    // The last read stops on the first page that reaches where the read was due to.
    const reads = eventReads(log.slice(before));
    const probe = reads.findIndex(([, limit]) => limit === 1);
    assert.equal(reads.slice(probe + 1).length, 1);
  });
});

describe("wallet: keys and state", () => {
  it("restores the balance and the history from the mnemonic alone", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    await alice.sync();
    const restored = await openWallet(world, 0);
    await restored.sync();
    assert.equal((await restored.balance()).spendable, (await alice.balance()).spendable);
    const history = await restored.history();
    const kinds = history.map((h) => h.kind).sort();
    assert.deepEqual(kinds, ["send", "shield"]);
    const send = history.find((h) => h.kind === "send");
    assert.equal(send?.recovered, true);
    assert.equal(send?.amount, 30n * XLM);
    assert.equal(send?.fee, 1n * XLM);
    assert.equal(send?.counterparty, bob.generateAddress());
  });

  it("keeps its state encrypted and reloads it", async () => {
    const world = await createWorld();
    const storage = new MemoryStore();
    const alice = await openWallet(world, 0, storage);
    await alice.shield({ amount: 50n * XLM, signer: world.signer("d") });
    world.advance(3_601);
    world.admitAll();
    await alice.sync();
    const reopened = await openWallet(world, 0, storage);
    assert.equal((await reopened.balance()).spendable, 50n * XLM);
    const address = alice.generateAddress();
    for (const key of storage.keys()) {
      const value = Buffer.from((await storage.get(key)) as Uint8Array);
      assert.ok(!value.includes(Buffer.from(address)));
      assert.ok(!value.includes(Buffer.from("spendable")));
      assert.ok(!value.includes(Buffer.from("notes")));
    }
    const other = await openWallet(world, 1, storage);
    assert.equal((await other.balance()).spendable, 0n);
  });

  it("reports from viewing keys and cannot spend with them", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    await alice.send({ to: bob.generateAddress(), amount: 30n * XLM, maxFee: 2n * XLM });
    const view = async (key: string) =>
      PrivateWallet.openViewOnly({
        deployment: world.deployment,
        allowUnpinnedDeployment: true,
        viewingKey: key,
        storage: new MemoryStore(),
        rpcUrl: RPC,
        fetch: world.fetch,
        clock: world.clock,
      });
    const full = await view(alice.exportViewingKey("full").viewingKey);
    await full.sync();
    assert.equal(full.viewOnly, true);
    assert.equal((await full.balance()).spendable, 69n * XLM);
    assert.ok((await full.history()).some((h) => h.kind === "send"));
    const incoming = await view(alice.exportViewingKey("incoming").viewingKey);
    await incoming.sync();
    const balance = await incoming.balance();
    assert.equal(balance.spendsUnknown, true);
    // without nk the spent note still counts, with the change it produced
    assert.equal(balance.spendable, 100n * XLM + 69n * XLM);
    await assert.rejects(
      full.send({ to: bob.generateAddress(), amount: 1n, maxFee: 2n * XLM }),
      isError("view_only"),
    );
    assert.throws(() => incoming.exportViewingKey("full"), isError("view_only"));
    assert.match(alice.exportViewingKey("full").warning, /whole history/);
  });

  it("discloses one payment to a third party, with esk from the sender", async () => {
    const { world, alice } = await funded();
    const bob = await openWallet(world, 1);
    const sent = await alice.send({
      to: bob.generateAddress(),
      amount: 30n * XLM,
      maxFee: 2n * XLM,
    });
    await alice.sync();
    await bob.sync();
    const payment = world.vault.leaves.find(
      (l) => l.txHash === sent.txHash && (bob as PrivateWallet) !== undefined,
    );
    const leaf = (await bob.history()).find((h) => h.kind === "receive")?.leafIndex as number;
    assert.ok(payment !== undefined);
    const options = {
      deployment: world.deployment,
      allowUnpinnedDeployment: true,
      rpcUrl: RPC,
      fetch: world.fetch,
      indexers: [INDEXER],
    };
    const fromSender = await alice.disclosePayment({
      txHash: sent.txHash as string,
      leafIndex: leaf,
    });
    assert.ok(fromSender.esk !== undefined);
    const check = await PrivateWallet.verifyDisclosure(fromSender, options);
    assert.equal(check.value, 30n * XLM);
    assert.equal(check.address, bob.generateAddress());
    assert.equal(check.senderProven, true);
    assert.equal(check.confirmedBy, "chain");
    const fromRecipient = await bob.disclosePayment({
      txHash: sent.txHash as string,
      leafIndex: leaf,
    });
    assert.equal(fromRecipient.esk, undefined);
    assert.equal(
      (await PrivateWallet.verifyDisclosure(fromRecipient, options)).senderProven,
      false,
    );
    await assert.rejects(
      PrivateWallet.verifyDisclosure(
        { ...fromSender, note: { ...fromSender.note, value: "1" } },
        options,
      ),
      isError("invalid_argument"),
    );
    // Once RPC no longer holds the transaction, only an explicit choice accepts the indexer.
    world.rpc.records.delete(sent.txHash as string);
    await assert.rejects(
      PrivateWallet.verifyDisclosure(fromSender, options),
      isError("history_unavailable"),
    );
    const indexerOnly = await PrivateWallet.verifyDisclosure(fromSender, {
      ...options,
      acceptIndexerOnly: true,
    });
    assert.equal(indexerOnly.confirmedBy, "indexer");
    assert.equal(indexerOnly.senderProven, true);
  });
});
