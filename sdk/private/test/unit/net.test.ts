import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { CyphrasError } from "../../src/errors.ts";
import { P } from "../../src/field.ts";
import { Fields, type FetchLike, MAX_REPLY_BYTES } from "../../src/net/http.ts";
import { IndexerClient } from "../../src/net/indexer.ts";
import { RelayerClient } from "../../src/net/relayer.ts";
import { SorobanRpc } from "../../src/net/rpc.ts";
import { StrKey, nativeToScVal, xdr } from "@stellar/stellar-sdk/base";
import { IndexerSource, RpcEventSource } from "../../src/wallet/sources.ts";
import { vaultErrorName } from "../../src/vault/errors.ts";
import { parseVaultErrors } from "../../scripts/vault-errors.ts";
import { SDK_ROOT } from "../helpers.ts";
import { eventId, ledgerEnd } from "../support/rpc.ts";
import { ERROR } from "../support/vault.ts";

const reply =
  (status: number, body: unknown): FetchLike =>
  async () =>
    new Response(JSON.stringify(body), { status });

const isCode = (code: string) => (err: unknown) => err instanceof CyphrasError && err.code === code;

describe("vault errors", () => {
  it("map every code of the contract source copied from the contracts branch", () => {
    const source = readFileSync(join(SDK_ROOT, "test", "fixtures", "vault-error.rs"), "utf8");
    const errors = parseVaultErrors(source);
    assert.ok(errors.size >= 40);
    for (const [code, name] of errors) assert.equal(vaultErrorName(code), name);
    // Codes start at 100, clear of the Stellar Asset Contract's own small codes.
    assert.equal(vaultErrorName(103), "Halted");
    assert.equal(vaultErrorName(143), "NothingClaimable");
    assert.equal(vaultErrorName(4), undefined);
  });

  it("agree with the codes the vault model refuses with", () => {
    for (const [name, code] of Object.entries(ERROR)) assert.equal(vaultErrorName(code), name);
  });
});

describe("strict reply fields", () => {
  const f = Fields.of(
    {
      a: "0x" + "00".repeat(31) + "05",
      b: "ff".repeat(32),
      c: (P + 1n).toString(16).padStart(64, "0"),
      d: "-12",
      e: "012",
      bytes: "abcd",
      upper: "ABCD",
    },
    "indexer_fault",
    "reply",
  );

  it("reads field elements with or without 0x and only below p", () => {
    assert.equal(f.field("a"), 5n);
    assert.throws(() => f.field("b"), isCode("indexer_fault"));
    assert.throws(() => f.field("c"), isCode("indexer_fault"));
  });

  it("reads decimal amounts and exact-length lowercase hex", () => {
    assert.equal(f.amount("d"), -12n);
    assert.throws(() => f.amount("e"), isCode("indexer_fault"));
    assert.deepEqual(f.bytes("bytes", 2), Uint8Array.of(0xab, 0xcd));
    assert.throws(() => f.bytes("bytes", 3), isCode("indexer_fault"));
    assert.throws(() => f.bytes("upper", 2), isCode("indexer_fault"));
    assert.throws(() => f.string("missing"), isCode("indexer_fault"));
  });
});

describe("indexer client", () => {
  const leaf = (index: number) => ({
    index,
    commitment: "0x" + index.toString(16).padStart(64, "0"),
    ciphertext: "00".repeat(181),
    ledger: 7,
    tx_hash: "aa".repeat(32),
  });

  it("accepts a page of contiguous leaves", async () => {
    const indexer = new IndexerClient(
      "http://i",
      reply(200, { page: 1, leaves: [leaf(1024), leaf(1025)] }),
    );
    const leaves = await indexer.leaves(1);
    assert.deepEqual(
      leaves.map((l) => l.index),
      [1024, 1025],
    );
  });

  it("refuses another page, a gap or a short ciphertext", async () => {
    for (const body of [
      { page: 0, leaves: [leaf(1024)] },
      { page: 1, leaves: [leaf(1024), leaf(1026)] },
      { page: 1, leaves: [{ ...leaf(1024), ciphertext: "00".repeat(180) }] },
    ]) {
      await assert.rejects(
        new IndexerClient("http://i", reply(200, body)).leaves(1),
        isCode("indexer_fault"),
      );
    }
  });

  it("refuses nullifiers out of chain order and reports a busy indexer as unavailable", async () => {
    const n = (ledger: number) => ({
      nullifier: "0x" + "01".repeat(32),
      ledger,
      tx_hash: "bb".repeat(32),
    });
    const unordered = reply(200, {
      nullifiers: [n(9), n(8)],
      next_cursor: null,
      complete_to: 10,
    });
    await assert.rejects(
      new IndexerClient("http://i", unordered).nullifiers(5),
      isCode("indexer_fault"),
    );
    await assert.rejects(
      new IndexerClient("http://i", reply(503, { ready: false, code: "lagging" })).leaves(0),
      isCode("service_unavailable"),
    );
    await assert.rejects(
      new IndexerClient("http://i", async () => {
        throw new TypeError("offline");
      }).leaves(0),
      (err: unknown) =>
        isCode("service_unavailable")(err) && !(err as Error).message.includes("http://i"),
    );
  });

  it("leaves nullifiers past the complete-to ledger for the next sync", async () => {
    const n = (ledger: number, byte: string) => ({
      nullifier: byte.repeat(32),
      ledger,
      tx_hash: "bb".repeat(32),
    });
    const indexer = new IndexerClient(
      "http://i",
      reply(200, { nullifiers: [n(9, "01"), n(12, "02")], next_cursor: null, complete_to: 10 }),
    );
    const set = await new IndexerSource(indexer, 64).nullifiers(5);
    assert.deepEqual(
      set.nullifiers.map((x) => x.ledger),
      [9],
    );
    assert.equal(set.completeToLedger, 10);
  });

  it("stops at its page cap with the nullifiers complete up to the last ledger before it", async () => {
    const n = (ledger: number, byte: string) => ({
      nullifier: byte.repeat(32),
      ledger,
      tx_hash: "bb".repeat(32),
    });
    const pages: Record<string, unknown>[] = [
      { nullifiers: [n(9, "01"), n(10, "02")], next_cursor: "2", complete_to: 20 },
      { nullifiers: [n(10, "03"), n(12, "04")], next_cursor: "4", complete_to: 20 },
      { nullifiers: [n(15, "05")], next_cursor: null, complete_to: 20 },
    ];
    let served = 0;
    const indexer = new IndexerClient("http://i", async () => {
      return new Response(JSON.stringify(pages[served++]), { status: 200 });
    });
    const set = await new IndexerSource(indexer, 2).nullifiers(5);
    assert.equal(served, 2);
    assert.equal(set.completeToLedger, 11);
    assert.deepEqual(
      set.nullifiers.map((x) => x.ledger),
      [9, 10, 10],
    );
  });

  it("refuses a reply larger than any a service sends", async () => {
    const huge = new IndexerClient(
      "http://i",
      reply(200, { page: 0, leaves: [], padding: "x".repeat(MAX_REPLY_BYTES) }),
    );
    await assert.rejects(huge.leaves(0), isCode("service_unavailable"));
  });

  it("reads the entry queue with null for absent values", async () => {
    const depositor = "GA53HZCSOZI5ZUDYCMYXXUGHO7XEZSM3BYW4M5FGSTYGKWMGVL7QLFB3";
    const pending = {
      id: 3,
      depositor,
      amount: "50000000",
      created_at: 1_759_000_000,
      earliest_admission: null,
      attested: false,
      flag_reason: 2,
      flagged_at: 1_759_000_100,
    };
    const resolved = {
      id: 2,
      depositor,
      amount: "10000000",
      created_at: 1_758_990_000,
      outcome: "admitted",
      reason: 0,
      resolved_at: 1_758_999_000,
      leaf_index0: 6,
      leaf_index1: 7,
    };
    const body = { pending: [pending], resolved: [resolved], attested_up_to: 2, complete_to: 90 };
    const queue = await new IndexerClient("http://i", reply(200, body)).deposits();
    assert.equal(queue.pending[0]?.earliestAdmission, undefined);
    assert.deepEqual(queue.pending[0]?.flag, { reason: 2, flaggedAt: 1_759_000_100 });
    assert.deepEqual(queue.resolved[0]?.leafIndices, [6, 7]);
    const unflagged = { ...pending, flag_reason: null, flagged_at: null };
    const plain = await new IndexerClient(
      "http://i",
      reply(200, { ...body, pending: [unflagged] }),
    ).deposits();
    assert.equal(plain.pending[0]?.flag, undefined);
    await assert.rejects(
      new IndexerClient(
        "http://i",
        reply(200, { ...body, resolved: [{ ...resolved, leaf_index1: null }] }),
      ).deposits(),
      isCode("indexer_fault"),
    );
  });
});

describe("indexer exit queue", () => {
  const exit = (id: number, state: string, position?: number) => ({
    id,
    state,
    ...(position === undefined ? {} : { position, paid_by: 1_759_100_000 }),
    payout: "100",
    fee: "1",
    payout_paid: "0",
    fee_paid: "0",
    payout_left: "100",
    fee_left: "1",
    tx_hash: "cc".repeat(32),
  });
  const queue = (exits: unknown[], head = 3, tail = 5) =>
    new IndexerClient("http://i", reply(200, { head, tail, exits, complete_to: 50 })).exits();

  it("reads queued, stranded and settled exits around the head", async () => {
    const q = await queue([
      exit(3, "paid_in_part", 0),
      exit(4, "queued", 1),
      exit(1, "stranded"),
      exit(2, "settled"),
    ]);
    assert.deepEqual(
      q.exits.map((e) => [e.id, e.state, e.position]),
      [
        [3, "paid_in_part", 0],
        [4, "queued", 1],
        [1, "stranded", undefined],
        [2, "settled", undefined],
      ],
    );
  });

  it("reads the exit list exactly as the services serve it", async () => {
    const hash = (c: string) => c.repeat(64);
    const recipient = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
    const relayer = "GCEZWKCA5VLDNRLN3RPRJMRZOX3Z6G5CHCGSNFHEYVXM3XOJMDS674JZ";
    const exit = (id: number, state: string, left: readonly [string, string]) => ({
      id,
      state,
      payout: "100",
      fee: "1",
      payout_paid: "0",
      fee_paid: "0",
      payout_requeued: "0",
      fee_requeued: "0",
      payout_left: left[0],
      fee_left: left[1],
      recipient,
      relayer,
      queued_at: 1_728_000_000,
      queued_ledger: 40,
      tx_hash: hash("a"),
    });
    const at = (ledger: number) => 1_728_000_000 + 5 * ledger;
    const body = {
      head: 5,
      tail: 7,
      queued_total: "262",
      max_daily_outflow: "1000",
      window: { day: 20_000, used: "300", resets_at: 1_728_086_400 },
      halted_until: 0,
      exits: [
        {
          ...exit(5, "paid_in_part", ["60", "1"]),
          position: 0,
          payout_paid: "40",
          paid_by: 1_728_086_399,
        },
        {
          ...exit(6, "queued", ["100", "0"]),
          position: 1,
          fee: "0",
          tx_hash: hash("e"),
          requeued_from: 3,
          paid_by: 1_728_172_799,
        },
        {
          ...exit(2, "settled", ["0", "0"]),
          payout_paid: "100",
          fee_paid: "1",
          settled_ledger: 50,
          settled_at: at(50),
          settled_tx: hash("c"),
        },
        {
          ...exit(3, "requeued", ["0", "0"]),
          fee_paid: "1",
          payout_requeued: "100",
          stranded_ledger: 45,
          stranded_at: at(45),
          stranded_tx: hash("d"),
          requeued_to: [6],
          requeued_ledger: 48,
          requeued_at: at(48),
          requeued_tx: hash("e"),
        },
        {
          ...exit(4, "stranded", ["100", "1"]),
          stranded_ledger: 46,
          stranded_at: at(46),
          stranded_tx: hash("f"),
        },
      ],
      complete_to: 60,
    };
    const q = await new IndexerClient("http://i", reply(200, body)).exits();
    assert.deepEqual([q.head, q.tail, q.completeTo], [5, 7, 60]);
    assert.deepEqual(
      q.exits.map((e) => [
        e.id,
        e.state,
        e.position,
        e.paidBy,
        e.payoutLeft,
        e.feeLeft,
        e.requeuedFrom,
        e.requeuedTo,
      ]),
      [
        [5, "paid_in_part", 0, 1_728_086_399, 60n, 1n, undefined, []],
        [6, "queued", 1, 1_728_172_799, 100n, 0n, 3, []],
        [2, "settled", undefined, undefined, 0n, 0n, undefined, []],
        [3, "requeued", undefined, undefined, 0n, 0n, undefined, [6]],
        [4, "stranded", undefined, undefined, 100n, 1n, undefined, []],
      ],
    );
    assert.equal(q.exits[1]?.txHash, hash("e"));
  });

  it("refuses a queue with a gap, a misplaced exit or an unknown state", async () => {
    for (const exits of [
      [exit(3, "queued", 0)],
      [exit(3, "queued", 0), exit(5, "queued", 2)],
      [exit(3, "queued", 0), exit(4, "queued", 1), exit(4, "stranded")],
      [exit(3, "queued", 0), exit(4, "lost", 1)],
    ]) {
      await assert.rejects(queue(exits), isCode("indexer_fault"));
    }
  });

  it("reads a requeued exit and the links between it and the exits claims queued from it", async () => {
    const q = await queue([
      exit(3, "queued", 0),
      { ...exit(4, "queued", 1), requeued_from: 1 },
      { ...exit(1, "requeued"), requeued_to: [4] },
    ]);
    assert.deepEqual(
      q.exits.map((e) => [e.id, e.state, e.requeuedFrom, e.requeuedTo]),
      [
        [3, "queued", undefined, []],
        [4, "queued", 1, []],
        [1, "requeued", undefined, [4]],
      ],
    );
  });

  it("refuses a requeue link to an exit queued no later than the one it came from", async () => {
    for (const link of [
      { requeued_from: 4 },
      { requeued_from: 5 },
      { requeued_to: [2] },
      { requeued_to: [1] },
      { requeued_to: ["4"] },
    ]) {
      await assert.rejects(
        queue([exit(3, "queued", 0), { ...exit(4, "queued", 1), ...link }]),
        isCode("indexer_fault"),
      );
    }
  });
});

describe("relayer client", () => {
  const proof = {
    a: "",
    b: "",
    c: "",
    root: "",
    public_amount: "",
    ext_data_hash: "",
    input_nullifiers: ["", ""] as [string, string],
    output_commitments: ["", ""] as [string, string],
  };
  const ext = {
    vault: "",
    network_id: "",
    deadline: 0,
    ext_amount: "0",
    fee: "0",
    recipient: "",
    relayer: "",
    encrypted_output0: "",
    encrypted_output1: "",
  };

  const HELD_ID = "0f".repeat(16);

  it("takes the hash of a submission, or the ID of one held until not_before", async () => {
    const hash = "ab".repeat(32);
    const sent = await new RelayerClient("http://r", reply(202, { hash })).submit(proof, ext);
    assert.deepEqual(sent, { accepted: true, hash, heldId: undefined });
    const held = new RelayerClient("http://r", reply(202, { held: true, id: HELD_ID }));
    assert.deepEqual(await held.submit(proof, ext, 1_800_000_000), {
      accepted: true,
      hash: undefined,
      heldId: HELD_ID,
    });
    // Only a delayed request may come back without a hash, and then with its ID.
    await assert.rejects(held.submit(proof, ext), isCode("service_rejected"));
    for (const body of [
      {},
      { held: true },
      { held: true, id: "0F".repeat(16) },
      { held: true, id: "0f" },
    ]) {
      await assert.rejects(
        new RelayerClient("http://r", reply(202, body)).submit(proof, ext, 1_800_000_000),
        isCode("service_rejected"),
      );
    }
  });

  it("reads every error code of a submission and the reason of a refusal", async () => {
    for (const error of [
      "bad_request",
      "wrong_vault",
      "fee_too_low",
      "fee_above_cap",
      "duplicate",
      "paused",
      "rejected",
      "rate_limited",
      "unavailable",
      "restore_needed",
      "network_fee_high",
    ]) {
      const result = await new RelayerClient("http://r", reply(400, { error })).submit(proof, ext);
      assert.deepEqual(result, {
        accepted: false,
        error,
        reason: undefined,
        networkFee: undefined,
      });
    }
    const refused = await new RelayerClient(
      "http://r",
      reply(403, { error: "refused", reason: 1 }),
    ).submit(proof, ext);
    assert.deepEqual(refused, {
      accepted: false,
      error: "refused",
      reason: 1,
      networkFee: undefined,
    });
    const odd = await new RelayerClient("http://r", reply(418, { error: "teapot" })).submit(
      proof,
      ext,
    );
    assert.deepEqual(odd, {
      accepted: false,
      error: "unknown",
      reason: undefined,
      networkFee: undefined,
    });
    await assert.rejects(
      new RelayerClient("http://r", reply(503, { error: "unavailable" })).quote(),
      (err: unknown) =>
        isCode("service_rejected")(err) && (err as CyphrasError).details["code"] === "unavailable",
    );
  });

  it("reads a transaction's status, with the code of a failure and the exit it queued", async () => {
    const hash = "aa".repeat(32);
    const tx = (status: number, body: unknown) =>
      new RelayerClient("http://r", reply(status, body)).tx(hash);
    assert.deepEqual(await tx(200, { status: "pending" }), {
      status: "pending",
      code: undefined,
      exitId: undefined,
    });
    assert.deepEqual(await tx(200, { status: "success", exit_id: 4 }), {
      status: "success",
      code: undefined,
      exitId: 4,
    });
    assert.deepEqual(await tx(200, { status: "failed", code: "rejected" }), {
      status: "failed",
      code: "rejected",
      exitId: undefined,
    });
    assert.equal(await tx(404, { error: "not_found" }), undefined);
    await assert.rejects(tx(200, { status: "lost" }), isCode("service_rejected"));
    await assert.rejects(tx(200, { status: "success", exit_id: 0 }), isCode("service_rejected"));
    await assert.rejects(tx(429, { error: "rate_limited" }), isCode("service_unavailable"));
  });

  it("follows a held request by its ID until it is sent or fails", async () => {
    const hash = "bb".repeat(32);
    const held = (status: number, body: unknown) =>
      new RelayerClient("http://r", reply(status, body)).held(HELD_ID);
    const none = { hash: undefined, code: undefined, reason: undefined, exitId: undefined };
    assert.deepEqual(await held(200, { status: "held" }), { ...none, status: "held" });
    assert.deepEqual(await held(200, { status: "pending", hash }), {
      ...none,
      status: "pending",
      hash,
    });
    assert.deepEqual(await held(200, { status: "success", hash, exit_id: 2 }), {
      ...none,
      status: "success",
      hash,
      exitId: 2,
    });
    // refused by the screening when it was due, so never sent
    assert.deepEqual(await held(200, { status: "failed", code: "refused", reason: 3 }), {
      ...none,
      status: "failed",
      code: "refused",
      reason: 3,
    });
    assert.deepEqual(await held(200, { status: "failed", hash, code: "rejected" }), {
      ...none,
      status: "failed",
      hash,
      code: "rejected",
    });
    // cancelled by its client before it was due
    assert.deepEqual(await held(200, { status: "cancelled" }), { ...none, status: "cancelled" });
    // a relayer that restarted no longer knows the request
    assert.equal(await held(404, { error: "not_found" }), undefined);
    for (const body of [
      { status: "held", hash },
      { status: "cancelled", hash },
      { status: "pending" },
      { status: "success" },
      { status: "sent", hash },
      { status: "pending", hash: "BB".repeat(32) },
    ]) {
      await assert.rejects(held(200, body), isCode("service_rejected"));
    }
  });
});

describe("relayer client: cancels and pauses", () => {
  const HELD_ID = "0f".repeat(16);

  it("cancels a held request by its ID with DELETE, and tells when the relayer holds none", async () => {
    const methods: string[] = [];
    const answer =
      (status: number, body: unknown): FetchLike =>
      async (input, init) => {
        methods.push(`${init?.method} ${new URL(input).pathname}`);
        return new Response(JSON.stringify(body), { status });
      };
    const cancel = (status: number, body: unknown) =>
      new RelayerClient("http://r", answer(status, body)).cancelHeld(HELD_ID);
    assert.equal(await cancel(200, { status: "cancelled" }), true);
    assert.deepEqual(methods, [`DELETE /v1/held/${HELD_ID}`]);
    assert.equal(await cancel(404, { error: "not_found" }), false);
    await assert.rejects(cancel(200, { status: "held" }), isCode("service_rejected"));
    await assert.rejects(cancel(503, { error: "unavailable" }), isCode("service_unavailable"));
  });

  it("reads whether relaying is paused from the relayer's health", async () => {
    const health = {
      ready: false,
      vault: StrKey.encodeContract(Buffer.alloc(32, 1)),
      network_id: "00".repeat(32),
      fee_address: StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 2)),
      paused: true,
    };
    const paused = await new RelayerClient("http://r", reply(503, health)).health();
    assert.equal(paused.paused, true);
    assert.equal(paused.ready, false);
    const { paused: _, ...plain } = health;
    assert.equal((await new RelayerClient("http://r", reply(200, plain)).health()).paused, false);
  });
});

describe("RPC client", () => {
  it("reports JSON-RPC errors by method and code only", async () => {
    const rpc = new SorobanRpc(
      "http://rpc",
      reply(200, { jsonrpc: "2.0", id: 1, error: { code: -32600, message: "secret detail" } }),
    );
    await assert.rejects(rpc.getLatestLedger(), (err: unknown) => {
      assert.ok(isCode("rpc_error")(err));
      assert.deepEqual((err as CyphrasError).details, { method: "getLatestLedger", code: -32600 });
      assert.ok(!(err as Error).message.includes("secret detail"));
      return true;
    });
  });

  it("refuses a ledger entry modified after the ledger the reply is of", async () => {
    const key = xdr.LedgerKey.account(
      new xdr.LedgerKeyAccount({
        accountId: xdr.PublicKey.publicKeyTypeEd25519(Buffer.alloc(32, 1)),
      }),
    );
    const data = xdr.LedgerEntryData.contractData(
      new xdr.ContractDataEntry({
        ext: new xdr.ExtensionPoint(0),
        contract: xdr.ScAddress.scAddressTypeContract(Buffer.alloc(32, 2) as never),
        key: xdr.ScVal.scvU32(1),
        durability: xdr.ContractDataDurability.persistent(),
        val: xdr.ScVal.scvU32(2),
      }),
    );
    const entries = (modified: number) =>
      reply(200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          entries: [
            {
              key: key.toXDR("base64"),
              xdr: data.toXDR("base64"),
              lastModifiedLedgerSeq: modified,
            },
          ],
          latestLedger: 100,
        },
      });
    const read = await new SorobanRpc("http://rpc", entries(100)).getLedgerEntries([key]);
    assert.equal(read.entries.size, 1);
    await assert.rejects(
      new SorobanRpc("http://rpc", entries(101)).getLedgerEntries([key]),
      isCode("rpc_error"),
    );
  });

  it("reads the close times of the events' ledgers and of the range RPC holds", async () => {
    const rpc = new SorobanRpc(
      "http://rpc",
      reply(200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          events: [],
          cursor: ledgerEnd(2_000),
          latestLedger: 2_000,
          oldestLedger: 1_000,
          latestLedgerCloseTime: "1700005000",
          oldestLedgerCloseTime: "1700000000",
        },
      }),
    );
    const page = await rpc.getEvents({ contractId: "C", startLedger: 1_500 });
    assert.equal(page.latestCloseTime, 1_700_005_000);
    assert.equal(page.oldestCloseTime, 1_700_000_000);
  });

  it("gives the close times of the oldest ledger RPC holds, of the first event's and of the latest", async () => {
    const vault = StrKey.encodeContract(Buffer.alloc(32, 9));
    const spend = {
      type: "contract",
      ledger: 1_500,
      ledgerClosedAt: new Date(1_700_002_500_000).toISOString(),
      contractId: vault,
      id: eventId(1_500, 1),
      txHash: "ab".repeat(32),
      inSuccessfulContractCall: true,
      topic: [xdr.ScVal.scvSymbol("new_nullifier").toXDR("base64")],
      value: xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol("nullifier"),
          val: nativeToScVal(7n, { type: "u256" }),
        }),
      ]).toXDR("base64"),
    };
    const rpc = new SorobanRpc(
      "http://rpc",
      reply(200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          events: [spend],
          cursor: ledgerEnd(2_000),
          latestLedger: 2_000,
          oldestLedger: 1_000,
          latestLedgerCloseTime: "1700005000",
          oldestLedgerCloseTime: "1700000000",
        },
      }),
    );
    const events = await new RpcEventSource(rpc, vault, 1_200, 1).events();
    assert.deepEqual(events.times, [
      { ledger: 1_000, at: 1_700_000_000 },
      { ledger: 1_500, at: 1_700_002_500 },
      { ledger: 2_000, at: 1_700_005_000 },
    ]);
  });

  it("reads the vault error of a failed simulation", async () => {
    const rpc = new SorobanRpc(
      "http://rpc",
      reply(200, {
        jsonrpc: "2.0",
        id: 1,
        result: { error: "HostError: Error(Contract, #42)", latestLedger: 5 },
      }),
    );
    const simulation = await rpc.simulateTransaction("AAAA");
    assert.equal(simulation.failed, true);
    assert.equal(simulation.contractError, 42);
  });
});
