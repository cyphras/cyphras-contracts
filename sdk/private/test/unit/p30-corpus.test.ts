import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { gunzipSync } from "node:zlib";
import { Networks, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk/base";
import type { FetchLike } from "../../src/net/http.ts";
import { SorobanRpc } from "../../src/net/rpc.ts";
import { SDK_ROOT } from "../helpers.ts";

// Mainnet transactions from protocol 30 ledgers, as RPC getTransactions served them, unmodified:
// one of each kind in a run of ledgers and two whose authorizations use credentials of type 2.
interface Item {
  readonly status: string;
  readonly txHash: string;
  readonly ledger: number;
  readonly envelopeXdr: string;
  readonly resultXdr: string;
  readonly resultMetaXdr: string;
  readonly diagnosticEventsXdr?: string[];
  readonly events?: { readonly contractEventsXdr?: string[][] };
}

const CORPUS = JSON.parse(
  gunzipSync(readFileSync(join(SDK_ROOT, "test", "fixtures", "p30-mainnet.json.gz"))).toString(),
) as { transactions: Item[] };

const answering =
  (result: unknown): FetchLike =>
  async () =>
    new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });

const credentials = (envelope: xdr.TransactionEnvelope): string[] => {
  const tx =
    envelope.switch().name === "envelopeTypeTxFeeBump"
      ? envelope.feeBump().tx().innerTx().v1().tx()
      : envelope.v1().tx();
  return tx
    .operations()
    .filter((op) => op.body().switch().name === "invokeHostFunction")
    .flatMap((op) => op.body().invokeHostFunctionOp().auth())
    .map((a) => a.credentials().switch().name);
};

describe("mainnet protocol 30 transactions", () => {
  it("holds transactions with type 2 credentials among others", () => {
    const kinds = CORPUS.transactions.flatMap((t) =>
      credentials(xdr.TransactionEnvelope.fromXDR(t.envelopeXdr, "base64")),
    );
    assert.ok(kinds.includes("sorobanCredentialsAddressV2"));
    assert.ok(CORPUS.transactions.length >= 20);
  });

  it("decodes every envelope, result, meta and diagnostic event through the SDK's RPC client", async () => {
    for (const t of CORPUS.transactions) {
      const reply = {
        status: t.status,
        latestLedger: t.ledger + 10,
        oldestLedger: t.ledger - 10,
        ledger: t.ledger,
        envelopeXdr: t.envelopeXdr,
        resultXdr: t.resultXdr,
        resultMetaXdr: t.resultMetaXdr,
        ...(t.diagnosticEventsXdr === undefined
          ? {}
          : { diagnosticEventsXdr: t.diagnosticEventsXdr }),
      };
      const status = await new SorobanRpc("http://rpc.test", answering(reply)).getTransaction(
        t.txHash,
      );
      assert.equal(status.status, t.status);
      assert.equal(status.envelope, t.envelopeXdr);
      const tx = TransactionBuilder.fromXDR(t.envelopeXdr, Networks.PUBLIC);
      assert.equal(Buffer.from(tx.hash()).toString("hex"), t.txHash);
      xdr.TransactionResult.fromXDR(t.resultXdr, "base64");
    }
  });

  it("decodes every contract event through the SDK's event reader", async () => {
    const events = CORPUS.transactions.flatMap((t) =>
      (t.events?.contractEventsXdr ?? []).flat().map((raw, i) => {
        const e = xdr.ContractEvent.fromXDR(raw, "base64");
        const id = e.contractId();
        return {
          id: `${t.ledger}-${t.txHash.slice(0, 8)}-${i}`,
          ledger: t.ledger,
          ledgerClosedAt: "2026-12-08T00:00:00Z",
          txHash: t.txHash,
          contractId:
            id === null
              ? ""
              : StrKey.encodeContract(id as unknown as Parameters<typeof StrKey.encodeContract>[0]),
          topic: e
            .body()
            .v0()
            .topics()
            .map((s) => s.toXDR("base64")),
          value: e.body().v0().data().toXDR("base64"),
          inSuccessfulContractCall: true,
        };
      }),
    );
    assert.ok(events.length > 0);
    const page = await new SorobanRpc(
      "http://rpc.test",
      answering({ events, latestLedger: 65_874_900, oldestLedger: 65_000_000 }),
    ).getEvents({ contractId: "", startLedger: 65_000_000 });
    assert.equal(page.events.length, events.length);
  });
});
