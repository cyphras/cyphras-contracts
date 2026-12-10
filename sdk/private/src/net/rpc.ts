import { StrKey, xdr } from "@stellar/stellar-sdk/base";
import { CyphrasError, fail } from "../errors.ts";
import { type FetchLike, Fields, requestJson } from "./http.ts";

export interface LedgerEntry {
  readonly key: xdr.LedgerKey;
  readonly data: xdr.LedgerEntryData;
  readonly lastModifiedLedger: number;
  readonly liveUntilLedger: number | undefined;
}

export interface LedgerEntries {
  readonly latestLedger: number;
  // Keyed by the base64 XDR of each requested key; keys with no entry are absent. An archived
  // entry is present, with a liveUntilLedger at or before latestLedger, 0 once the network evicted
  // it.
  readonly entries: ReadonlyMap<string, LedgerEntry>;
}

// A RestoreFootprint transaction a call needs to land first: its Soroban data and resource fee.
export interface RestorePreamble {
  readonly transactionData: xdr.SorobanTransactionData;
  readonly minResourceFee: bigint;
}

export interface Simulation {
  readonly transactionData: string;
  readonly minResourceFee: bigint;
  readonly auth: readonly string[];
  readonly result: xdr.ScVal | undefined;
  readonly latestLedger: number;
  // The archived entries the call restores itself, which its transaction data marks among its
  // read-write entries, in footprint order.
  readonly archived: readonly xdr.LedgerKey[];
  readonly restorePreamble: RestorePreamble | undefined;
  // The vault error code when the simulation failed in the contract.
  readonly contractError: number | undefined;
  readonly failed: boolean;
}

export type SendStatus = "PENDING" | "DUPLICATE" | "TRY_AGAIN_LATER" | "ERROR";

// A contract event of one transaction, read from its result meta.
export interface MetaEvent {
  readonly contractId: string | undefined;
  readonly topic: readonly xdr.ScVal[];
  readonly value: xdr.ScVal;
}

export interface TransactionStatus {
  readonly status: "SUCCESS" | "FAILED" | "NOT_FOUND";
  readonly ledger: number | undefined;
  // The ledgers RPC holds transactions of, the oldest when it says.
  readonly latestLedger: number;
  readonly oldestLedger: number | undefined;
  readonly returnValue: xdr.ScVal | undefined;
  readonly events: readonly MetaEvent[];
  // A failure whose diagnostic events name an error of the host's storage, as of a call that
  // touched an entry its footprint does not hold; and whether a failure's reply carries any
  // diagnostic events, without which it cannot show one.
  readonly conflict: boolean;
  readonly diagnosed: boolean;
  // A failure whose result is that the call touched an archived entry it did not restore.
  readonly archived: boolean;
  // The envelope that landed, as base64 XDR, which for a transaction asked for by the hash of the
  // one inside a fee bump is that fee bump.
  readonly envelope: string | undefined;
}

export interface ContractEvent {
  readonly id: string;
  readonly ledger: number;
  // Unix seconds at which its ledger closed, when RPC says.
  readonly closedAt: number | undefined;
  readonly txHash: string;
  readonly contractId: string;
  readonly topic: readonly xdr.ScVal[];
  readonly value: xdr.ScVal;
  readonly successful: boolean;
}

export interface EventPage {
  readonly events: readonly ContractEvent[];
  readonly cursor: string | undefined;
  readonly latestLedger: number;
  readonly oldestLedger: number;
  // Unix seconds at which those two ledgers closed, when RPC says.
  readonly latestCloseTime: number | undefined;
  readonly oldestCloseTime: number | undefined;
}

// A close time, which RPC sends as a decimal string of Unix seconds.
const closeTime = (f: Fields, key: string): number | undefined =>
  f.has(key) ? Number(f.amount(key)) : undefined;

export const keyId = (key: xdr.LedgerKey): string => key.toXDR("base64");

// An entry the network archives when its TTL runs out, and restores: contract code or persistent
// contract data.
export const isPersistent = (key: xdr.LedgerKey): boolean =>
  key.switch().name === "contractCode" ||
  (key.switch().name === "contractData" && key.contractData().durability().name === "persistent");

function sorobanData(f: Fields, key: string): xdr.SorobanTransactionData {
  let data: xdr.SorobanTransactionData;
  try {
    data = xdr.SorobanTransactionData.fromXDR(f.string(key), "base64");
  } catch (err) {
    if (err instanceof CyphrasError) throw err;
    return f.fault(`${key} is not SorobanTransactionData XDR`);
  }
  if (BigInt(data.resourceFee().toString()) < 0n) f.fault(`${key} has a negative resource fee`);
  return data;
}

function fee(f: Fields, key: string): bigint {
  const value = f.amount(key);
  if (value < 0n) f.fault(`${key} is negative`);
  return value;
}

// The read-write entries the data marks as archived. The network refuses data whose marks are not
// ascending, fall outside the read-write entries or name an entry that is not persistent.
function archivedEntries(f: Fields, data: xdr.SorobanTransactionData): xdr.LedgerKey[] {
  const ext = data.ext();
  if (ext.switch() !== 1) return [];
  const readWrite = data.resources().footprint().readWrite();
  let last = -1;
  return ext
    .resourceExt()
    .archivedSorobanEntries()
    .map((i) => {
      const key = readWrite[i];
      if (i <= last || key === undefined || !isPersistent(key)) {
        f.fault("the archived entries are not ascending persistent read-write entries");
      }
      last = i;
      return key;
    });
}

// Whether a transaction's result is that its call touched an archived entry it did not restore.
function entryArchived(result: xdr.TransactionResult): boolean {
  const outer = result.result();
  const results =
    outer.switch().name === "txFeeBumpInnerFailed"
      ? outer.innerResultPair().result().result().results()
      : outer.switch().name === "txFailed"
        ? outer.results()
        : [];
  return results.some(
    (op) =>
      op.switch().name === "opInner" &&
      op.tr().switch().name === "invokeHostFunction" &&
      op.tr().invokeHostFunctionResult().switch().name === "invokeHostFunctionEntryArchived",
  );
}

// A Soroban RPC client over JSON-RPC 2.0. Failures carry the method and the RPC error code only.
export class SorobanRpc {
  readonly #url: string;
  readonly #fetch: FetchLike;
  #nextId = 1;

  constructor(url: string, fetchFn: FetchLike) {
    this.#url = url;
    this.#fetch = fetchFn;
  }

  async call(method: string, params?: unknown, timeoutMs?: number): Promise<Fields> {
    const { status, body } = await requestJson(this.#fetch, "RPC", this.#url, {
      method: "POST",
      body: { jsonrpc: "2.0", id: this.#nextId++, method, params },
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    });
    const reply = Fields.of(body, "rpc_error", `RPC ${method}`);
    if (reply.has("error")) {
      const error = reply.object("error");
      const code = typeof error.raw("code") === "number" ? (error.raw("code") as number) : 0;
      throw new CyphrasError("rpc_error", `the RPC refused ${method}`, { method, code });
    }
    if (status !== 200) fail("rpc_error", `the RPC answered ${method} with ${status}`, { method });
    return reply.object("result");
  }

  async getNetworkPassphrase(timeoutMs?: number): Promise<string> {
    return (await this.call("getNetwork", undefined, timeoutMs)).string("passphrase");
  }

  async getLatestLedger(): Promise<number> {
    return (await this.call("getLatestLedger")).integer("sequence", 1);
  }

  // An entry modified after the ledger the reply claims to be of contradicts the reply.
  async getLedgerEntries(
    keys: readonly xdr.LedgerKey[],
    timeoutMs?: number,
  ): Promise<LedgerEntries> {
    const wanted = new Map(keys.map((k) => [keyId(k), k]));
    const result = await this.call("getLedgerEntries", { keys: [...wanted.keys()] }, timeoutMs);
    const latestLedger = result.integer("latestLedger", 1);
    const entries = new Map<string, LedgerEntry>();
    const list = result.has("entries") ? result.array("entries") : [];
    list.forEach((raw, i) => {
      const e: Fields = result.item(raw, i, "entries");
      const id = e.string("key");
      const key = wanted.get(id);
      if (key === undefined) e.fault("an entry for a key that was not requested");
      let data: xdr.LedgerEntryData;
      try {
        data = xdr.LedgerEntryData.fromXDR(e.string("xdr"), "base64");
      } catch {
        return e.fault("an entry is not LedgerEntryData XDR");
      }
      const lastModifiedLedger = e.integer("lastModifiedLedgerSeq");
      if (lastModifiedLedger > latestLedger)
        e.fault("an entry was modified after the reply's ledger");
      entries.set(id, {
        key,
        data,
        lastModifiedLedger,
        liveUntilLedger: e.has("liveUntilLedgerSeq") ? e.integer("liveUntilLedgerSeq") : undefined,
      });
    });
    return { latestLedger, entries };
  }

  async simulateTransaction(envelope: string): Promise<Simulation> {
    const r = await this.call("simulateTransaction", { transaction: envelope });
    const latestLedger = r.integer("latestLedger", 1);
    if (r.has("error")) {
      const message = r.string("error");
      const match = /Error\(Contract, #(\d+)\)/.exec(message);
      return {
        transactionData: "",
        minResourceFee: 0n,
        auth: [],
        result: undefined,
        latestLedger,
        archived: [],
        restorePreamble: undefined,
        contractError: match ? Number(match[1]) : undefined,
        failed: true,
      };
    }
    const results = r.has("results") ? r.array("results") : [];
    const first = results.length > 0 ? r.item(results[0], 0, "results") : undefined;
    const preamble = r.has("restorePreamble") ? r.object("restorePreamble") : undefined;
    return {
      transactionData: r.string("transactionData"),
      minResourceFee: fee(r, "minResourceFee"),
      auth: first?.has("auth") ? first.array("auth").map(String) : [],
      result: first?.has("xdr") ? xdr.ScVal.fromXDR(first.string("xdr"), "base64") : undefined,
      latestLedger,
      archived: archivedEntries(r, sorobanData(r, "transactionData")),
      restorePreamble:
        preamble === undefined
          ? undefined
          : {
              transactionData: sorobanData(preamble, "transactionData"),
              minResourceFee: fee(preamble, "minResourceFee"),
            },
      contractError: undefined,
      failed: false,
    };
  }

  async sendTransaction(
    envelope: string,
  ): Promise<{ status: SendStatus; hash: string; latestLedger: number | undefined }> {
    const r: Fields = await this.call("sendTransaction", { transaction: envelope });
    const status = r.string("status");
    if (!["PENDING", "DUPLICATE", "TRY_AGAIN_LATER", "ERROR"].includes(status)) {
      r.fault("unknown send status");
    }
    return {
      status: status as SendStatus,
      hash: r.hash("hash"),
      latestLedger: r.has("latestLedger") ? r.integer("latestLedger", 1) : undefined,
    };
  }

  async getTransaction(hash: string, timeoutMs?: number): Promise<TransactionStatus> {
    const r: Fields = await this.call("getTransaction", { hash }, timeoutMs);
    const status = r.string("status");
    if (status !== "SUCCESS" && status !== "FAILED" && status !== "NOT_FOUND") {
      r.fault("unknown transaction status");
    }
    let returnValue: xdr.ScVal | undefined;
    let events: MetaEvent[] = [];
    let archived = false;
    if (status === "FAILED" && r.has("resultXdr")) {
      try {
        archived = entryArchived(xdr.TransactionResult.fromXDR(r.string("resultXdr"), "base64"));
      } catch (err) {
        if (err instanceof CyphrasError) throw err;
        r.fault("the result is not TransactionResult XDR");
      }
    }
    const diagnostics: xdr.DiagnosticEvent[] = [];
    if (status === "FAILED" && r.has("diagnosticEventsXdr")) {
      for (const raw of r.array("diagnosticEventsXdr")) {
        try {
          diagnostics.push(xdr.DiagnosticEvent.fromXDR(String(raw), "base64"));
        } catch {
          r.fault("a diagnostic event is not DiagnosticEvent XDR");
        }
      }
    }
    if (r.has("resultMetaXdr")) {
      let meta: xdr.TransactionMeta;
      try {
        meta = xdr.TransactionMeta.fromXDR(r.string("resultMetaXdr"), "base64");
      } catch {
        return r.fault("the result meta is not TransactionMeta XDR");
      }
      if (status === "SUCCESS") {
        returnValue = sorobanReturnValue(meta);
        events = contractEvents(meta);
      }
      if (status === "FAILED") diagnostics.push(...diagnosticEvents(meta));
    }
    return {
      status,
      ledger: r.has("ledger") ? r.integer("ledger") : undefined,
      latestLedger: r.integer("latestLedger", 1),
      oldestLedger: r.has("oldestLedger") ? r.integer("oldestLedger") : undefined,
      returnValue,
      events,
      diagnosed: diagnostics.length > 0,
      conflict: diagnostics.some((d) =>
        d
          .event()
          .body()
          .v0()
          .topics()
          .some((t) => t.switch().name === "scvError" && t.error().switch().name === "sceStorage"),
      ),
      archived,
      // Optional to the SDK, so a reply that holds no readable envelope is not refused for it.
      envelope:
        typeof r.raw("envelopeXdr") === "string" ? (r.raw("envelopeXdr") as string) : undefined,
    };
  }

  async getEvents(request: {
    contractId: string;
    startLedger?: number;
    cursor?: string;
    limit?: number;
  }): Promise<EventPage> {
    const pagination: Record<string, unknown> = { limit: request.limit ?? 1000 };
    if (request.cursor !== undefined) pagination["cursor"] = request.cursor;
    const params: Record<string, unknown> = {
      filters: [{ type: "contract", contractIds: [request.contractId] }],
      pagination,
    };
    if (request.cursor === undefined) params["startLedger"] = request.startLedger;
    const r = await this.call("getEvents", params);
    const events = r.array("events").map((raw, i): ContractEvent => {
      const e = r.item(raw, i, "events");
      const closed = e.has("ledgerClosedAt") ? Date.parse(e.string("ledgerClosedAt")) : NaN;
      return {
        id: e.string("id"),
        ledger: e.integer("ledger", 1),
        closedAt: Number.isNaN(closed) ? undefined : closed / 1000,
        txHash: e.hash("txHash"),
        contractId: e.string("contractId"),
        topic: e.array("topic").map((t) => xdr.ScVal.fromXDR(String(t), "base64")),
        value: xdr.ScVal.fromXDR(e.string("value"), "base64"),
        successful: e.has("inSuccessfulContractCall")
          ? e.boolean("inSuccessfulContractCall")
          : true,
      };
    });
    return {
      events,
      cursor: r.has("cursor") ? r.string("cursor") : undefined,
      latestLedger: r.integer("latestLedger", 1),
      oldestLedger: r.has("oldestLedger") ? r.integer("oldestLedger") : 1,
      latestCloseTime: closeTime(r, "latestLedgerCloseTime"),
      oldestCloseTime: closeTime(r, "oldestLedgerCloseTime"),
    };
  }

  async sorobanInclusionFee(): Promise<bigint> {
    const r = await this.call("getFeeStats");
    return r.object("sorobanInclusionFee").amount("p90");
  }
}

function sorobanReturnValue(meta: xdr.TransactionMeta): xdr.ScVal | undefined {
  switch (meta.switch()) {
    case 3:
      return meta.v3().sorobanMeta()?.returnValue();
    case 4:
      return meta.v4().sorobanMeta()?.returnValue() ?? undefined;
    default:
      return undefined;
  }
}

function diagnosticEvents(meta: xdr.TransactionMeta): xdr.DiagnosticEvent[] {
  switch (meta.switch()) {
    case 3:
      return meta.v3().sorobanMeta()?.diagnosticEvents() ?? [];
    case 4:
      return meta.v4().diagnosticEvents();
    default:
      return [];
  }
}

function contractEvents(meta: xdr.TransactionMeta): MetaEvent[] {
  let raw: xdr.ContractEvent[] = [];
  if (meta.switch() === 3) raw = meta.v3().sorobanMeta()?.events() ?? [];
  if (meta.switch() === 4)
    raw = meta
      .v4()
      .operations()
      .flatMap((op) => op.events());
  return raw.map((e) => {
    const id = e.contractId();
    const body = e.body().v0();
    return {
      // The decoder returns the id as its own byte buffer type, which StrKey takes as is.
      contractId:
        id === null
          ? undefined
          : StrKey.encodeContract(id as unknown as Parameters<typeof StrKey.encodeContract>[0]),
      topic: body.topics(),
      value: body.data(),
    };
  });
}
