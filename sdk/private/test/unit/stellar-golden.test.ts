import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { fixture } from "../helpers.ts";
import { type Golden, type GoldenInputs, golden } from "../support/golden.ts";

// Bytes generated with release 15.0.0 of the Stellar library: whatever release the SDK runs on must
// give the same ones.
const PINNED = fixture<{ inputs: GoldenInputs; golden: Golden }>("stellar-golden.json");

describe("Stellar encodings of vault values", () => {
  let actual: Golden;
  before(async () => {
    actual = await golden(PINNED.inputs);
  });

  it("encodes ExtData with G, M and C recipients and hashes it byte for byte", () => {
    assert.deepEqual(actual.extData, PINNED.golden.extData);
  });

  it("encodes a proof byte for byte", () => {
    assert.equal(actual.proof, PINNED.golden.proof);
  });

  it("builds every ledger key of the state and fee code byte for byte", () => {
    assert.deepEqual(actual.keys, PINNED.golden.keys);
  });

  it("sends the same transactions, ledger keys and relayer requests in the wallet's flows", () => {
    assert.deepEqual(
      actual.flows.map((f) => f.call),
      PINNED.golden.flows.map((f) => f.call),
    );
    actual.flows.forEach((f, i) => {
      assert.equal(f.value, PINNED.golden.flows[i]?.value, `${f.call} ${i}`);
    });
  });
});
