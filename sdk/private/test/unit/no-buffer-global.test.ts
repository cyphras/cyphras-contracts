import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import vm from "node:vm";
import { build } from "esbuild";
import { fixture } from "../helpers.ts";
import { type ProbeInput, probe } from "../support/browser-probe.ts";

interface Muxed {
  readonly vectors: readonly {
    contract: string;
    id: string;
    muxed: string;
    scAddressXdr: string;
  }[];
}

const W = fixture<Muxed>("muxed-contracts.json").vectors[2]!;
const INPUT: ProbeInput = {
  vault: "CDV4V6W4MGMEVYYXENX2QXZCID7NT2UGAH2EWEBO3JUHO47Q27J7NTLL",
  events: fixture<Pick<ProbeInput, "events">>("testnet-vault-events.json").events,
  muxed: W,
};
const FEE_ADDRESS = "GD2BLMN6PYT32NVBDPVGTYDLNJV3RTMLSK3S3HNLRYBA6RXXOCPXFCNX";
const SUPPORT = fileURLToPath(new URL("../support/", import.meta.url));

// A browser realm: web globals only, no Buffer, process or require.
async function runInBrowserRealm(input: ProbeInput): Promise<{ result: string; inputs: string[] }> {
  const out = await build({
    stdin: {
      contents: 'export { probe } from "./browser-probe.ts";',
      resolveDir: SUPPORT,
      loader: "ts",
    },
    bundle: true,
    platform: "browser",
    format: "iife",
    globalName: "Probe",
    target: "es2022",
    write: false,
    metafile: true,
    logLevel: "silent",
  });
  const realm = vm.createContext({ TextEncoder, TextDecoder, crypto: webcrypto, atob, btoa, URL });
  vm.runInContext(out.outputFiles[0]!.text, realm);
  const run = vm.runInContext("Probe.probe", realm) as (i: string) => string;
  const result = run.call(undefined, vm.runInContext(`(${JSON.stringify(input)})`, realm));
  return { result, inputs: Object.keys(out.metafile.inputs) };
}

describe("browser bundle without a Buffer global", () => {
  it("builds ExtData, decodes vault events and reads a muxed contract recipient", async () => {
    const inNode = JSON.parse(probe(INPUT)) as Record<string, unknown>;
    const { result, inputs } = await runInBrowserRealm(INPUT);
    const inBrowser = JSON.parse(result) as Record<string, unknown> & {
      events: { kind: string; recipient?: string }[];
    };
    assert.equal(inNode["hasBuffer"], "function");
    assert.equal(inBrowser["hasBuffer"], "undefined");
    assert.deepEqual({ ...inBrowser, hasBuffer: 0 }, { ...inNode, hasBuffer: 0 });
    assert.equal(inBrowser["fromJsonHash"], inBrowser["extDataHash"]);
    assert.deepEqual(
      inBrowser.events.map((e) => e.kind),
      ["new_nullifier", "new_commitment", "settled"],
    );
    assert.equal(inBrowser.events[2]!.recipient, FEE_ADDRESS);
    assert.equal(inBrowser["recipient"], W.muxed);
    assert.equal(inBrowser["encoded"], W.muxed);
    assert.deepEqual(inBrowser["decoded"], { contract: W.contract, id: `${W.id}n` });
    // base32.js reads a global Buffer in its Node entry; browser resolution picks its other file.
    assert.ok(inputs.some((p) => p.endsWith("node_modules/base32.js/base32.js")));
    assert.ok(!inputs.some((p) => p.endsWith("node_modules/base32.js/index.js")));
  });
});
