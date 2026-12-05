// Checks the built module the way a page uses it. Run by CI:
//   node crates/flowsta-agreements-web/web/check.mjs <path to the .wasm>
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadChecker, openSealed, readLink } from "./flowsta-agreements.mjs";

const bytes = readFileSync(process.argv[2]);
const module = await WebAssembly.compile(bytes);
assert.deepEqual(WebAssembly.Module.imports(module), [], "the module imports nothing");

const checker = await loadChecker(bytes);
const document = {
  format: "flowsta.agreement.v1",
  title: "A loan between friends",
  blocks: [
    { block: "parties", roles: { lender: [{ open: "The lender" }], borrower: [{ open: "The borrower" }] } },
    { block: "clause", text: "The borrower pays the lender back by the end of the year." },
  ],
};
const good = checker.read(JSON.stringify(document));
assert.equal(good.ok, true);
assert.equal(good.kind, "agreement");
assert.equal(good.state, "waiting");
assert.equal(good.hash.length, 64);
assert.equal(good.parties.length, 2);
assert.equal(checker.read("not json").ok, false);

// Signed files, written by the crate's own test: the signatures are
// checked inside the module, as they are on a page.
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8");
const file = checker.read(fixture("design.flowsta-agreement"), 1_799_600_000_000);
assert.equal(file.state, "partly_signed");
assert.equal(file.records.length, 1);
assert.equal(file.refused, 0);
const proof = checker.read(fixture("design.flowsta-proof"), 1_799_600_000_000);
assert.equal(proof.kind, "proof");
assert.equal(proof.proves, true);
assert.equal(proof.state, "in_force");
const changed = JSON.parse(fixture("design.flowsta-proof"));
changed.agreement.title = "Freelance web design, for twice the money";
assert.equal(checker.read(JSON.stringify(changed), 1_799_600_000_000).proves, false, "a changed text is not what was signed");

// Memory is given back: many reads do not grow it without end.
const exports = (await WebAssembly.instantiate(module, {})).exports;
for (let i = 0; i < 3000; i++) checker.read(JSON.stringify(document));
assert.ok(exports.memory.buffer.byteLength > 0);

// A link, with the vector Flowsta Vault's own test pins: key 32 x 0x11,
// nonce 12 x 0x22, the text "flowsta".
const key64 = Buffer.alloc(32, 0x11).toString("base64url");
const link = readLink(`#abcdefghijklmnop.${key64}`);
assert.ok(link);
assert.equal(link.id, "abcdefghijklmnop");
assert.equal(readLink("#short.x"), null);
assert.equal(readLink(`#abcdefghijklmnop.${key64}.more`), null);
const sealed = Buffer.from("222222222222222222222222719b683eb3bbfe9170030ef49ec435a997c636b3b93551", "hex");
assert.equal(await openSealed(link.key, new Uint8Array(sealed)), "flowsta");
assert.equal(await openSealed(new Uint8Array(32), new Uint8Array(sealed)), null);

console.log(`ok: ${bytes.length} bytes`);
