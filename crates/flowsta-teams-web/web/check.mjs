// Checks the built module the way a server uses it. Run by CI:
//   node crates/flowsta-teams-web/web/check.mjs <the .wasm> <team.json>
// team.json is written by flowsta-team-history's own test.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadTeamChecker } from "./flowsta-teams.mjs";

const bytes = readFileSync(process.argv[2]);
assert.deepEqual(
  WebAssembly.Module.imports(await WebAssembly.compile(bytes)),
  [],
  "the module imports nothing",
);
const given = JSON.parse(readFileSync(process.argv[3], "utf8"));
const [ada, kim] = given.people;
const checker = await loadTeamChecker(bytes);
const ask = (shown, who, known) =>
  checker.check(shown, {
    team: given.team,
    who,
    app: "flowsta-dev",
    now: given.now,
    known,
  });

const before = ask(given.before, [kim]);
assert.equal(before.ok, true);
assert.equal(before.title, "Tool Co");
assert.equal(before.people[0].in_team, true);
assert.equal(before.people[0].can.length, 2);

// Kim was removed: refused with the team as it was, and out as it is.
const after = ask(given.after, [ada, kim], before.known);
assert.deepEqual(
  after.people.map((one) => one.in_team),
  [true, false],
);
assert.equal(ask(given.before, [kim], after.known).refused, "older");

assert.equal(ask("not json", [ada]).refused, "not_a_team");
assert.equal(
  checker.check(given.after, { team: given.team }).refused,
  "bad_question",
);
const other = given.after.replace("Tool Co", "Tool Go");
assert.notEqual(ask(other, [ada]).ok, true, "a changed agreement is no team");

console.log(`ok: ${bytes.length} bytes`);
