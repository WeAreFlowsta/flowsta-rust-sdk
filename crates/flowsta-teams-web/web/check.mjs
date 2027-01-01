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
const ask = (shown, who, known = null) =>
  checker.check(shown, {
    team: given.team,
    by: ada,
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

// Kim was removed: out as it is, and out with the team as it was.
const after = ask(given.after, [ada, kim], before.known);
assert.deepEqual(
  after.people.map((one) => one.in_team),
  [true, false],
);
assert.equal(after.stands, "newest");
const older = ask(given.before, [ada, kim], after.known);
assert.equal(older.stands, "older");
assert.deepEqual(
  older.people.map((one) => one.in_team),
  [true, false],
);

assert.equal(ask("not json", [ada]).refused, "not_a_team");
assert.equal(
  checker.check(given.after, { team: given.team, known: null }).refused,
  "bad_question",
);
assert.throws(() => checker.check(given.after, { team: given.team }));
const other = given.after.replace("Tool Co", "Tool Go");
assert.notEqual(ask(other, [ada]).ok, true, "a changed agreement is no team");

// A year of a team, within what a server waits for.
const { year } = given;
const asked = { team: year.team, by: year.people[0], who: year.people, app: "flowsta-dev", now: given.now };
const began = performance.now();
const whole = checker.check(year.shown, { ...asked, known: null });
const took = Math.round(performance.now() - began);
assert.equal(whole.ok, true);
assert.equal(whole.number, year.changes);
assert.equal(checker.check(year.shown, { ...asked, known: whole.known }).ok, true);
assert.ok(took < 5000, `a year of a team took ${took} ms`);

console.log(
  `ok: ${bytes.length} bytes; a year of a team, ${year.shown.length} bytes, in ${took} ms; known is ${JSON.stringify(whole.known).length} bytes`,
);
