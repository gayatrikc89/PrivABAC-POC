const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const jsonLogic = require("./vendor/json-logic.js");
const jmespath = require("./vendor/jmespath.js");
const cedar = require("./vendor/cedar-wasm-4.16.0/cedar_wasm.js");

// Cases come from closest-work.json; without an argument the same eight
// records are enumerated here, so the plaintext table can be rerun alone.
const cases = process.argv[2]
  ? JSON.parse(fs.readFileSync(process.argv[2], "utf8")).cases
  : [0, 1].flatMap((role) => [1, 2].flatMap((department) => [0, 1].map(
      (authorized) => ({ role, department, authorized,
        allow: role === 1 && department === 2 && authorized === 1 }))));
const rule = {
  and: [
    { "===": [{ var: "role" }, 1] },
    { "===": [{ var: "department" }, 2] },
    { "===": [{ var: "authorized" }, 1] },
  ],
};
const query = "role == `1` && department == `2` && authorized == `1`";
// Cedar: the same three attributes as principal (subject) attributes and one
// permit policy, parsed once before timing (like the prebuilt JsonLogic rule).
const cedarPolicy = `permit (principal, action == Action::"access", resource)
when { principal.role == 1 && principal.department == 2 && principal.authorized == 1 };`;
const parsed = cedar.preparsePolicySet("eligibility", { staticPolicies: cedarPolicy });
assert.equal(parsed.type, "success", JSON.stringify(parsed));
const cedarAction = { type: "Action", id: "access" };
const cedarResource = { type: "Record", id: "fixture" };
function cedarDecide(row) {
  const principal = { type: "User", id: "subject" };
  const answer = cedar.statefulIsAuthorized({
    principal,
    action: cedarAction,
    resource: cedarResource,
    context: {},
    preparsedPolicySetId: "eligibility",
    entities: [{
      uid: principal,
      attrs: { role: row.role, department: row.department, authorized: row.authorized },
      parents: [],
    }],
  });
  if (answer.type !== "success" || answer.response.diagnostics.errors.length) {
    throw new Error(JSON.stringify(answer));
  }
  return answer.response.decision === "allow";
}
const engines = [
  ["JsonLogic 2.0.5", (row) => jsonLogic.apply(rule, row)],
  ["JMESPath.js 0.16.0", (row) => jmespath.search(row, query)],
  [`Cedar ${cedar.getCedarVersion()} (cedar-wasm 4.16.0)`, cedarDecide],
];
const repetitions = 1000;
const blocks = 20;

for (const [, decide] of engines) {
  cases.forEach((row) => assert.equal(decide(row), row.allow));
}
function block(decide) {
  const start = process.hrtime.bigint();
  let accepted = 0;
  for (let repeat = 0; repeat < repetitions; repeat++) {
    for (const row of cases) {
      accepted += Number(decide(row));
    }
  }
  const elapsed_ns = Number(process.hrtime.bigint() - start);
  assert.equal(accepted, cases.filter((row) => row.allow).length * repetitions);
  return { elapsed_ns, ns_per_decision: elapsed_ns / (repetitions * cases.length) };
}

const samples = Object.fromEntries(engines.map(([name]) => [name, []]));
for (const [, decide] of engines) {
  for (let warm = 0; warm < 5; warm++) block(decide);
}
// Rotate the starting engine each block so no engine always runs first.
for (let i = 0; i < blocks; i++) {
  const order = engines.map((_, k) => engines[(k + i) % engines.length]);
  for (const [name, decide] of order) samples[name].push(block(decide));
}

console.log(JSON.stringify({
  runtime: process.version,
  engines: engines.map(([name]) => name),
  platform: process.platform,
  architecture: process.arch,
  cpu: os.cpus()[0].model,
  blocks,
  warmup_blocks_per_engine: 5,
  decisions_per_block: repetitions * cases.length,
  cases,
  samples,
}, null, 2));
