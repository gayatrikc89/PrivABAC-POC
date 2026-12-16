const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const jsonLogic = require("./vendor/json-logic.js");
const jmespath = require("./vendor/jmespath.js");

const { cases } = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const rule = {
  and: [
    { "===": [{ var: "role" }, 1] },
    { "===": [{ var: "department" }, 2] },
    { "===": [{ var: "authorized" }, 1] },
  ],
};
const query = "role == `1` && department == `2` && authorized == `1`";
const engines = [
  ["JsonLogic 2.0.5", (row) => jsonLogic.apply(rule, row)],
  ["JMESPath.js 0.16.0", (row) => jmespath.search(row, query)],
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
for (let i = 0; i < blocks; i++) {
  const order = i % 2 ? [...engines].reverse() : engines;
  for (const [name, decide] of order) samples[name].push(block(decide));
}

console.log(JSON.stringify({
  runtime: process.version,
  platform: process.platform,
  architecture: process.arch,
  cpu: os.cpus()[0].model,
  blocks,
  warmup_blocks_per_engine: 5,
  decisions_per_block: repetitions * cases.length,
  cases,
  samples,
}, null, 2));
