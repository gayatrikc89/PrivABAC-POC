#!/usr/bin/env node
// Derives template-sized and negative inputs from the committed fixtures.
// Run after tools/gen_fixtures.mjs.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => JSON.parse(fs.readFileSync(path.join(root, p)));
const write = (p, v) => fs.writeFileSync(path.join(root, p), JSON.stringify(v, null, 2));

const cacct = read("fixtures/cacct/input.json");
for (const n of [448, 1024]) {
  const v = structuredClone(cacct);
  v.message = v.message.slice(0, n);
  if (v.message.length < n) v.message = v.message.concat(Array(n - v.message.length).fill(0));
  write(`fixtures/cacct/input_${n}.json`, v);
}

const badSig = structuredClone(cacct);
badSig.message = badSig.message.slice(0, 448);
badSig.signature[0] = (BigInt(badSig.signature[0]) + 1n).toString();
write("fixtures/cacct/input_badsig.json", badSig);

const ctls = read("fixtures/ctls/input.json");
for (const n of [384, 1024]) {
  const v = structuredClone(ctls);
  v.response = v.response.slice(0, n);
  if (v.response.length < n) v.response = v.response.concat(Array(n - v.response.length).fill(0));
  write(`fixtures/ctls/input_${n}.json`, v);
}

const badResponse = structuredClone(ctls);
badResponse.response = badResponse.response.slice(0, 384);
badResponse.response[12] = "X".charCodeAt(0); // corrupt the account field, keep respCom
write("fixtures/ctls/input_badresponse.json", badResponse);

console.log("wrote cacct input_{448,1024,badsig}.json and ctls input_{384,1024,badresponse}.json");
