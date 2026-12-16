#!/usr/bin/env node
// Checks the cross-circuit account binding: Cacct public[0] == Ctls public[0].
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cacct = JSON.parse(fs.readFileSync(path.join(root, "build/cacct_main_512tight/public.json")));
const ctls = JSON.parse(fs.readFileSync(path.join(root, "build/ctls_main_384/public.json")));
const same = cacct[0] === ctls[0];
console.log(JSON.stringify({ cacct_acm: cacct[0], ctls_acm: ctls[0], equal: same, ctls_field_root: ctls[1] }, null, 2));
process.exit(same ? 0 : 1);
