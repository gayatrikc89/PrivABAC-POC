#!/usr/bin/env node
// Verifies the prototype TLSNotary-style statement signature outside the SNARK.
// The signature is secp256k1 ECDSA over SHA-256, matching TLSNotary's
// SignatureAlgId::SECP256K1 at tlsn v0.1.0-beta.1.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dir = path.join(root, "fixtures", "ctls");
// Signature is over canonical compact JSON, not the pretty-printed file.
const statement = Buffer.from(JSON.stringify(JSON.parse(fs.readFileSync(path.join(dir, "statement.json"), "utf8"))));
const signature = Buffer.from(fs.readFileSync(path.join(dir, "statement.sig.hex"), "utf8").trim(), "hex");
const publicKey = crypto.createPublicKey(fs.readFileSync(path.join(dir, "notary-public.pem")));

const ok = crypto.verify("sha256", statement, publicKey, signature);
const der = publicKey.export({ type: "spki", format: "der" });
const fingerprint = crypto.createHash("sha256").update(der).digest("hex");
console.log(JSON.stringify({ verified: ok, statement_sha256: crypto.createHash("sha256").update(statement).digest("hex"), notary_spki_sha256: fingerprint }, null, 2));
process.exit(ok ? 0 : 1);
