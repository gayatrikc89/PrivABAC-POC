#!/usr/bin/env node
// Generates deterministic Cacct and Ctls fixtures for the Circom feasibility spike.
// This script is prototype tooling, not production key management.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const fixtureDir = path.join(root, "fixtures");
fs.mkdirSync(path.join(fixtureDir, "cacct"), { recursive: true });
fs.mkdirSync(path.join(fixtureDir, "ctls"), { recursive: true });

const poseidon = await buildPoseidon();
const F = poseidon.F;
const P = BigInt(F.p);

const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest();

function poseidonBig(inputs) {
  const out = poseidon(inputs.map((x) => F.e(BigInt(x))));
  return BigInt(F.toString(out));
}

function packBytes(bytes, chunkBytes = 31) {
  const chunks = [];
  for (let c = 0; c * chunkBytes < bytes.length; c++) {
    let acc = 0n;
    for (let j = 0; j < chunkBytes; j++) {
      const idx = c * chunkBytes + j;
      if (idx < bytes.length) acc += BigInt(bytes[idx]) << BigInt(8 * j);
    }
    chunks.push(acc);
  }
  return chunks;
}

function hashBytes(domain, bytes) {
  const chunks = packBytes(bytes);
  return poseidonBig([domain, ...chunks]);
}

function hashString(domain, s) {
  return hashBytes(domain, Buffer.from(s, "utf8"));
}

// Little-endian 121-bit limbs, matching zk-email's Bits2Num packing.
function toLimbs(value, bits = 121, count = 17) {
  const mask = (1n << BigInt(bits)) - 1n;
  const out = [];
  let v = value;
  for (let i = 0; i < count; i++) {
    out.push(v & mask);
    v >>= BigInt(bits);
  }
  if (v !== 0n) throw new Error("value does not fit in requested limbs");
  return out;
}

function sha256Padded(bytes, maxBytes) {
  const bitLen = BigInt(bytes.length) * 8n;
  const paddedLen = 64 * Math.ceil((bytes.length + 9) / 64);
  if (paddedLen > maxBytes) throw new Error("fixture exceeds max padded length");
  const padded = Buffer.alloc(maxBytes);
  Buffer.from(bytes).copy(padded, 0);
  padded[bytes.length] = 0x80;
  padded.writeBigUInt64BE(bitLen, paddedLen - 8);
  return { padded, paddedLen };
}

function arr(buf) {
  return Array.from(buf, (b) => Number(b));
}

// ---------------------------------------------------------------------------
// Cacct fixture: canonical RS256 JWT.
// ---------------------------------------------------------------------------
const header = { alg: "RS256", typ: "JWT", kid: "k1" };
const payload =
  '{"iss":"https://issuer.example","sub":"acct_0123456789abcdef","aud":"privabac-client","exp":1893456000,"nonce":"0123456789abcdef0123456789abcdef","iat":1767225600}';
const b64Header = b64url(Buffer.from(JSON.stringify(header)));
const b64Payload = b64url(Buffer.from(payload));
const signingInput = `${b64Header}.${b64Payload}`;
const periodIndex = b64Header.length;

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicExponent: 0x10001,
});
const signature = crypto.sign("RSA-SHA256", Buffer.from(signingInput), privateKey);
const jwk = publicKey.export({ format: "jwk" });
const modulus = BigInt("0x" + Buffer.from(jwk.n, "base64url").toString("hex"));

const CACCT_MAX = 512;
const cacctPadded = sha256Padded(Buffer.from(signingInput), CACCT_MAX);
const cacctMessage = cacctPadded.padded;
const cacctMessageLength = cacctPadded.paddedLen;

const claim = (name, quoted = true) => {
  const needle = quoted ? `"${name}":"` : `"${name}":`;
  const start = payload.indexOf(needle) + needle.length;
  return start;
};
const issStart = claim("iss");
const issLen = "https://issuer.example".length;
const subStart = claim("sub");
const subLen = "acct_0123456789abcdef".length;
const audStart = claim("aud");
const audLen = "privabac-client".length;
const expStart = claim("exp", false);
const nonceStart = claim("nonce");
const nonceLen = 32;

const acmSalt = 0x5a17c0de1234567890abcdefn;
const epoch = 1893456000n;
const issHash = hashString(1001, "https://issuer.example");
const audHash = hashString(1003, "privabac-client");
const nonceHash = hashString(1004, "0123456789abcdef0123456789abcdef");
const subHash = hashString(1002, "acct_0123456789abcdef");
const acm = poseidonBig([1005, subHash, acmSalt]);
const nAcct = poseidonBig([1006, acm, epoch]);

const cacctInput = {
  message: arr(cacctMessage),
  messageLength: cacctMessageLength,
  pubkey: toLimbs(modulus).map(String),
  signature: toLimbs(BigInt("0x" + signature.toString("hex"))).map(String),
  periodIndex,
  acmSalt: acmSalt.toString(),
  epoch: epoch.toString(),
  issHash: issHash.toString(),
  audHash: audHash.toString(),
  nonceHash: nonceHash.toString(),
};

fs.writeFileSync(path.join(fixtureDir, "cacct", "input.json"), JSON.stringify(cacctInput, null, 2));
fs.writeFileSync(
  path.join(fixtureDir, "cacct", "jwt.txt"),
  signingInput + "\n" + signature.toString("base64") + "\n"
);
fs.writeFileSync(
  path.join(fixtureDir, "cacct", "profile.json"),
  JSON.stringify(
    {
      header: JSON.stringify(header),
      payload,
      signingInputLength: signingInput.length,
      periodIndex,
      offsets: { issStart, issLen, subStart, subLen, audStart, audLen, expStart, nonceStart, nonceLen },
      expected: { acm: acm.toString(), n_acct: nAcct.toString(), exp: "1893456000" },
      note: "prototype fixture; RSA key generated fresh by this script and not persisted",
    },
    null,
    2
  )
);

// ---------------------------------------------------------------------------
// Ctls fixture: fixed-offset JSON response.
// ---------------------------------------------------------------------------
const response =
  '{"account":"acct_0123456789abcdef","name":"Alice","city":"Bengaluru","score":"42","tier":"gold"}';
const CTLS_MAX = 512;
const ctlsPadded = sha256Padded(Buffer.from(response), CTLS_MAX);
const ctlsMessage = ctlsPadded.padded;
const ctlsMessageLength = ctlsPadded.paddedLen;
const respDigest = sha256(Buffer.from(response));
const respBig = BigInt("0x" + respDigest.toString("hex"));
const respComHi = respBig >> 128n;
const respComLo = respBig & ((1n << 128n) - 1n);

const respClaim = (name) => {
  const needle = `"${name}":"`;
  return response.indexOf(needle) + needle.length;
};
const acctStart = respClaim("account");
const acctLen = "acct_0123456789abcdef".length;
const field0Start = respClaim("name");
const field0Len = "Alice".length;
const field1Start = respClaim("city");
const field1Len = "Bengaluru".length;
const field2Start = respClaim("score");
const field2Len = "42".length;
const field3Start = respClaim("tier");
const field3Len = "gold".length;

const domainHash = hashString(2001, "api.example.com");
const certHash = hashString(2002, "sha256:prototype-cert");
const reqHash = hashString(2003, "/v1/account/profile");
const sessionId = hashString(2004, "session-0001");
const parserVersion = 1n;
const stmtDigest = poseidonBig([
  1103,
  respComHi,
  respComLo,
  domainHash,
  certHash,
  reqHash,
  sessionId,
  epoch,
  parserVersion,
]);

const fieldSalts = [11n, 12n, 13n, 14n];
const ctlsInput = {
  response: arr(ctlsMessage),
  responseLength: ctlsMessageLength,
  respComHi: respComHi.toString(),
  respComLo: respComLo.toString(),
  stmtDigest: stmtDigest.toString(),
  domainHash: domainHash.toString(),
  certHash: certHash.toString(),
  reqHash: reqHash.toString(),
  sessionId: sessionId.toString(),
  epoch: epoch.toString(),
  parserVersion: parserVersion.toString(),
  acmSalt: acmSalt.toString(),
  field0Salt: fieldSalts[0].toString(),
  field1Salt: fieldSalts[1].toString(),
  field2Salt: fieldSalts[2].toString(),
  field3Salt: fieldSalts[3].toString(),
};

fs.writeFileSync(path.join(fixtureDir, "ctls", "input.json"), JSON.stringify(ctlsInput, null, 2));
fs.writeFileSync(path.join(fixtureDir, "ctls", "response.txt"), response + "\n");

// Prototype notary key: secp256k1 ECDSA/SHA-256, matching TLSNotary's
// current default signature algorithm (k256).  The key is ephemeral and
// exists only for this fixture.
const notary = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
const statement = {
  v: 1,
  domain: "api.example.com",
  certId: "sha256:prototype-cert",
  requestTemplate: "/v1/account/profile",
  respCom: "0x" + respDigest.toString("hex"),
  sessionId: "session-0001",
  epoch: Number(epoch),
  parserVersion: "privabac-fixed-v1",
  stmtDigest: "0x" + stmtDigest.toString(16),
};
const statementBytes = Buffer.from(JSON.stringify(statement));
const notarySig = crypto.sign("sha256", statementBytes, notary.privateKey);
const notaryOk = crypto.verify("sha256", statementBytes, notary.publicKey, notarySig);

fs.writeFileSync(path.join(fixtureDir, "ctls", "statement.json"), JSON.stringify(statement, null, 2));
fs.writeFileSync(path.join(fixtureDir, "ctls", "statement.sig.hex"), notarySig.toString("hex") + "\n");
fs.writeFileSync(
  path.join(fixtureDir, "ctls", "notary-public.pem"),
  notary.publicKey.export({ type: "spki", format: "pem" })
);
fs.writeFileSync(
  path.join(fixtureDir, "ctls", "profile.json"),
  JSON.stringify(
    {
      response,
      offsets: {
        acctStart,
        acctLen,
        field0Start,
        field0Len,
        field1Start,
        field1Len,
        field2Start,
        field2Len,
        field3Start,
        field3Len,
      },
      expected: { acm: acm.toString(), note: "acm must equal Cacct acm because salt/domain are shared" },
      notary_signature_verified: notaryOk,
      note: "prototype notary key; not a production key or ceremony",
    },
    null,
    2
  )
);

console.log(
  JSON.stringify(
    {
      cacct: {
        signingInputLength: signingInput.length,
        paddedLength: cacctMessageLength,
        periodIndex,
        offsets: { issStart, issLen, subStart, subLen, audStart, audLen, expStart, nonceStart, nonceLen },
        acm: acm.toString(),
        nAcct: nAcct.toString(),
      },
      ctls: {
        responseLength: response.length,
        paddedLength: ctlsMessageLength,
        offsets: { acctStart, acctLen, field0Start, field0Len, field1Start, field1Len, field2Start, field2Len, field3Start, field3Len },
        acm: acm.toString(),
        notarySignatureVerified: notaryOk,
      },
      modulusBits: modulus.toString(2).length,
    },
    null,
    2
  )
);
