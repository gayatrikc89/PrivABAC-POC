pragma circom 2.1.6;

// Minimal Ctls feasibility circuit for the paper's
// "external notarization, internal binding" profile.
//
// The notary signature is verified OUTSIDE this circuit.  The circuit binds:
//   * the hidden, SHA-256-padded response bytes to a public response
//     commitment respCom (two 128-bit limbs);
//   * a public statement digest over the transport metadata and respCom;
//   * the same hidden account commitment acm that Cacct produces;
//   * four selected field openings and a field root.
//
// The response parser is a fixed-offset profile: field offsets and lengths
// are template parameters, not a general JSON parser.  No in-circuit ECDSA,
// TLS transcript, or TLSNotary proof verification is performed.
//
// This is a feasibility prototype, not a production circuit.

include "zk-email-circuits/lib/sha.circom";
include "zk-email-circuits/utils/bytes.circom";
include "circomlib/circuits/poseidon.circom";
include "./lib/pack.circom";

template CtlsMin(
    maxResponseLength,
    acctStart,
    acctLen,
    field0Start,
    field0Len,
    field1Start,
    field1Len,
    field2Start,
    field2Len,
    field3Start,
    field3Len
) {
    assert(maxResponseLength % 64 == 0);
    assert(acctStart + acctLen <= maxResponseLength);
    assert(field0Start + field0Len <= maxResponseLength);
    assert(field1Start + field1Len <= maxResponseLength);
    assert(field2Start + field2Len <= maxResponseLength);
    assert(field3Start + field3Len <= maxResponseLength);

    var DOMAIN_SUB = 1002;
    var DOMAIN_ACM = 1005;
    var DOMAIN_LEAF = 1101;
    var DOMAIN_NODE = 1102;
    var DOMAIN_STMT = 1103;

    // Padded response bytes.
    signal input response[maxResponseLength];
    signal input responseLength;

    // Public transport binding.
    signal input respComHi;
    signal input respComLo;
    signal input stmtDigest;
    signal input domainHash;
    signal input certHash;
    signal input reqHash;
    signal input sessionId;
    signal input epoch;
    signal input parserVersion;

    // Private openings.
    signal input acmSalt;
    signal input field0Salt;
    signal input field1Salt;
    signal input field2Salt;
    signal input field3Salt;

    signal output acm;
    signal output fieldRoot;
    signal output shaHi;
    signal output shaLo;

    // --- response commitment ---------------------------------------------
    component sha = Sha256Bytes(maxResponseLength);
    sha.paddedIn <== response;
    sha.paddedInLength <== responseLength;

    component packed = PackBits(256, 128);
    packed.in <== sha.out;
    shaHi <== packed.out[0];
    shaLo <== packed.out[1];
    respComHi === shaHi;
    respComLo === shaLo;

    // --- account commitment, identical construction to Cacct -------------
    component acctBytes = PackByteChunks(acctLen, 31);
    for (var i = 0; i < acctLen; i++) {
        acctBytes.bytes[i] <== response[acctStart + i];
    }
    var acctChunks = (acctLen + 30) \ 31;
    component acctPoseidon = Poseidon(acctChunks + 1);
    acctPoseidon.inputs[0] <== DOMAIN_SUB;
    for (var i = 0; i < acctChunks; i++) {
        acctPoseidon.inputs[i + 1] <== acctBytes.chunks[i];
    }
    component acmPoseidon = Poseidon(3);
    acmPoseidon.inputs[0] <== DOMAIN_ACM;
    acmPoseidon.inputs[1] <== acctPoseidon.out;
    acmPoseidon.inputs[2] <== acmSalt;
    acm <== acmPoseidon.out;

    // --- four selected fields --------------------------------------------
    component f0Bytes = PackByteChunks(field0Len, 31);
    component f1Bytes = PackByteChunks(field1Len, 31);
    component f2Bytes = PackByteChunks(field2Len, 31);
    component f3Bytes = PackByteChunks(field3Len, 31);

    for (var i = 0; i < field0Len; i++) {
        f0Bytes.bytes[i] <== response[field0Start + i];
    }
    for (var i = 0; i < field1Len; i++) {
        f1Bytes.bytes[i] <== response[field1Start + i];
    }
    for (var i = 0; i < field2Len; i++) {
        f2Bytes.bytes[i] <== response[field2Start + i];
    }
    for (var i = 0; i < field3Len; i++) {
        f3Bytes.bytes[i] <== response[field3Start + i];
    }

    var f0Chunks = (field0Len + 30) \ 31;
    var f1Chunks = (field1Len + 30) \ 31;
    var f2Chunks = (field2Len + 30) \ 31;
    var f3Chunks = (field3Len + 30) \ 31;

    component f0Hash = Poseidon(f0Chunks + 2);
    component f1Hash = Poseidon(f1Chunks + 2);
    component f2Hash = Poseidon(f2Chunks + 2);
    component f3Hash = Poseidon(f3Chunks + 2);
    component f0Leaf = Poseidon(3);
    component f1Leaf = Poseidon(3);
    component f2Leaf = Poseidon(3);
    component f3Leaf = Poseidon(3);

    f0Hash.inputs[0] <== DOMAIN_LEAF;
    f0Hash.inputs[1] <== 1;
    for (var i = 0; i < f0Chunks; i++) {
        f0Hash.inputs[i + 2] <== f0Bytes.chunks[i];
    }
    f0Leaf.inputs[0] <== DOMAIN_LEAF;
    f0Leaf.inputs[1] <== f0Hash.out;
    f0Leaf.inputs[2] <== field0Salt;

    f1Hash.inputs[0] <== DOMAIN_LEAF;
    f1Hash.inputs[1] <== 2;
    for (var i = 0; i < f1Chunks; i++) {
        f1Hash.inputs[i + 2] <== f1Bytes.chunks[i];
    }
    f1Leaf.inputs[0] <== DOMAIN_LEAF;
    f1Leaf.inputs[1] <== f1Hash.out;
    f1Leaf.inputs[2] <== field1Salt;

    f2Hash.inputs[0] <== DOMAIN_LEAF;
    f2Hash.inputs[1] <== 3;
    for (var i = 0; i < f2Chunks; i++) {
        f2Hash.inputs[i + 2] <== f2Bytes.chunks[i];
    }
    f2Leaf.inputs[0] <== DOMAIN_LEAF;
    f2Leaf.inputs[1] <== f2Hash.out;
    f2Leaf.inputs[2] <== field2Salt;

    f3Hash.inputs[0] <== DOMAIN_LEAF;
    f3Hash.inputs[1] <== 4;
    for (var i = 0; i < f3Chunks; i++) {
        f3Hash.inputs[i + 2] <== f3Bytes.chunks[i];
    }
    f3Leaf.inputs[0] <== DOMAIN_LEAF;
    f3Leaf.inputs[1] <== f3Hash.out;
    f3Leaf.inputs[2] <== field3Salt;

    component n01 = Poseidon(3);
    component n23 = Poseidon(3);
    component root = Poseidon(3);
    n01.inputs[0] <== DOMAIN_NODE;
    n01.inputs[1] <== f0Leaf.out;
    n01.inputs[2] <== f1Leaf.out;
    n23.inputs[0] <== DOMAIN_NODE;
    n23.inputs[1] <== f2Leaf.out;
    n23.inputs[2] <== f3Leaf.out;
    root.inputs[0] <== DOMAIN_NODE;
    root.inputs[1] <== n01.out;
    root.inputs[2] <== n23.out;
    fieldRoot <== root.out;

    // --- statement digest -------------------------------------------------
    component stmt = Poseidon(9);
    stmt.inputs[0] <== DOMAIN_STMT;
    stmt.inputs[1] <== respComHi;
    stmt.inputs[2] <== respComLo;
    stmt.inputs[3] <== domainHash;
    stmt.inputs[4] <== certHash;
    stmt.inputs[5] <== reqHash;
    stmt.inputs[6] <== sessionId;
    stmt.inputs[7] <== epoch;
    stmt.inputs[8] <== parserVersion;
    stmtDigest === stmt.out;
}
