pragma circom 2.1.6;

// Minimal Cacct feasibility circuit.
//
// Reuses the RSA-2048/SHA-256 JWT verifier from zk-jwt (MIT per its README)
// and the RSA/SHA/Base64 primitives from zk-email (MIT).
//
// Scope of this prototype:
//   * RS256 JWT signature over header.payload (RSA-2048, e=65537).
//   * SHA-256 over the padded JWT signing input.
//   * Base64url decoding of header and payload.
//   * A fixed, canonical JWT profile: claim offsets and lengths are template
//     parameters (the "registered parser" is reduced to a fixed layout).
//   * Claims checked: iss hash, aud hash, nonce hash, exp >= epoch.
//   * Outputs acm = Poseidon(domain, sub, salt) and
//     n_acct = Poseidon(domain, acm, epoch).
//
// This is a feasibility prototype, not a production circuit.  It does not
// implement variable-length JSON parsing, JWKS key rotation, or a trusted
// setup ceremony.

include "zk-jwt-circuits/jwt-verifier.circom";
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";
include "./lib/pack.circom";

template CacctMin(
    maxMessageLength,
    maxB64HeaderLength,
    maxB64PayloadLength,
    issStart,
    issLen,
    subStart,
    subLen,
    audStart,
    audLen,
    expStart,
    nonceStart,
    nonceLen
) {
    assert(maxMessageLength % 64 == 0);
    assert(maxB64HeaderLength % 4 == 0);
    assert(maxB64PayloadLength % 4 == 0);

    var maxPayloadLength = (maxB64PayloadLength * 3) \ 4;
    assert(issStart + issLen <= maxPayloadLength);
    assert(subStart + subLen <= maxPayloadLength);
    assert(audStart + audLen <= maxPayloadLength);
    assert(expStart + 10 <= maxPayloadLength);
    assert(nonceStart + nonceLen <= maxPayloadLength);

    var DOMAIN_ISS = 1001;
    var DOMAIN_SUB = 1002;
    var DOMAIN_AUD = 1003;
    var DOMAIN_NONCE = 1004;
    var DOMAIN_ACM = 1005;
    var DOMAIN_NULL = 1006;

    signal input message[maxMessageLength];
    signal input messageLength;
    signal input pubkey[17];
    signal input signature[17];
    signal input periodIndex;
    signal input acmSalt;
    signal input epoch;

    // Public expected claim commitments; the registry profile supplies these.
    signal input issHash;
    signal input audHash;
    signal input nonceHash;

    signal output acm;
    signal output n_acct;
    signal output expValue;
    signal output pkHash;

    component jwt = JWTVerifier(
        121,
        17,
        maxMessageLength,
        maxB64HeaderLength,
        maxB64PayloadLength
    );
    jwt.message <== message;
    jwt.messageLength <== messageLength;
    jwt.pubkey <== pubkey;
    jwt.signature <== signature;
    jwt.periodIndex <== periodIndex;
    pkHash <== jwt.publicKeyHash;

    // --- issuer claim -----------------------------------------------------
    component issBytes = PackByteChunks(issLen, 31);
    for (var i = 0; i < issLen; i++) {
        issBytes.bytes[i] <== jwt.payload[issStart + i];
    }
    var issChunks = (issLen + 30) \ 31;
    component issPoseidon = Poseidon(issChunks + 1);
    issPoseidon.inputs[0] <== DOMAIN_ISS;
    for (var i = 0; i < issChunks; i++) {
        issPoseidon.inputs[i + 1] <== issBytes.chunks[i];
    }
    issHash === issPoseidon.out;

    // --- audience claim ---------------------------------------------------
    component audBytes = PackByteChunks(audLen, 31);
    for (var i = 0; i < audLen; i++) {
        audBytes.bytes[i] <== jwt.payload[audStart + i];
    }
    var audChunks = (audLen + 30) \ 31;
    component audPoseidon = Poseidon(audChunks + 1);
    audPoseidon.inputs[0] <== DOMAIN_AUD;
    for (var i = 0; i < audChunks; i++) {
        audPoseidon.inputs[i + 1] <== audBytes.chunks[i];
    }
    audHash === audPoseidon.out;

    // --- nonce claim ------------------------------------------------------
    component nonceBytes = PackByteChunks(nonceLen, 31);
    for (var i = 0; i < nonceLen; i++) {
        nonceBytes.bytes[i] <== jwt.payload[nonceStart + i];
    }
    var nonceChunks = (nonceLen + 30) \ 31;
    component noncePoseidon = Poseidon(nonceChunks + 1);
    noncePoseidon.inputs[0] <== DOMAIN_NONCE;
    for (var i = 0; i < nonceChunks; i++) {
        noncePoseidon.inputs[i + 1] <== nonceBytes.chunks[i];
    }
    nonceHash === noncePoseidon.out;

    // --- expiry: ten ASCII decimal digits --------------------------------
    signal digits[10];
    component digitRange[10];
    for (var i = 0; i < 10; i++) {
        digits[i] <== jwt.payload[expStart + i] - 48;
        digitRange[i] = LessThan(4);
        digitRange[i].in[0] <== digits[i];
        digitRange[i].in[1] <== 10;
        digitRange[i].out === 1;
    }
    signal expSum;
    expSum <== digits[0] * 1000000000
            + digits[1] * 100000000
            + digits[2] * 10000000
            + digits[3] * 1000000
            + digits[4] * 100000
            + digits[5] * 10000
            + digits[6] * 1000
            + digits[7] * 100
            + digits[8] * 10
            + digits[9];
    expValue <== expSum;

    component expiryOk = GreaterEqThan(40);
    expiryOk.in[0] <== expValue;
    expiryOk.in[1] <== epoch;
    expiryOk.out === 1;

    // --- account commitment ----------------------------------------------
    component subBytes = PackByteChunks(subLen, 31);
    for (var i = 0; i < subLen; i++) {
        subBytes.bytes[i] <== jwt.payload[subStart + i];
    }
    var subChunks = (subLen + 30) \ 31;
    component subPoseidon = Poseidon(subChunks + 1);
    subPoseidon.inputs[0] <== DOMAIN_SUB;
    for (var i = 0; i < subChunks; i++) {
        subPoseidon.inputs[i + 1] <== subBytes.chunks[i];
    }

    component acmPoseidon = Poseidon(3);
    acmPoseidon.inputs[0] <== DOMAIN_ACM;
    acmPoseidon.inputs[1] <== subPoseidon.out;
    acmPoseidon.inputs[2] <== acmSalt;
    acm <== acmPoseidon.out;

    component nullPoseidon = Poseidon(3);
    nullPoseidon.inputs[0] <== DOMAIN_NULL;
    nullPoseidon.inputs[1] <== acm;
    nullPoseidon.inputs[2] <== epoch;
    n_acct <== nullPoseidon.out;
}
