pragma circom 2.1.6;

// Ctls prototype profile: fixed-offset JSON response.
// Response shape (no spaces, fixed widths):
// {"account":"acct_0123456789abcdef","name":"Alice","city":"Bengaluru","score":"42","tier":"gold"}
// Offsets are compile-time constants for the spike fixture.

include "./ctls_min.circom";

component main {public [responseLength, respComHi, respComLo, stmtDigest, domainHash, certHash, reqHash, sessionId, epoch, parserVersion]} = CtlsMin(
    1024,   // maxResponseLength (multiple of 64)
    12,    // acctStart
    21,    // acctLen
    43,    // field0Start  name
    5,     // field0Len    "Alice"
    58,    // field1Start  city
    9,     // field1Len    "Bengaluru"
    78,    // field2Start  score
    2,     // field2Len    "42"
    90,    // field3Start  tier
    4      // field3Len    "gold"
);
