pragma circom 2.1.6;

// Cacct prototype profile: canonical JWT layout used by the spike fixture.
// The offsets are compile-time constants so the circuit has no runtime mux.
// A production deployment would generate this wrapper per registered profile
// and enforce the profile hash in the registry.

include "./cacct_min.circom";

component main {public [messageLength, periodIndex, epoch, issHash, audHash, nonceHash]} = CacctMin(
    1024,   // maxMessageLength (multiple of 64)
    64,    // maxB64HeaderLength (multiple of 4)
    320,   // maxB64PayloadLength (multiple of 4)
    8,     // issStart
    22,    // issLen  "https://issuer.example"
    39,    // subStart
    21,    // subLen  "acct_0123456789abcdef"
    69,    // audStart
    15,    // audLen  "privabac-client"
    92,    // expStart
    112,   // nonceStart
    32     // nonceLen
);
