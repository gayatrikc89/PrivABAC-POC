pragma circom 2.1.6;

/// Packs an array of byte-valued signals into big-endian chunks of
/// `chunkBytes` bytes.  Each chunk is a field element; callers must keep
/// chunkBytes <= 31 so that the packed value is below the BN254 modulus.
template PackByteChunks(nBytes, chunkBytes) {
    var nChunks = (nBytes + chunkBytes - 1) \ chunkBytes;

    signal input bytes[nBytes];
    signal output chunks[nChunks];

    for (var c = 0; c < nChunks; c++) {
        var acc = 0;
        for (var j = 0; j < chunkBytes; j++) {
            var idx = c * chunkBytes + j;
            if (idx < nBytes) {
                acc += bytes[idx] * (1 << (8 * j));
            }
        }
        chunks[c] <== acc;
    }
}
