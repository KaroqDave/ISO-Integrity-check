#pragma once

#include <QByteArray>

// Signature verification for the two public-key algorithms that sign Linux
// distribution checksum files: RSA (by far the most common) and Ed25519.
//
// Self-contained rather than built on OpenSSL or Windows CNG: CNG has no
// Ed25519, the Qt fallback build has neither, and a single implementation is
// one that can be tested on every platform the app ships on. Only verification
// is implemented. It handles no secrets, so it needs no protection against
// timing side channels.
namespace iso::crypto {

enum class DigestAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
};

// Bits in an RSA modulus given as a big-endian unsigned integer.
int rsaModulusBits(const QByteArray& modulus);

// RSASSA-PKCS1-v1_5 verification (RFC 8017, section 8.2.2) of `signature` over
// `digest`, which was already computed with `algorithm`. The modulus, exponent
// and signature are big-endian unsigned integers, as OpenPGP stores them. The
// whole expected encoding is rebuilt and compared byte for byte rather than
// parsed out of the decrypted signature, so a forged padding cannot pass.
bool verifyRsaPkcs1(
    const QByteArray& modulus,
    const QByteArray& exponent,
    const QByteArray& signature,
    DigestAlgorithm algorithm,
    const QByteArray& digest);

// Ed25519 verification (RFC 8032, section 5.1.7) of the 64-byte `signature`
// (R followed by S) over `message` by the 32-byte `publicKey`. Rejects a
// non-canonical public key or S, as RFC 8032 requires.
bool verifyEd25519(const QByteArray& publicKey, const QByteArray& signature, const QByteArray& message);

} // namespace iso::crypto
