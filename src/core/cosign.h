#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

// Signatures made with Sigstore's cosign and a key pair (`cosign sign-blob
// --key cosign.key`), as Universal Blue's images, Bazzite's among them, sign
// their ISOs. The signature file holds a base64 ECDSA signature over the
// file's SHA-256 digest, and the publisher's cosign.pub is a PEM public key on
// the NIST P-256 curve.
//
// Only the signature itself is checked. Keyless signatures (a Fulcio
// certificate instead of a key) and the Rekor transparency log need a network
// round trip and are not covered.
namespace iso::cosign {

struct PublicKey {
    // The uncompressed point: 0x04, then X and Y in 32 bytes each.
    QByteArray point;
    // The DER SubjectPublicKeyInfo the PEM file holds, to store it.
    QByteArray spki;
    // Whose key it is, when the app knows: a built-in key's publisher. The
    // key file itself names no one.
    QString owner;

    // SHA-256 of the DER key, in upper-case hexadecimal: what the key is
    // stored and compared under.
    QString fingerprint() const;
    // "cosign key 1A2B 3C4D 5E6F 7A8B", from the fingerprint, as a key has no
    // name of its own; "Bazzite cosign key ..." when its owner is known.
    QString displayName() const;
    // The key as a PEM file, as cosign writes it.
    QByteArray toPem() const;
};

// Whether `data` is a PEM public key ("-----BEGIN PUBLIC KEY-----"), the form
// cosign.pub takes, whatever its algorithm.
bool looksLikePublicKey(const QByteArray& data);
// Whether `data` is a PEM private key, such as the cosign.key a publisher signs
// with ("-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----").
bool looksLikePrivateKey(const QByteArray& data);

// Reads a PEM public key. Throws std::runtime_error, with a sentence fit to
// show, when it is not one or uses an algorithm other than ECDSA P-256.
PublicKey readPublicKey(const QByteArray& data);

struct Signature {
    QByteArray r;
    QByteArray s;
};

// The signature in a cosign signature file: base64 text, around a DER
// ECDSA-Sig-Value. nullopt when `data` is not one.
std::optional<Signature> parseSignature(const QByteArray& data);

// Whether the signature is valid by `key` over a file whose SHA-256 digest is
// `sha256`, the raw 32 bytes.
bool verify(const PublicKey& key, const Signature& signature, const QByteArray& sha256);

// "1A2B 3C4D ..." in groups of four, as for OpenPGP fingerprints; `groups`
// limits how many are shown.
QString formatFingerprint(const QString& hex, int groups = 16);

} // namespace iso::cosign
