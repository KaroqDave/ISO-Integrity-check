#pragma once

#include <QByteArray>
#include <QCryptographicHash>
#include <QDateTime>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

// OpenPGP signature verification (RFC 9580, and RFC 4880 before it) for the way
// operating systems sign their checksum files: a detached signature beside the
// file (SHA256SUMS.gpg, .sig, .asc, .sign) or the file itself clearsigned.
//
// Version 4 keys and signatures made with RSA or Ed25519 are verified, which
// covers the keys distributions sign with. Anything else is reported as
// unsupported rather than guessed at. No external program is involved.
namespace iso::pgp {

// A primary key or a subkey, with what its self-signatures say about it.
struct KeyMaterial {
    int version = 0;
    int algorithm = 0;
    QByteArray fingerprint;
    QByteArray keyId;
    qint64 createdAt = 0;
    // The key packet's body, which signatures over keys hash.
    QByteArray body;
    QByteArray rsaModulus;
    QByteArray rsaExponent;
    QByteArray ed25519Key;

    // From its latest valid self-signature (a primary key) or binding
    // signature (a subkey).
    bool canSign = false;
    std::optional<qint64> expiresAt;
    std::optional<qint64> revokedAt;
    // A key retired or superseded rather than compromised: signatures made
    // before the revocation still count.
    bool softRevocation = false;
    QString revocationReason;
};

struct PublicKey {
    KeyMaterial primary;
    QList<KeyMaterial> subkeys;
    // The user IDs its own key certifies, the primary one first.
    QStringList userIds;
    // The key as read, in binary, to store it.
    QByteArray packets;

    // Upper-case hexadecimal, no spaces.
    QString fingerprint() const;
    // Its primary user ID, or its fingerprint when it has none.
    QString displayName() const;
};

enum class SignatureStatus {
    // Made by a trusted key, and the file is exactly what it signed.
    Valid,
    // Made by a trusted key, but the file does not match it, or the key was
    // not entitled to sign it then (revoked, expired, not certified).
    Invalid,
    // Made by a key that is not among the trusted ones.
    UnknownKey,
    // Cannot be checked: an algorithm or version this app does not implement,
    // or a hash or key size too weak to rely on.
    Unsupported,
    // Not a readable signature.
    Malformed,
};

struct SignatureVerdict {
    SignatureStatus status = SignatureStatus::Malformed;
    // One or two complete sentences, for people.
    QString message;
    // The key that made the signature, when it is a trusted one.
    std::optional<PublicKey> signer;
    // Its fingerprint, set for a trusted key of either kind: a cosign key,
    // which has no PublicKey here, too.
    QString signerFingerprint;
    // What the signature says made it, formatted for display: a fingerprint,
    // or a key ID when that is all it names. Empty when it names neither.
    QString issuer;
    QDateTime signedAt;
};

// What a file holds, so one dropped on the window can be routed to the right place.
enum class Contents {
    PublicKeys,
    Signatures,
    ClearsignedText,
    PrivateKey,
    Other,
};

Contents identify(const QByteArray& data);

// Every usable public key in `data`, armored or binary: those whose own
// self-signatures verify. Throws std::runtime_error, with a sentence fit to
// show, when there is none.
QList<PublicKey> readPublicKeys(const QByteArray& data);

// "8439 38DF 228D 22F7 B374  2BC0 D94A A3F0 EFE2 1092", as GnuPG prints it.
// Takes hexadecimal or raw bytes.
QString formatFingerprint(const QString& hex);
QString formatFingerprint(const QByteArray& fingerprint);

// "RSA 4096", "Ed25519", "DSA" and so on.
QString keyAlgorithmName(const KeyMaterial& key);

// Verifies a detached signature (armored or binary, holding one signature or
// several) over `data` against `keys`. With several signatures, one that a
// trusted key made but that fails outranks one that verifies, which outranks
// one by an unknown key.
SignatureVerdict verifyDetached(
    const QByteArray& data,
    const QByteArray& signature,
    const QList<PublicKey>& keys,
    const QDateTime& now = QDateTime::currentDateTimeUtc());

// A detached signature over a file too large to hold in memory, such as a disk
// image signed as name.iso.sig, is checked from digests made while the file is
// read: each is the file's bytes followed by the signature's trailer.
struct DigestRequest {
    QCryptographicHash::Algorithm algorithm;
    QByteArray trailer;

    bool operator==(const DigestRequest& other) const
    {
        return algorithm == other.algorithm && trailer == other.trailer;
    }
};

// What to hash for the signatures in `signature`, without duplicates. Empty
// when there is nothing worth hashing for: the signature is unreadable, or
// cannot be checked whatever the file holds (previewDetached() says why).
QList<DigestRequest> digestRequests(const QByteArray& signature);

// What can be said about a detached signature before the file is read.
struct DetachedPreview {
    // Set when reading the file cannot change the verdict: the signature is
    // by a key that is not trusted, or cannot be checked at all.
    std::optional<SignatureVerdict> settled;
    // Otherwise, the trusted key that should have made it.
    std::optional<PublicKey> expectedSigner;
    // What the signature says made it, as in SignatureVerdict::issuer.
    QString issuer;
};

DetachedPreview previewDetached(
    const QByteArray& signature, const QList<PublicKey>& keys, const QDateTime& now = QDateTime::currentDateTimeUtc());

// verifyDetached() from digests: `digests` holds the digest for each of
// digestRequests(signature), in that order.
SignatureVerdict verifyDetachedDigests(
    const QByteArray& signature,
    const QList<QByteArray>& digests,
    const QList<PublicKey>& keys,
    const QDateTime& now = QDateTime::currentDateTimeUtc());

// The signed part of a clearsigned document.
struct ClearsignedText {
    // The signed text as written, dash-escaping removed, lines joined by '\n'.
    // Only this part of the document is covered by the signature.
    QByteArray text;
    // The document line, counted from 1, that `text` starts on.
    int firstLine = 0;
    QByteArray signature;
};

// Whether the document has a "BEGIN PGP SIGNED MESSAGE" line.
bool looksClearsigned(const QByteArray& document);
// nullopt when the document is not clearsigned or its framing is broken.
std::optional<ClearsignedText> parseClearsigned(const QByteArray& document);

SignatureVerdict verifyClearsigned(
    const QByteArray& document, const QList<PublicKey>& keys, const QDateTime& now = QDateTime::currentDateTimeUtc());

} // namespace iso::pgp
