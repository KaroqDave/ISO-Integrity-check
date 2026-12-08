#pragma once

#include "core/cosign.h"
#include "core/openpgp.h"
#include "core/signatures.h"
#include "core/verifier.h"

#include <QDateTime>
#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

// Signatures over a disk image itself rather than over a checksum file:
// name.iso.sig next to the image, as Arch Linux, CachyOS and Tails publish
// with OpenPGP and Bazzite with cosign. Checking one needs a digest of the
// whole image, so it is checked from digests made in the same read as the
// image's checksum.
namespace iso {

enum class ImageSignatureFormat {
    OpenPgp,
    Cosign,
    // Not one this app checks: ImageSignature::problem says what it is.
    Other,
};

// The keys the user trusts, of both kinds.
struct TrustedKeys {
    QList<pgp::PublicKey> openPgp;
    QList<cosign::PublicKey> cosign;

    static TrustedKeys from(const TrustedKeyStore& store) { return {store.keys(), store.cosignKeys()}; }
};

struct ImageSignature {
    QString path;
    ImageSignatureFormat format = ImageSignatureFormat::Other;
    QByteArray data;
    // Set when it cannot be checked, whatever the image holds: the file is
    // unreadable, or in a format or a form this app does not check.
    std::optional<pgp::SignatureVerdict> problem;
    // OpenPGP: what to hash after the image, for each signature in the file.
    QList<pgp::DigestRequest> openPgpDigests;
    // cosign: the signature over the image's SHA-256.
    std::optional<cosign::Signature> cosignSignature;

    // What reading the image must compute to check it, besides its checksum.
    QStringList hashesNeeded() const;
    QList<TrailingDigestRequest> trailingDigestsNeeded() const;
};

// The signature next to the image: its name plus .sig, .asc, .gpg or .sign.
// Empty when there is none.
QString findImageSignatureFile(const QString& imagePath);

// Reads and identifies a signature over an image. Never throws: what is wrong
// with it is in `problem`.
ImageSignature readImageSignature(const QString& signaturePath);

// What can be said before the image is read.
struct ImageSignaturePreview {
    // Set when reading the image cannot change the verdict: no trusted key
    // can have made it, or it cannot be checked at all.
    std::optional<pgp::SignatureVerdict> settled;
    // Otherwise, by name, the trusted key that should have made it.
    QString expectedSigner;
};

ImageSignaturePreview previewImageSignature(
    const ImageSignature& signature, const TrustedKeys& keys, const QDateTime& now = QDateTime::currentDateTimeUtc());

// The verdict once the image has been read. `hashes` are the hexadecimal
// digests by algorithm, as VerificationResult::computedHashes holds them, and
// `trailingDigests` the raw ones for trailingDigestsNeeded(), in that order.
pgp::SignatureVerdict checkImageSignature(
    const ImageSignature& signature,
    const QHash<QString, QString>& hashes,
    const QList<QByteArray>& trailingDigests,
    const TrustedKeys& keys,
    const QDateTime& now = QDateTime::currentDateTimeUtc());

} // namespace iso
