#include "core/image_signature.h"

#include <QFileInfo>

namespace iso {
namespace {

pgp::SignatureVerdict verdictOf(pgp::SignatureStatus status, const QString& message, const QString& issuer = {})
{
    pgp::SignatureVerdict verdict;
    verdict.status = status;
    verdict.message = message;
    verdict.issuer = issuer;
    return verdict;
}

// A keyless cosign signature comes with the signing certificate beside it,
// which only Sigstore's online services can vouch for.
QString keylessCertificateFor(const QString& signaturePath)
{
    const QFileInfo info(signaturePath);
    const QString stem = info.absolutePath() + QLatin1Char('/') + info.completeBaseName();
    for (const char* suffix : {".pem", ".crt", ".cert"}) {
        const QString candidate = stem + QLatin1String(suffix);
        if (QFileInfo(candidate).isFile()) {
            return candidate;
        }
    }
    return {};
}

pgp::SignatureVerdict noTrustedCosignKey()
{
    return verdictOf(
        pgp::SignatureStatus::UnknownKey, QStringLiteral("Signed with cosign, by a key you have not added."));
}

} // namespace

QStringList ImageSignature::hashesNeeded() const
{
    if (format == ImageSignatureFormat::Cosign && !problem) {
        return {QStringLiteral("SHA256")};
    }
    return {};
}

QList<TrailingDigestRequest> ImageSignature::trailingDigestsNeeded() const
{
    QList<TrailingDigestRequest> requests;
    if (format == ImageSignatureFormat::OpenPgp && !problem) {
        for (const pgp::DigestRequest& request : openPgpDigests) {
            requests.append({request.algorithm, request.trailer});
        }
    }
    return requests;
}

QString findImageSignatureFile(const QString& imagePath)
{
    return findDetachedSignature(imagePath);
}

ImageSignature readImageSignature(const QString& signaturePath)
{
    ImageSignature signature;
    signature.path = signaturePath;
    try {
        signature.data = readSmallFile(signaturePath, MaxSignatureFileSize, QStringLiteral("signature file"));
    } catch (const std::exception& error) {
        signature.problem = verdictOf(pgp::SignatureStatus::Malformed, QString::fromUtf8(error.what()));
        return signature;
    }

    if (signature.data.startsWith("untrusted comment:")) {
        signature.problem = verdictOf(
            pgp::SignatureStatus::Unsupported,
            QStringLiteral("This is a signify or minisign signature, which this app cannot check."));
        return signature;
    }

    if (pgp::identify(signature.data) == pgp::Contents::Signatures) {
        signature.format = ImageSignatureFormat::OpenPgp;
        signature.openPgpDigests = pgp::digestRequests(signature.data);
        return signature;
    }

    if (auto cosignSignature = cosign::parseSignature(signature.data)) {
        signature.format = ImageSignatureFormat::Cosign;
        if (const QString certificate = keylessCertificateFor(signaturePath); !certificate.isEmpty()) {
            signature.problem = verdictOf(
                pgp::SignatureStatus::Unsupported,
                QStringLiteral("This is a keyless cosign signature, made with the certificate in %1. Checking it "
                               "needs Sigstore's online services, so use cosign verify-blob for it.")
                    .arg(QFileInfo(certificate).fileName()));
            return signature;
        }
        signature.cosignSignature = cosignSignature;
        return signature;
    }

    signature.problem = verdictOf(
        pgp::SignatureStatus::Malformed,
        QStringLiteral("It is neither an OpenPGP nor a cosign signature, so it cannot be checked."));
    return signature;
}

ImageSignaturePreview
previewImageSignature(const ImageSignature& signature, const TrustedKeys& keys, const QDateTime& now)
{
    ImageSignaturePreview preview;
    if (signature.problem) {
        preview.settled = signature.problem;
        return preview;
    }

    switch (signature.format) {
    case ImageSignatureFormat::OpenPgp: {
        const pgp::DetachedPreview detached = pgp::previewDetached(signature.data, keys.openPgp, now);
        if (detached.settled) {
            preview.settled = detached.settled;
        } else if (detached.expectedSigner) {
            preview.expectedSigner = detached.expectedSigner->displayName();
        }
        break;
    }
    case ImageSignatureFormat::Cosign:
        // A cosign signature does not name its key: any trusted one may fit.
        if (keys.cosign.isEmpty()) {
            preview.settled = noTrustedCosignKey();
        } else {
            preview.expectedSigner =
                keys.cosign.size() == 1 ? keys.cosign.first().displayName() : QStringLiteral("the trusted cosign keys");
        }
        break;
    case ImageSignatureFormat::Other:
        preview.settled = verdictOf(pgp::SignatureStatus::Malformed, QStringLiteral("It cannot be checked."));
        break;
    }
    return preview;
}

pgp::SignatureVerdict checkImageSignature(
    const ImageSignature& signature,
    const QHash<QString, QString>& hashes,
    const QList<QByteArray>& trailingDigests,
    const TrustedKeys& keys,
    const QDateTime& now)
{
    if (signature.problem) {
        return *signature.problem;
    }

    switch (signature.format) {
    case ImageSignatureFormat::OpenPgp:
        return pgp::verifyDetachedDigests(signature.data, trailingDigests, keys.openPgp, now);
    case ImageSignatureFormat::Cosign: {
        if (keys.cosign.isEmpty()) {
            return noTrustedCosignKey();
        }
        const QByteArray sha256 = QByteArray::fromHex(hashes.value(QStringLiteral("SHA256")).toLatin1());
        if (sha256.size() != 32 || !signature.cosignSignature) {
            return verdictOf(
                pgp::SignatureStatus::Unsupported,
                QStringLiteral("The image was not hashed the way its signature needs, so it was not checked."));
        }
        for (const cosign::PublicKey& key : keys.cosign) {
            if (cosign::verify(key, *signature.cosignSignature, sha256)) {
                pgp::SignatureVerdict verdict = verdictOf(
                    pgp::SignatureStatus::Valid,
                    QStringLiteral("Good signature from %1.").arg(key.displayName()),
                    key.displayName());
                verdict.signerFingerprint = key.fingerprint();
                return verdict;
            }
        }
        // Without a key ID in the signature, a changed image and a key that
        // was never added look the same.
        return verdictOf(
            pgp::SignatureStatus::UnknownKey,
            QStringLiteral("The signature does not match any cosign key you trust. Either the image is not the one "
                           "that was signed, or it was signed with a key you have not added."));
    }
    case ImageSignatureFormat::Other:
        break;
    }
    return verdictOf(pgp::SignatureStatus::Malformed, QStringLiteral("It cannot be checked."));
}

} // namespace iso
