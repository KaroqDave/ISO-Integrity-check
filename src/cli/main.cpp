#include "core/builtin_keys.h"
#include "core/checksum.h"
#include "core/cosign.h"
#include "core/discovery.h"
#include "core/image_signature.h"
#include "core/signatures.h"
#include "core/verifier.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QFileInfo>
#include <QTextStream>

#include <algorithm>
#include <optional>

#ifndef ISO_APP_VERSION
#define ISO_APP_VERSION "0.0.0-dev"
#endif
// Set for preview and nightly builds ("PR 4 preview build 42"), empty for a release.
#ifndef ISO_BUILD_LABEL
#define ISO_BUILD_LABEL ""
#endif

namespace {

struct CliOptions {
    QString filePath;
    QString expectedChecksum;
    QString checksumFilePath;
    QString signaturePath;
    QString imageSignaturePath;
    bool skipImageSignature = false;
    QStringList keyFiles;
    bool builtInKeys = true;
    bool requireSignature = false;
    bool findChecksum = false;
    QStringList algorithms;
    bool algorithmExplicit = false;
    bool hashOnly = false;
    iso::IoPolicy ioPolicy = iso::IoPolicy::Buffered;
};

// Accepts "SHA256" or "SHA256,SHA512", in any case and in the spellings other
// tools use ("sha-256", "blake2b"). Order is preserved and duplicates dropped so
// the first entry stays a predictable default for verification. Unknown names
// are kept, upper-cased, so the caller can report them.
QStringList parseAlgorithmList(const QString& value)
{
    QStringList algorithms;
    for (const QString& part : value.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString trimmed = part.trimmed();
        const QString name = iso::canonicalHashName(trimmed).value_or(trimmed.toUpper());
        if (!name.isEmpty() && !algorithms.contains(name)) {
            algorithms.append(name);
        }
    }
    return algorithms;
}

QString lineReference(const iso::ParsedChecksum& entry)
{
    return entry.filename.isEmpty() ? QStringLiteral("line %1").arg(entry.lineNumber)
                                    : QStringLiteral("line %1 (%2)").arg(entry.lineNumber).arg(entry.filename);
}

// Prints the key that made a good signature, and when it is one built into
// the app, for which publisher. `builtInKeys` is whether those are in use.
void printSigningKey(QTextStream& out, const iso::pgp::SignatureVerdict& verdict, bool builtInKeys)
{
    const QString& fingerprint = verdict.signerFingerprint;
    if (fingerprint.isEmpty()) {
        return;
    }
    out << "Signing key: ";
    if (verdict.signer) {
        out << iso::pgp::formatFingerprint(fingerprint);
    } else {
        out << iso::cosign::formatFingerprint(fingerprint) << " (SHA-256 of the cosign key)";
    }
    const iso::BuiltInKey* builtIn = builtInKeys ? iso::findBuiltInKey(fingerprint) : nullptr;
    if (builtIn && iso::TrustedKeyStore().builtInKeyEnabled(fingerprint)) {
        out << ", built into the app for " << builtIn->publisher;
    }
    out << '\n';
}

// Prints what checking the checksum file's signature said. Returns the exit
// code to stop with before reading the ISO, or 0 to go on: a bad signature
// means the checksums themselves cannot be trusted, so hashing a multi-gigabyte
// file against them would only waste time. `required` is false when a
// signature of the ISO itself may still meet --require-signature.
int reportSignature(
    const iso::ListingSignature& signature, const QString& checksumName, bool required, bool builtInKeys)
{
    QTextStream out(stdout);
    QTextStream err(stderr);
    if (!signature.found) {
        out << "Signature: none found next to " << checksumName << '\n' << Qt::flush;
        if (required) {
            err << "A signature was required, but " << checksumName
                << " is not clearsigned and no .gpg, .sig, .asc or .sign file lies next to it. Name one with "
                   "--signature.\n";
            return 1;
        }
        return 0;
    }

    const QString source =
        signature.clearsigned ? QStringLiteral("clearsigned") : QFileInfo(signature.signaturePath).fileName();
    const iso::pgp::SignatureVerdict& verdict = signature.verdict;
    switch (verdict.status) {
    case iso::pgp::SignatureStatus::Valid:
        out << "Signature (" << source << "): " << verdict.message << '\n';
        printSigningKey(out, verdict, builtInKeys);
        return 0;
    case iso::pgp::SignatureStatus::Invalid:
        out << "Signature (" << source << "): BAD: " << verdict.message << '\n' << Qt::flush;
        err << "The checksum file's signature is not valid, so its checksums cannot be trusted. The ISO was not "
               "checked against them.\n";
        return 1;
    case iso::pgp::SignatureStatus::UnknownKey:
        out << "Signature (" << source << "): not checked: " << verdict.message << '\n' << Qt::flush;
        if (!verdict.issuer.isEmpty()) {
            err << "If the publisher's website lists that fingerprint, pass their public key with --key.\n";
        }
        break;
    case iso::pgp::SignatureStatus::Unsupported:
    case iso::pgp::SignatureStatus::Malformed:
        out << "Signature (" << source << "): not checked: " << verdict.message << '\n' << Qt::flush;
        break;
    }
    if (required) {
        err << "A good signature from a trusted key was required, on the checksum file or on the ISO.\n";
        return 1;
    }
    return 0;
}

// The trusted keys, built-in ones included unless `builtInKeys` is false, and
// those given with --key for this run, of either kind.
iso::TrustedKeys loadKeys(const QStringList& keyFiles, bool builtInKeys)
{
    iso::TrustedKeys keys = iso::TrustedKeys::from(iso::TrustedKeyStore(), builtInKeys);
    for (const QString& keyFile : keyFiles) {
        const QByteArray data = iso::readSmallFile(keyFile, iso::MaxKeyFileSize, QStringLiteral("key file"));
        if (iso::cosign::looksLikePublicKey(data)) {
            keys.cosign.append(iso::cosign::readPublicKey(data));
        } else {
            keys.openPgp += iso::pgp::readPublicKeys(data);
        }
    }
    return keys;
}

// Prints what checking the ISO's own signature said. Returns 1 when it is bad.
int reportImageSignature(
    const iso::pgp::SignatureVerdict& verdict, const iso::ImageSignature& signature, bool builtInKeys)
{
    QTextStream out(stdout);
    QTextStream err(stderr);
    const QString source = QFileInfo(signature.path).fileName();
    switch (verdict.status) {
    case iso::pgp::SignatureStatus::Valid:
        out << "ISO signature (" << source << "): " << verdict.message << '\n';
        printSigningKey(out, verdict, builtInKeys);
        return 0;
    case iso::pgp::SignatureStatus::Invalid:
        out << "ISO signature (" << source << "): BAD: " << verdict.message << '\n' << Qt::flush;
        err << "The ISO's signature is not valid, so it is not the file that was signed.\n";
        return 1;
    case iso::pgp::SignatureStatus::UnknownKey:
        out << "ISO signature (" << source << "): not confirmed: " << verdict.message << '\n' << Qt::flush;
        if (signature.format == iso::ImageSignatureFormat::Cosign) {
            err << "If the publisher offers a cosign.pub key, pass it with --key.\n";
        } else if (!verdict.issuer.isEmpty()) {
            err << "If the publisher's website lists that fingerprint, pass their public key with --key.\n";
        }
        return 0;
    case iso::pgp::SignatureStatus::Unsupported:
    case iso::pgp::SignatureStatus::Malformed:
        out << "ISO signature (" << source << "): not checked: " << verdict.message << '\n';
        return 0;
    }
    return 0;
}

int exitCodeForStatus(iso::VerificationStatus status)
{
    switch (status) {
    case iso::VerificationStatus::Match:
    case iso::VerificationStatus::Generated:
        return 0;
    case iso::VerificationStatus::Mismatch:
        return 1;
    case iso::VerificationStatus::Error:
    case iso::VerificationStatus::Cancelled:
        return 2;
    }
    return 2;
}

CliOptions parseOptions(QCoreApplication& app)
{
    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Verify ISO file integrity using trusted checksums."));
    parser.addHelpOption();
    parser.addVersionOption();

    QCommandLineOption fileOption(
        QStringList{QStringLiteral("f"), QStringLiteral("file")},
        QStringLiteral("ISO file to verify."),
        QStringLiteral("path"));
    QCommandLineOption expectedOption(
        QStringList{QStringLiteral("e"), QStringLiteral("expected")},
        QStringLiteral("Expected checksum value."),
        QStringLiteral("hash"));
    QCommandLineOption checksumFileOption(
        QStringList{QStringLiteral("c"), QStringLiteral("checksum-file")},
        QStringLiteral("Checksum file to import."),
        QStringLiteral("path"));
    QCommandLineOption algorithmOption(
        QStringList{QStringLiteral("a"), QStringLiteral("algorithm")},
        QStringLiteral("Hash algorithm, or a comma-separated list computed in a single read pass (%1). "
                       "Without it, the algorithm is taken from the checksum.")
            .arg(iso::supportedHashNames().join(QStringLiteral(", "))),
        QStringLiteral("names"),
        QStringLiteral("SHA256"));
    QCommandLineOption allOption(
        QStringList{QStringLiteral("A"), QStringLiteral("all")},
        QStringLiteral("Compute every supported algorithm in a single read pass."));
    QCommandLineOption findOption(
        QStringList{QStringLiteral("F"), QStringLiteral("find-checksum")},
        QStringLiteral("Look in the ISO's folder for the checksum file downloaded with it (SHA256SUMS, CHECKSUM, "
                       "<name>.iso.sha256, ...) and verify against it."));
    QCommandLineOption signatureOption(
        QStringList{QStringLiteral("s"), QStringLiteral("signature")},
        QStringLiteral("OpenPGP signature of the checksum file. By default one is looked for next to it "
                       "(.gpg, .sig, .asc, .sign), and a clearsigned checksum file carries its own."),
        QStringLiteral("path"));
    QCommandLineOption imageSignatureOption(
        QStringLiteral("image-signature"),
        QStringLiteral("Signature of the ISO itself, OpenPGP or cosign, checked in the same read as its checksum. "
                       "By default <name>.iso.sig (or .asc, .gpg, .sign) next to the ISO is checked when there is "
                       "one."),
        QStringLiteral("path"));
    QCommandLineOption noImageSignatureOption(
        QStringLiteral("no-image-signature"), QStringLiteral("Do not check a signature of the ISO found next to it."));
    QCommandLineOption keyOption(
        QStringList{QStringLiteral("k"), QStringLiteral("key")},
        QStringLiteral("Publisher's public key to trust for this run, in addition to the keys trusted in the app: "
                       "an OpenPGP key, or a cosign.pub. Check it against the publisher's website first. "
                       "Repeatable."),
        QStringLiteral("path"));
    QCommandLineOption noBuiltInKeysOption(
        QStringLiteral("no-built-in-keys"),
        QStringLiteral("Trust only the keys added in the app and those given with --key, not the release keys of "
                       "the distributions built into the app."));
    QCommandLineOption requireSignatureOption(
        QStringLiteral("require-signature"),
        QStringLiteral("Fail unless the checksum file or the ISO carries a good signature from a trusted key."));
    QCommandLineOption unbufferedOption(
        QStringLiteral("unbuffered"),
        QStringLiteral("Read past the operating system's file cache instead of through it. Leaves the cache "
                       "intact for the rest of the system, at the cost of speed when the file is already "
                       "cached."));

    parser.addOption(fileOption);
    parser.addOption(expectedOption);
    parser.addOption(checksumFileOption);
    parser.addOption(algorithmOption);
    parser.addOption(allOption);
    parser.addOption(findOption);
    parser.addOption(signatureOption);
    parser.addOption(imageSignatureOption);
    parser.addOption(noImageSignatureOption);
    parser.addOption(keyOption);
    parser.addOption(noBuiltInKeysOption);
    parser.addOption(requireSignatureOption);
    parser.addOption(unbufferedOption);
    parser.process(app);

    CliOptions options;
    options.filePath = parser.value(fileOption);
    options.expectedChecksum = parser.value(expectedOption);
    options.checksumFilePath = parser.value(checksumFileOption);
    options.algorithms =
        parser.isSet(allOption) ? iso::supportedHashNames() : parseAlgorithmList(parser.value(algorithmOption));
    options.algorithmExplicit = parser.isSet(allOption) || parser.isSet(algorithmOption);
    options.signaturePath = parser.value(signatureOption);
    options.imageSignaturePath = parser.value(imageSignatureOption);
    options.skipImageSignature = parser.isSet(noImageSignatureOption);
    options.keyFiles = parser.values(keyOption);
    options.builtInKeys = !parser.isSet(noBuiltInKeysOption);
    options.requireSignature = parser.isSet(requireSignatureOption);
    options.findChecksum = parser.isSet(findOption);
    options.hashOnly = !parser.isSet(expectedOption) && !parser.isSet(checksumFileOption) && !parser.isSet(findOption);
    options.ioPolicy = parser.isSet(unbufferedOption) ? iso::IoPolicy::Unbuffered : iso::IoPolicy::Buffered;
    return options;
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("iso-integrity-check-cli"));
    // --version names a preview build, so a result from one is never taken for a release's.
    const QString buildLabel = QStringLiteral(ISO_BUILD_LABEL);
    QCoreApplication::setApplicationVersion(
        buildLabel.isEmpty() ? QStringLiteral(ISO_APP_VERSION)
                             : QStringLiteral("%1 (%2)").arg(QStringLiteral(ISO_APP_VERSION), buildLabel));

    const CliOptions options = parseOptions(app);
    QTextStream err(stderr);
    if (options.filePath.isEmpty()) {
        err << "Choose an ISO file with --file.\n";
        return 2;
    }

    QStringList algorithms = options.algorithms;
    if (algorithms.isEmpty()) {
        err << "No hash algorithm was given to --algorithm.\n";
        return 2;
    }

    // Reject typos up front. verifyChecksum silently ignores unknown names in its
    // extras list, which would quietly drop "SHA51" from --algorithm SHA256,SHA51.
    for (const QString& name : algorithms) {
        if (!iso::supportedHashes().contains(name)) {
            err << "Unsupported hash algorithm: " << name
                << ". Supported: " << iso::supportedHashNames().join(QStringLiteral(", ")) << ".\n";
            return 2;
        }
    }

    QString checksumFilePath = options.checksumFilePath;
    if (checksumFilePath.isEmpty() && options.findChecksum && options.expectedChecksum.isEmpty()) {
        const auto found = iso::findChecksumFileFor(options.filePath);
        if (!found.has_value()) {
            err << "No checksum file listing " << QFileInfo(options.filePath).fileName() << " was found next to it.\n";
            return 2;
        }
        checksumFilePath = found->listing.path;
        err << "Using " << QFileInfo(checksumFilePath).fileName() << ", found next to the ISO.\n" << Qt::flush;
    }
    // Arch Linux, CachyOS and Bazzite sign the ISO itself (name.iso.sig).
    // Checked against the checksum file, that would read as a forged one.
    QString signaturePath = options.signaturePath;
    QString imageSignaturePath = options.imageSignaturePath;
    if (!signaturePath.isEmpty() && imageSignaturePath.isEmpty() &&
        iso::isImageFileName(QFileInfo(signaturePath).completeBaseName())) {
        err << QFileInfo(signaturePath).fileName() << " is a signature of the ISO itself, so it is checked as one.\n"
            << Qt::flush;
        imageSignaturePath = signaturePath;
        signaturePath.clear();
    }
    if (!signaturePath.isEmpty() && !QFileInfo(signaturePath).isFile()) {
        err << "The signature file does not exist: " << signaturePath << '\n';
        return 2;
    }
    if (!imageSignaturePath.isEmpty() && !QFileInfo(imageSignaturePath).isFile()) {
        err << "The ISO's signature file does not exist: " << imageSignaturePath << '\n';
        return 2;
    }
    if (imageSignaturePath.isEmpty() && !options.skipImageSignature) {
        imageSignaturePath = iso::findImageSignatureFile(options.filePath);
    }
    std::optional<iso::ImageSignature> imageSignature;
    if (!imageSignaturePath.isEmpty()) {
        imageSignature = iso::readImageSignature(imageSignaturePath);
    }

    if (checksumFilePath.isEmpty() && !signaturePath.isEmpty()) {
        err << "Checking the checksum file's signature needs a checksum file: give one with --checksum-file, or "
               "use --find-checksum.\n";
        return 2;
    }
    if (checksumFilePath.isEmpty() && options.requireSignature && !imageSignature) {
        err << "A signature was required, but there is none to check: give a signed checksum file with "
               "--checksum-file or --find-checksum, or the ISO's signature with --image-signature.\n";
        return 2;
    }

    iso::TrustedKeys keys;
    try {
        keys = loadKeys(options.keyFiles, options.builtInKeys);
    } catch (const std::exception& error) {
        err << error.what() << '\n';
        return 2;
    }
    // Known before reading: whether the ISO's signature can be checked at all.
    std::optional<iso::ImageSignaturePreview> imagePreview;
    if (imageSignature) {
        imagePreview = iso::previewImageSignature(*imageSignature, keys);
    }
    const bool imageSignatureCheckable = imagePreview && !imagePreview->settled;
    bool listingSigned = false;

    QString algorithm = algorithms.first();
    QString expectedChecksum = options.expectedChecksum;
    QStringList alternatives;
    // Every entry of an imported checksum file, so a download saved under
    // another name can still be matched to the entry it was published as.
    QList<iso::ParsedChecksum> listing;
    std::optional<iso::ParsedChecksum> parsed;

    if (!checksumFilePath.isEmpty()) {
        iso::ChecksumListing checksumListing;
        try {
            checksumListing = iso::readChecksumListing(checksumFilePath);
            listing = checksumListing.entries;
            parsed = iso::selectChecksumEntry(listing, options.filePath, checksumListing.unsupported);
        } catch (const std::exception& error) {
            err << error.what() << '\n';
            return 2;
        }

        const QString checksumName = QFileInfo(checksumFilePath).fileName();
        // A renamed download is compared against another file's entry; say so,
        // rather than leave an unexplained mismatch.
        if (parsed->entryMatch == iso::EntryMatch::OtherFile) {
            err << "Warning: " << checksumName << " has no entry for " << QFileInfo(options.filePath).fileName()
                << ". Comparing against " << lineReference(*parsed)
                << (listing.size() > 1 ? ", then every other entry.\n" : ".\n") << Qt::flush;
        }

        // The signature covers the very bytes the checksums were read from.
        const iso::ListingSignature signature =
            iso::checkListingSignature(checksumFilePath, checksumListing.data, keys.openPgp, signaturePath);
        if (const int stop = reportSignature(
                signature, checksumName, options.requireSignature && !imageSignatureCheckable, options.builtInKeys);
            stop != 0) {
            return stop;
        }
        listingSigned = signature.found && signature.verdict.status == iso::pgp::SignatureStatus::Valid;
    } else if (!expectedChecksum.isEmpty()) {
        // A whole `sha256sum` line, "SHA256: <hash>" or a grouped checksum is
        // accepted as readily as a bare one. Anything else is passed through
        // for validation to report.
        try {
            parsed = iso::extractChecksum(expectedChecksum, options.filePath);
        } catch (const std::exception& error) {
            err << error.what() << '\n';
            return 2;
        }
    }

    if (parsed.has_value()) {
        expectedChecksum = parsed->checksum;
        const QStringList readings = QStringList{parsed->algorithm} + parsed->alternatives;
        if (!options.algorithmExplicit) {
            // Compute only what the checksum can be: one algorithm, or two when
            // its length is shared and nothing said which it is.
            algorithm = parsed->algorithm;
            alternatives = parsed->alternatives;
            algorithms = readings;
        } else if (!checksumFilePath.isEmpty()) {
            // A checksum file names the algorithm to verify; the explicit list
            // only adds to what is computed alongside it.
            algorithm = parsed->algorithm;
            alternatives = parsed->alternatives;
            for (qsizetype i = readings.size() - 1; i >= 0; --i) {
                if (!algorithms.contains(readings.at(i))) {
                    algorithms.prepend(readings.at(i));
                }
            }
        } else {
            // A pasted checksum is verified against whichever requested
            // algorithms it could belong to. If none, the first requested one
            // reports the length mismatch.
            QStringList requestedReadings;
            for (const QString& reading : readings) {
                if (algorithms.contains(reading)) {
                    requestedReadings.append(reading);
                }
            }
            if (!requestedReadings.isEmpty()) {
                algorithm = requestedReadings.takeFirst();
                alternatives = requestedReadings;
            }
        }
    }

    QStringList alsoCompute = algorithms;
    alsoCompute.removeAll(algorithm);
    // What the ISO's signature is checked from, made in the same read. Not
    // shown: only what was asked for is printed.
    QList<iso::TrailingDigestRequest> trailingDigests;
    if (imageSignatureCheckable) {
        for (const QString& hash : imageSignature->hashesNeeded()) {
            if (hash != algorithm && !alsoCompute.contains(hash)) {
                alsoCompute.append(hash);
            }
        }
        trailingDigests = imageSignature->trailingDigestsNeeded();
    }
    auto result = iso::verifyChecksum(
        options.filePath,
        expectedChecksum,
        algorithm,
        {},
        {},
        alsoCompute,
        options.ioPolicy,
        alternatives,
        trailingDigests);

    // The listing had no entry under this file's name, or its entry did not
    // match. Either way the contents may still be a published file: one saved
    // under another name, or the wrong ISO entirely.
    const QString listingNote =
        parsed.has_value() ? iso::reconcileWithListing(result, *parsed, listing, QFileInfo(checksumFilePath).fileName())
                           : QString{};

    QTextStream out(stdout);
    // An algorithm the user did not ask for was only computed because the
    // checksum's length left it open. Once one has matched, it is the answer.
    QStringList shown = algorithms;
    if (!options.algorithmExplicit && result.status == iso::VerificationStatus::Match) {
        shown = {result.algorithm};
    }

    if (shown.size() == 1) {
        out << "Algorithm: " << shown.first() << '\n';
        const QString computed = result.computedHashes.value(shown.first());
        if (!computed.isEmpty()) {
            out << "Computed: " << computed << '\n';
        }
    } else {
        for (const QString& name : shown) {
            const QString computed = result.computedHashes.value(name);
            if (!computed.isEmpty()) {
                out << name << ": " << computed << '\n';
            }
        }
        if (!options.hashOnly && !result.computedHash.isEmpty()) {
            const QString verifiedAgainst = result.status == iso::VerificationStatus::Match
                                                ? result.algorithm
                                                : (QStringList{algorithm} + alternatives).join(QStringLiteral(", "));
            out << "Verified against: " << verifiedAgainst << '\n';
        }
    }

    switch (result.status) {
    case iso::VerificationStatus::Match:
        out << "MATCH: " << result.message << '\n';
        break;
    case iso::VerificationStatus::Mismatch:
        out << "MISMATCH: " << result.message << '\n';
        if (!listingNote.isEmpty()) {
            out << listingNote << '\n';
        }
        break;
    case iso::VerificationStatus::Generated:
        out << result.message << '\n';
        break;
    case iso::VerificationStatus::Cancelled:
        out << "CANCELLED: " << result.message << '\n';
        break;
    case iso::VerificationStatus::Error:
        err << result.message << '\n';
        break;
    }

    int exitCode = exitCodeForStatus(result.status);
    if (exitCode == 2) {
        return exitCode;
    }
    bool imageSigned = false;
    if (imageSignature) {
        out << Qt::flush;
        const iso::pgp::SignatureVerdict verdict =
            imagePreview->settled
                ? *imagePreview->settled
                : iso::checkImageSignature(*imageSignature, result.computedHashes, result.trailingDigests, keys);
        exitCode = std::max(exitCode, reportImageSignature(verdict, *imageSignature, options.builtInKeys));
        imageSigned = verdict.status == iso::pgp::SignatureStatus::Valid;
    }
    if (options.requireSignature && !listingSigned && !imageSigned) {
        err << "A good signature from a trusted key was required, on the checksum file or on the ISO.\n";
        exitCode = std::max(exitCode, 1);
    }
    return exitCode;
}
