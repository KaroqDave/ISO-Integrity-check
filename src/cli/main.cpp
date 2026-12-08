#include "core/checksum.h"
#include "core/verifier.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QFileInfo>
#include <QTextStream>

#include <optional>

#ifndef ISO_APP_VERSION
#define ISO_APP_VERSION "0.0.0-dev"
#endif

namespace {

struct CliOptions {
    QString filePath;
    QString expectedChecksum;
    QString checksumFilePath;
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
    parser.addOption(unbufferedOption);
    parser.process(app);

    CliOptions options;
    options.filePath = parser.value(fileOption);
    options.expectedChecksum = parser.value(expectedOption);
    options.checksumFilePath = parser.value(checksumFileOption);
    options.algorithms =
        parser.isSet(allOption) ? iso::supportedHashNames() : parseAlgorithmList(parser.value(algorithmOption));
    options.algorithmExplicit = parser.isSet(allOption) || parser.isSet(algorithmOption);
    options.hashOnly = !parser.isSet(expectedOption) && !parser.isSet(checksumFileOption);
    options.ioPolicy = parser.isSet(unbufferedOption) ? iso::IoPolicy::Unbuffered : iso::IoPolicy::Buffered;
    return options;
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("iso-integrity-check-cli"));
    QCoreApplication::setApplicationVersion(QStringLiteral(ISO_APP_VERSION));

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

    QString algorithm = algorithms.first();
    QString expectedChecksum = options.expectedChecksum;
    QStringList alternatives;
    // Every entry of an imported checksum file, so a download saved under
    // another name can still be matched to the entry it was published as.
    QList<iso::ParsedChecksum> listing;
    std::optional<iso::ParsedChecksum> parsed;

    if (!options.checksumFilePath.isEmpty()) {
        try {
            const iso::ChecksumListing file = iso::readChecksumListing(options.checksumFilePath);
            listing = file.entries;
            parsed = iso::selectChecksumEntry(file.entries, options.filePath, file.unsupported);
        } catch (const std::exception& error) {
            err << error.what() << '\n';
            return 2;
        }
        // A renamed download is compared against another file's entry; say so,
        // rather than leave an unexplained mismatch.
        if (parsed->entryMatch == iso::EntryMatch::OtherFile) {
            err << "Warning: " << QFileInfo(options.checksumFilePath).fileName() << " has no entry for "
                << QFileInfo(options.filePath).fileName() << ". Comparing against " << lineReference(*parsed)
                << (listing.size() > 1 ? ", then every other entry.\n" : ".\n") << Qt::flush;
        }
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
        } else if (!options.checksumFilePath.isEmpty()) {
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
    auto result = iso::verifyChecksum(
        options.filePath, expectedChecksum, algorithm, {}, {}, alsoCompute, options.ioPolicy, alternatives);

    // The listing had no entry under this file's name, or its entry did not
    // match. Either way the contents may still be a published file: one saved
    // under another name, or the wrong ISO entirely.
    const QString listingNote =
        parsed.has_value()
            ? iso::reconcileWithListing(result, *parsed, listing, QFileInfo(options.checksumFilePath).fileName())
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

    return exitCodeForStatus(result.status);
}
