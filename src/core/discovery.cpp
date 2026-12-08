#include "core/discovery.h"

#include "core/openpgp.h"
#include "core/signatures.h"

#include <QDir>
#include <QFileInfo>

#include <algorithm>

namespace iso {
namespace {

// Enough for any download folder's checksum files, and a bound on the work
// done for a folder full of text files with checksum-like names.
constexpr int MaxListingsRead = 64;

bool isSignatureName(const QString& lowerName)
{
    for (const char* suffix : {".gpg", ".sig", ".asc", ".sign", ".minisig", ".pem", ".crt"}) {
        if (lowerName.endsWith(QLatin1String(suffix))) {
            return true;
        }
    }
    return false;
}

bool looksLikeChecksumFileName(const QString& lowerName, const QString& lowerIsoName)
{
    if (isSignatureName(lowerName)) {
        return false;
    }
    // ubuntu.iso.sha256, fedora.iso.DIGESTS, debian.iso.sha512sum
    if (lowerName.startsWith(lowerIsoName + QLatin1Char('.'))) {
        return true;
    }
    // SHA256SUMS, sha256sum.txt, b2sums.txt, MD5SUMS, Fedora-...-CHECKSUM,
    // CHECKSUM.SHA256-FreeBSD-..., *.DIGESTS, *.sha256, *.b2
    for (const char* keyword : {"sum", "digest", "sha256", "sha512", "sha1", "md5", "blake2"}) {
        if (lowerName.contains(QLatin1String(keyword))) {
            return true;
        }
    }
    return lowerName.endsWith(QStringLiteral(".b2"));
}

int algorithmStrength(const QString& algorithm)
{
    if (algorithm == QStringLiteral("SHA512") || algorithm == QStringLiteral("BLAKE2b")) {
        return 3;
    }
    if (algorithm == QStringLiteral("SHA256")) {
        return 2;
    }
    if (algorithm == QStringLiteral("SHA1")) {
        return 1;
    }
    return 0;
}

} // namespace

std::optional<DiscoveredChecksum> findChecksumFileFor(const QString& isoPath)
{
    const QFileInfo isoInfo(isoPath);
    if (isoPath.isEmpty() || !isoInfo.isFile()) {
        return std::nullopt;
    }
    const QString lowerIsoName = isoInfo.fileName().toLower();

    const QFileInfoList files =
        isoInfo.dir().entryInfoList(QDir::Files | QDir::Readable | QDir::Hidden, QDir::Name | QDir::IgnoreCase);
    std::optional<DiscoveredChecksum> best;
    int bestScore = -1;
    int read = 0;
    for (const QFileInfo& file : files) {
        const QString lowerName = file.fileName().toLower();
        if (lowerName == lowerIsoName || file.size() <= 0 || file.size() > MaxChecksumFileSize ||
            !looksLikeChecksumFileName(lowerName, lowerIsoName)) {
            continue;
        }
        if (++read > MaxListingsRead) {
            break;
        }

        DiscoveredChecksum candidate;
        try {
            candidate.listing = readChecksumListing(file.absoluteFilePath());
            // Throws when the ISO is listed only under an algorithm that
            // cannot be computed: then this file is no use for it.
            candidate.entry = selectChecksumEntry(candidate.listing.entries, isoPath, candidate.listing.unsupported);
        } catch (const std::exception&) {
            continue;
        }
        const bool namedAfterIso = lowerName.startsWith(lowerIsoName + QLatin1Char('.'));
        if (candidate.entry.entryMatch != EntryMatch::MatchesIso &&
            !(namedAfterIso && candidate.entry.entryMatch == EntryMatch::Unnamed)) {
            continue;
        }

        candidate.signatureAvailable =
            pgp::looksClearsigned(candidate.listing.data) || !findDetachedSignature(file.absoluteFilePath()).isEmpty();
        const int score = (candidate.signatureAvailable ? 10 : 0) + algorithmStrength(candidate.entry.algorithm);
        // Files are visited in name order, so a tie goes to the first name.
        if (score > bestScore) {
            bestScore = score;
            best = candidate;
        }
    }
    return best;
}

} // namespace iso
