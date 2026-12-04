#include "core/checksum.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QtGlobal>

#include <stdexcept>
#include <vector>

namespace iso {
namespace {

const QRegularExpression HexPattern(QStringLiteral("^[0-9a-f]+$"));

// Any run of 32 or more hex digits that is not part of a longer one. Shorter
// runs cannot be a supported digest. Longer ones of an unsupported length are
// kept so that a labelled line ("SHA384 (x.iso) = ...") can be reported by name.
const QRegularExpression HexTokenPattern(QStringLiteral("(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])"));

// "SHA256 (file) = hash", as written by BSD tools and `sha256sum --tag`, and by
// `openssl dgst`, which drops the spaces: "SHA2-256(file)= hash".
const QRegularExpression BsdLinePattern(QStringLiteral("^([A-Za-z0-9/_-]+)\\s*\\((.*)\\)\\s*=\\s*([0-9a-fA-F]{32,})$"));

// "SHA256: hash" or "sha256:hash", as copied from a download page.
const QRegularExpression LabelledHashPattern(QStringLiteral("^([A-Za-z0-9/_-]+)\\s*[:=]\\s*([0-9a-fA-F]{32,})$"));

// A comment announcing the algorithm of the entries below it. Gentoo's .DIGESTS
// files list each image twice, under "# BLAKE2B HASH" and then "# SHA512 HASH",
// and both digests are 128 characters long.
const QRegularExpression SectionHeaderPattern(
    QStringLiteral("^[#;]\\s*([A-Za-z0-9/_-]+)(?:\\s+(?:hash(?:es)?|checksums?|sums?|digests?))?\\s*:?$"),
    QRegularExpression::CaseInsensitiveOption);

// An algorithm an entry was declared with, by a label on its line, a section
// header above it or the checksum file's name, before its length is consulted.
struct DeclaredAlgorithm {
    QString name; // A supportedHashes() key, or the label as written, uppercased.
    bool supported = false;
};

// One entry read from a checksum file, for a supported algorithm or not.
struct ScannedEntry {
    QString algorithm;
    bool supported = false;
    QString checksum;
    QString filename;
    int lineNumber = 0;
    QString rawLine;
};

QString squashLabel(const QString& label)
{
    QString squashed = label.toUpper();
    squashed.remove(QLatin1Char('-'));
    squashed.remove(QLatin1Char('_'));
    return squashed;
}

// Maps the spellings tools use ("sha256", "SHA-256", "SHA2-256") onto a
// supportedHashes() key.
std::optional<QString> supportedAlgorithmForLabel(const QString& label)
{
    static const QHash<QString, QString> aliases = {
        {QStringLiteral("SHA256"), QStringLiteral("SHA256")},
        {QStringLiteral("SHA2256"), QStringLiteral("SHA256")},
        {QStringLiteral("SHA512"), QStringLiteral("SHA512")},
        {QStringLiteral("SHA2512"), QStringLiteral("SHA512")},
        {QStringLiteral("SHA1"), QStringLiteral("SHA1")},
        {QStringLiteral("MD5"), QStringLiteral("MD5")},
    };
    const auto it = aliases.constFind(squashLabel(label));
    if (it == aliases.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

// Algorithms that turn up in checksum files but are not computed here. Knowing
// them is what lets a one-word comment be trusted as a section header rather
// than ordinary prose.
bool isKnownUnsupportedLabel(const QString& label)
{
    static const QSet<QString> known = {
        QStringLiteral("B2"),          QStringLiteral("BLAKE2"),      QStringLiteral("BLAKE2B"),
        QStringLiteral("BLAKE2B256"),  QStringLiteral("BLAKE2B384"),  QStringLiteral("BLAKE2B512"),
        QStringLiteral("BLAKE2S"),     QStringLiteral("BLAKE2S256"),  QStringLiteral("BLAKE3"),
        QStringLiteral("SHA224"),      QStringLiteral("SHA384"),      QStringLiteral("SHA2224"),
        QStringLiteral("SHA2384"),     QStringLiteral("SHA512/224"),  QStringLiteral("SHA512/256"),
        QStringLiteral("SHA2512/224"), QStringLiteral("SHA2512/256"), QStringLiteral("SHA3"),
        QStringLiteral("SHA3224"),     QStringLiteral("SHA3256"),     QStringLiteral("SHA3384"),
        QStringLiteral("SHA3512"),     QStringLiteral("SHAKE128"),    QStringLiteral("SHAKE256"),
        QStringLiteral("RIPEMD160"),   QStringLiteral("RMD160"),      QStringLiteral("WHIRLPOOL"),
        QStringLiteral("SM3"),         QStringLiteral("STREEBOG256"), QStringLiteral("STREEBOG512"),
        QStringLiteral("GOST"),        QStringLiteral("XXH64"),       QStringLiteral("XXH128"),
        QStringLiteral("XXH3"),
    };
    return known.contains(squashLabel(label));
}

QString unsupportedDisplayName(const QString& label)
{
    const QString squashed = squashLabel(label);
    if (squashed == QStringLiteral("B2") || squashed == QStringLiteral("BLAKE2")) {
        return QStringLiteral("BLAKE2B");
    }
    return label.toUpper();
}

// requireKnown rejects labels that are not a recognised algorithm name. An
// explicit "LABEL (file) = hash" line is unambiguous and passes false; a
// comment or a "Word: hash" pair could be anything and passes true.
std::optional<DeclaredAlgorithm> declaredAlgorithm(const QString& label, bool requireKnown)
{
    if (const auto supported = supportedAlgorithmForLabel(label)) {
        return DeclaredAlgorithm{*supported, true};
    }
    if (requireKnown && !isKnownUnsupportedLabel(label)) {
        return std::nullopt;
    }
    return DeclaredAlgorithm{unsupportedDisplayName(label), false};
}

// The algorithm a checksum file's name gives away, for the unsupported ones
// whose digests share a length with a supported type. Supported names are not
// hinted: a length that fits them already identifies them.
std::optional<DeclaredAlgorithm> algorithmHintFromFileName(const QString& checksumFileName)
{
    const QString name = QFileInfo(checksumFileName).fileName().toLower();
    if (name.isEmpty()) {
        return std::nullopt;
    }

    static const QRegularExpression blake2(QStringLiteral("blake2|(?:^|[^a-z0-9])b2(?:sums?)?(?:[^a-z0-9]|$)"));
    static const QRegularExpression blake3(QStringLiteral("blake3|(?:^|[^a-z0-9])b3(?:sums?)?(?:[^a-z0-9]|$)"));
    static const QRegularExpression sha3Sized(QStringLiteral("sha3[-_]?(224|256|384|512)"));
    static const QRegularExpression sha3(QStringLiteral("sha3(?![0-9])"));
    static const QRegularExpression truncatedSha2(QStringLiteral("sha(224|384)"));

    if (blake2.match(name).hasMatch()) {
        return DeclaredAlgorithm{QStringLiteral("BLAKE2B"), false};
    }
    if (blake3.match(name).hasMatch()) {
        return DeclaredAlgorithm{QStringLiteral("BLAKE3"), false};
    }
    if (const auto match = sha3Sized.match(name); match.hasMatch()) {
        return DeclaredAlgorithm{QStringLiteral("SHA3-%1").arg(match.captured(1)), false};
    }
    if (sha3.match(name).hasMatch()) {
        return DeclaredAlgorithm{QStringLiteral("SHA3"), false};
    }
    if (const auto match = truncatedSha2.match(name); match.hasMatch()) {
        return DeclaredAlgorithm{QStringLiteral("SHA%1").arg(match.captured(1)), false};
    }
    return std::nullopt;
}

QString stripQuotes(const QString& value)
{
    static const QRegularExpression quotes(QStringLiteral("^\"|\"$"));
    return QString(value).remove(quotes);
}

QString extractChecksumFilename(const QString& line, qsizetype tokenStart, qsizetype tokenEnd)
{
    const QString before = line.left(tokenStart).trimmed();
    const QString after = line.mid(tokenEnd).trimmed();

    // "<name>: <hash>" is a file name when the name has an extension, and a
    // label otherwise ("Checksum: <hash>", "SHA-256 hash: <hash>").
    if (after.isEmpty() && before.endsWith(QLatin1Char(':'))) {
        const QString name = before.chopped(1).trimmed();
        return name.contains(QLatin1Char('.')) ? stripQuotes(name) : QString{};
    }

    QString filename = after.isEmpty() ? before : after;
    if (filename.isEmpty()) {
        return {};
    }

    while (filename.startsWith(QLatin1Char('*'))) {
        filename.remove(0, 1);
    }
    filename = filename.trimmed();

    if (filename.startsWith(QLatin1Char('(')) && filename.contains(QLatin1Char(')'))) {
        filename = filename.mid(1, filename.indexOf(QLatin1Char(')')) - 1);
    }
    if (filename.startsWith(QLatin1Char('='))) {
        filename = filename.mid(1).trimmed();
    }

    return stripQuotes(filename.trimmed());
}

// Reads one line. `context` is the algorithm a section header or the file's
// name declared for unlabelled lines; a label on the line itself wins over it.
std::optional<ScannedEntry>
scanChecksumLine(const QString& line, int lineNumber, const std::optional<DeclaredAlgorithm>& context)
{
    const QString stripped = QString(line).trimmed();
    if (stripped.isEmpty() || stripped.startsWith(QLatin1Char('#')) || stripped.startsWith(QLatin1Char(';'))) {
        return std::nullopt;
    }

    std::optional<DeclaredAlgorithm> declared;
    bool labelledOnLine = false;
    QString checksum;
    QString filename;

    const auto bsd = BsdLinePattern.match(stripped);
    const auto labelled = LabelledHashPattern.match(stripped);
    std::optional<DeclaredAlgorithm> labelledAlgorithm;
    if (!bsd.hasMatch() && labelled.hasMatch()) {
        labelledAlgorithm = declaredAlgorithm(labelled.captured(1), true);
    }

    if (bsd.hasMatch()) {
        declared = declaredAlgorithm(bsd.captured(1), false);
        labelledOnLine = true;
        filename = stripQuotes(bsd.captured(2).trimmed());
        checksum = bsd.captured(3);
    } else if (labelledAlgorithm.has_value()) {
        declared = labelledAlgorithm;
        labelledOnLine = true;
        checksum = labelled.captured(2);
    } else {
        const auto token = HexTokenPattern.match(stripped);
        if (!token.hasMatch()) {
            return std::nullopt;
        }
        checksum = token.captured(0);
        filename = extractChecksumFilename(stripped, token.capturedStart(0), token.capturedEnd(0));
        declared = context;
    }

    checksum = checksum.toLower();
    ScannedEntry entry{{}, false, checksum, filename, lineNumber, stripped};

    if (declared.has_value() && !declared->supported) {
        entry.algorithm = declared->name;
        return entry;
    }

    const auto byLength = algorithmFromChecksumLength(checksum.size());
    if (declared.has_value()) {
        const bool lengthFits = supportedHashes().value(declared->name).hexLength == checksum.size();
        if (lengthFits) {
            entry.algorithm = declared->name;
            entry.supported = true;
            return entry;
        }
        // A line that names its own algorithm and then disagrees with it is
        // malformed. A section header is looser context, so the length decides.
        if (labelledOnLine) {
            return std::nullopt;
        }
    }

    if (!byLength.has_value()) {
        return std::nullopt;
    }
    entry.algorithm = *byLength;
    entry.supported = true;
    return entry;
}

std::vector<ScannedEntry> scanChecksumLines(const QStringList& lines, const std::optional<DeclaredAlgorithm>& fileHint)
{
    std::vector<ScannedEntry> entries;
    std::optional<DeclaredAlgorithm> section;

    for (int index = 0; index < lines.size(); ++index) {
        const QString stripped = lines.at(index).trimmed();
        if (const auto header = SectionHeaderPattern.match(stripped); header.hasMatch()) {
            if (const auto declared = declaredAlgorithm(header.captured(1), true)) {
                section = declared;
                continue;
            }
        }

        if (auto entry = scanChecksumLine(stripped, index + 1, section.has_value() ? section : fileHint)) {
            entries.push_back(*entry);
        }
    }
    return entries;
}

QStringList splitLines(const QString& text)
{
    QString normalized = text;
    normalized.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    normalized.replace(QLatin1Char('\r'), QLatin1Char('\n'));
    return normalized.split(QLatin1Char('\n'));
}

// The file an entry is for, as a lowercase base name; empty for a bare digest.
QString entryFileKey(const ScannedEntry& entry)
{
    if (entry.filename.isEmpty()) {
        return {};
    }
    const QString normalizedPath = QString(entry.filename).replace(QLatin1Char('\\'), QLatin1Char('/'));
    return QFileInfo(normalizedPath).fileName().toLower();
}

bool entryNamesIso(const ScannedEntry& entry, const QString& isoName)
{
    return !entry.filename.isEmpty() && entryFileKey(entry) == isoName;
}

// The first entry for a strong algorithm, else the first entry. Only ever given
// entries for one file: some checksum files list an image's MD5 and SHA1 ahead
// of its SHA256.
const ScannedEntry* preferredEntry(const std::vector<const ScannedEntry*>& candidates)
{
    for (const ScannedEntry* entry : candidates) {
        if (!supportedHashes().value(entry->algorithm).legacy) {
            return entry;
        }
    }
    return candidates.front();
}

ParsedChecksum toParsedChecksum(const ScannedEntry& entry, EntryMatch match)
{
    return ParsedChecksum{
        entry.algorithm,
        entry.checksum,
        entry.lineNumber,
        entry.filename,
        entry.rawLine,
        match,
    };
}

// source names where the entries came from ("The checksum file"); empty for a
// checksum typed or pasted on its own.
QString unsupportedAlgorithmMessage(const QStringList& algorithms, const QString& isoFileName, const QString& source)
{
    const QString names = algorithms.join(QStringLiteral(", "));
    QString subject;
    if (source.isEmpty()) {
        subject = QStringLiteral("This is a %1 checksum").arg(names);
    } else if (isoFileName.isEmpty()) {
        subject = QStringLiteral("%1 only lists %2 checksums").arg(source, names);
    } else {
        subject = QStringLiteral("%1 only lists a %2 checksum for %3").arg(source, names, isoFileName);
    }
    return QStringLiteral("%1, which ISO Integrity Check cannot compute. Use the SHA256 or SHA512 checksum from "
                          "the same download page instead.")
        .arg(subject);
}

// Picks the entry to verify against. Returns nullopt when there is no entry at
// all; throws when the only entries are for algorithms that cannot be computed,
// since reporting "no checksum found" there would hide the actual reason.
std::optional<ParsedChecksum>
selectEntry(const std::vector<ScannedEntry>& entries, const QString& isoPath, const QString& source)
{
    const QString isoFileName = isoPath.isEmpty() ? QString{} : QFileInfo(isoPath).fileName();
    const QString isoName = isoFileName.toLower();

    std::vector<const ScannedEntry*> supported;
    std::vector<const ScannedEntry*> supportedForIso;
    QStringList unsupported;
    QStringList unsupportedForIso;

    for (const ScannedEntry& entry : entries) {
        const bool namesIso = !isoName.isEmpty() && entryNamesIso(entry, isoName);
        if (entry.supported) {
            supported.push_back(&entry);
            if (namesIso) {
                supportedForIso.push_back(&entry);
            }
            continue;
        }
        if (!unsupported.contains(entry.algorithm)) {
            unsupported.append(entry.algorithm);
        }
        if (namesIso && !unsupportedForIso.contains(entry.algorithm)) {
            unsupportedForIso.append(entry.algorithm);
        }
    }

    if (!supportedForIso.empty()) {
        return toParsedChecksum(*preferredEntry(supportedForIso), EntryMatch::MatchesIso);
    }
    if (!unsupportedForIso.isEmpty()) {
        throw std::runtime_error(unsupportedAlgorithmMessage(unsupportedForIso, isoFileName, source).toStdString());
    }
    if (!supported.empty()) {
        // Without a match, the file's first entry is used, as it always has
        // been; only its own alternatives compete with it.
        const QString firstFile = entryFileKey(*supported.front());
        std::vector<const ScannedEntry*> sameFile;
        for (const ScannedEntry* candidate : supported) {
            if (entryFileKey(*candidate) == firstFile) {
                sameFile.push_back(candidate);
            }
        }
        const ScannedEntry* entry = preferredEntry(sameFile);
        const EntryMatch match = isoName.isEmpty()           ? EntryMatch::NoIsoSelected
                                 : entry->filename.isEmpty() ? EntryMatch::Unnamed
                                                             : EntryMatch::OtherFile;
        return toParsedChecksum(*entry, match);
    }
    if (!unsupported.isEmpty()) {
        throw std::runtime_error(unsupportedAlgorithmMessage(unsupported, {}, source).toStdString());
    }
    return std::nullopt;
}

const QStringList& imageExtensions()
{
    static const QStringList extensions = {
        // Optical and raw disk images.
        QStringLiteral("iso"),
        QStringLiteral("img"),
        QStringLiteral("raw"),
        // Virtual machine disks and appliances.
        QStringLiteral("qcow2"),
        QStringLiteral("vmdk"),
        QStringLiteral("vdi"),
        QStringLiteral("vhd"),
        QStringLiteral("vhdx"),
        QStringLiteral("ova"),
        // Windows and macOS images.
        QStringLiteral("wim"),
        QStringLiteral("esd"),
        QStringLiteral("dmg"),
        // Any of the above, compressed or archived for download.
        QStringLiteral("xz"),
        QStringLiteral("gz"),
        QStringLiteral("bz2"),
        QStringLiteral("zst"),
        QStringLiteral("zip"),
        QStringLiteral("7z"),
    };
    return extensions;
}

} // namespace

const QHash<QString, HashDetails>& supportedHashes()
{
    static const QHash<QString, HashDetails> hashes = {
        {QStringLiteral("SHA256"), {QStringLiteral("SHA256"), QCryptographicHash::Sha256, 64, false}},
        {QStringLiteral("SHA512"), {QStringLiteral("SHA512"), QCryptographicHash::Sha512, 128, false}},
        {QStringLiteral("SHA1"), {QStringLiteral("SHA1"), QCryptographicHash::Sha1, 40, true}},
        {QStringLiteral("MD5"), {QStringLiteral("MD5"), QCryptographicHash::Md5, 32, true}},
    };
    return hashes;
}

QStringList supportedHashNames()
{
    return {QStringLiteral("SHA256"), QStringLiteral("SHA512"), QStringLiteral("SHA1"), QStringLiteral("MD5")};
}

QString normalizeChecksum(const QString& value)
{
    return QString(value).trimmed().toLower();
}

QList<qsizetype> checksumMismatchPositions(const QString& expectedChecksum, const QString& computedChecksum)
{
    const QString normalizedExpected = normalizeChecksum(expectedChecksum);
    const QString normalizedComputed = normalizeChecksum(computedChecksum);
    const qsizetype maxLength = qMax(normalizedExpected.size(), normalizedComputed.size());
    QList<qsizetype> positions;
    positions.reserve(maxLength);

    for (qsizetype i = 0; i < maxLength; ++i) {
        const bool expectedHasChar = i < normalizedExpected.size();
        const bool computedHasChar = i < normalizedComputed.size();
        if (expectedHasChar != computedHasChar ||
            (expectedHasChar && normalizedExpected.at(i) != normalizedComputed.at(i))) {
            positions.append(i);
        }
    }

    return positions;
}

QString formatChecksumMismatchSummary(const QList<qsizetype>& mismatchPositions, qsizetype maxListed)
{
    if (mismatchPositions.isEmpty()) {
        return {};
    }

    const qsizetype listedCount = qMin(qMax(maxListed, qsizetype{1}), mismatchPositions.size());
    QStringList displayedPositions;
    displayedPositions.reserve(listedCount);
    for (qsizetype i = 0; i < listedCount; ++i) {
        displayedPositions.append(QString::number(mismatchPositions.at(i) + 1));
    }

    const QString differenceWord =
        mismatchPositions.size() == 1 ? QStringLiteral("difference") : QStringLiteral("differences");
    const QString characterWord = listedCount == 1 ? QStringLiteral("character") : QStringLiteral("characters");
    QString summary = QStringLiteral("%1 %2 at %3 %4")
                          .arg(mismatchPositions.size())
                          .arg(differenceWord, characterWord, displayedPositions.join(QStringLiteral(", ")));

    const qsizetype remaining = mismatchPositions.size() - listedCount;
    if (remaining > 0) {
        summary += QStringLiteral(" and %1 more").arg(remaining);
    }

    return summary + QStringLiteral(" (1-based).");
}

std::optional<QString> validateExpectedChecksum(const QString& expectedChecksum, const QString& algorithm)
{
    const QString normalized = normalizeChecksum(expectedChecksum);
    if (normalized.isEmpty()) {
        return std::nullopt;
    }

    const auto hashes = supportedHashes();
    if (!hashes.contains(algorithm)) {
        return QStringLiteral("Unsupported hash algorithm: %1").arg(algorithm);
    }

    const qsizetype expectedLength = hashes.value(algorithm).hexLength;
    if (normalized.size() != expectedLength) {
        return QStringLiteral("%1 checksums must be %2 hexadecimal characters. The pasted value has %3.")
            .arg(algorithm)
            .arg(expectedLength)
            .arg(normalized.size());
    }

    if (!HexPattern.match(normalized).hasMatch()) {
        return QStringLiteral("%1 checksums can only contain hexadecimal characters.").arg(algorithm);
    }

    return std::nullopt;
}

std::optional<QString> algorithmFromChecksumLength(qsizetype length)
{
    for (const auto& algorithm : supportedHashNames()) {
        if (supportedHashes().value(algorithm).hexLength == length) {
            return algorithm;
        }
    }
    return std::nullopt;
}

std::optional<ParsedChecksum> parseChecksumLine(const QString& line, int lineNumber)
{
    const auto entry = scanChecksumLine(line, lineNumber, std::nullopt);
    if (!entry.has_value() || !entry->supported) {
        return std::nullopt;
    }
    return toParsedChecksum(*entry, EntryMatch::NoIsoSelected);
}

ParsedChecksum parseChecksumText(const QString& text, const QString& isoPath, const QString& checksumFileName)
{
    const auto entries = scanChecksumLines(splitLines(text), algorithmHintFromFileName(checksumFileName));
    if (auto parsed = selectEntry(entries, isoPath, QStringLiteral("The checksum file"))) {
        return *parsed;
    }
    throw std::runtime_error("No supported checksum was found in the selected file.");
}

ParsedChecksum loadChecksumFile(const QString& checksumFilePath, const QString& isoPath, qint64 maxSize)
{
    const QFileInfo info(checksumFilePath);
    if (!info.exists()) {
        throw std::runtime_error("The selected checksum file does not exist.");
    }
    if (!info.isFile()) {
        throw std::runtime_error("The selected checksum path is not a file.");
    }
    if (info.size() > maxSize) {
        throw std::runtime_error(
            QStringLiteral("The selected checksum file is too large. Choose a checksum text file under %1 KB.")
                .arg(maxSize / 1024)
                .toStdString());
    }

    QFile file(checksumFilePath);
    if (!file.open(QIODevice::ReadOnly)) {
        throw std::runtime_error(
            QStringLiteral("The selected checksum file could not be opened: %1").arg(file.errorString()).toStdString());
    }

    QByteArray data = file.readAll();
    if (data.startsWith("\xEF\xBB\xBF")) {
        data.remove(0, 3);
    }

    return parseChecksumText(QString::fromUtf8(data), isoPath, info.fileName());
}

std::optional<ParsedChecksum> extractChecksum(const QString& text, const QString& isoPath)
{
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) {
        return std::nullopt;
    }

    // Some download pages print a digest in short groups for readability. Each
    // group must be shorter than any digest, so two whole digests side by side
    // are never glued into one of twice the length.
    static const QRegularExpression groupedHex(QStringLiteral("^[0-9a-fA-F]+(?:\\s+[0-9a-fA-F]+)+$"));
    static const QRegularExpression whitespace(QStringLiteral("\\s+"));
    if (groupedHex.match(trimmed).hasMatch()) {
        const QStringList groups = trimmed.split(whitespace, Qt::SkipEmptyParts);
        bool allShort = true;
        for (const QString& group : groups) {
            allShort = allShort && group.size() < 32;
        }
        const QString joined = groups.join(QString()).toLower();
        const auto algorithm = algorithmFromChecksumLength(joined.size());
        if (allShort && algorithm.has_value()) {
            return ParsedChecksum{
                *algorithm,
                joined,
                1,
                {},
                trimmed,
                isoPath.isEmpty() ? EntryMatch::NoIsoSelected : EntryMatch::Unnamed,
            };
        }
    }

    return selectEntry(scanChecksumLines(splitLines(trimmed), std::nullopt), isoPath, {});
}

bool isImageFileName(const QString& path)
{
    return imageExtensions().contains(QFileInfo(path).suffix().toLower());
}

QStringList imageFileNameFilters()
{
    QStringList filters;
    for (const QString& extension : imageExtensions()) {
        filters.append(QStringLiteral("*.%1").arg(extension));
    }
    return filters;
}

bool isChecksumFileName(const QString& path)
{
    const QFileInfo info(path);
    const QString name = info.fileName().toLower();
    if (name.isEmpty() || isImageFileName(path)) {
        return false;
    }

    static const QStringList extensions = {
        QStringLiteral("sha256"),
        QStringLiteral("sha512"),
        QStringLiteral("sha1"),
        QStringLiteral("md5"),
        QStringLiteral("sha256sum"),
        QStringLiteral("sha512sum"),
        QStringLiteral("sha1sum"),
        QStringLiteral("md5sum"),
        // BLAKE2b lists are accepted so that importing one explains that the
        // algorithm is unsupported, instead of rejecting the file by name.
        QStringLiteral("b2"),
        QStringLiteral("b2sum"),
        QStringLiteral("txt"),
        QStringLiteral("sum"),
        QStringLiteral("sums"),
        QStringLiteral("digests"),
        QStringLiteral("checksum"),
        QStringLiteral("checksums"),
    };
    // Covers SHA256SUMS, sha256sum, the CHECKSUM files of Fedora, Rocky Linux,
    // AlmaLinux and CentOS Stream, and FreeBSD's CHECKSUM.SHA512-<release>.
    return extensions.contains(info.suffix().toLower()) || name.endsWith(QStringLiteral("sum")) ||
           name.endsWith(QStringLiteral("sums")) || name.contains(QStringLiteral("checksum"));
}

} // namespace iso
