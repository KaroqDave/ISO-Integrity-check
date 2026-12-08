#include "core/checksum.h"

#include "core/openpgp.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QtGlobal>

#include <stdexcept>

namespace iso {
namespace {

const QRegularExpression HexPattern(QStringLiteral("^[0-9a-f]+$"));
const QRegularExpression AnyCaseHexPattern(QStringLiteral("^[0-9a-fA-F]+$"));
const QRegularExpression ChecksumTokenPattern(QStringLiteral(
    "(?<![0-9a-fA-F])([0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])"));
// "SHA256 (example.iso) =", as `sha256sum --tag`, `b2sum --tag` and
// `openssl dgst` print it. Captures the algorithm and the filename.
const QRegularExpression BsdPrefixPattern(QStringLiteral("^([A-Za-z0-9-]+)\\s*\\((.+)\\)\\s*=$"));
// A bare algorithm name ahead of the checksum, as download pages and
// PowerShell's Get-FileHash write it: "SHA512: <checksum>".
const QRegularExpression PrefixTagPattern(QStringLiteral("^([A-Za-z0-9-]+)\\s*[:=]?$"));
// Names of hash algorithms in general, supported or not. A line tagged with one
// this app cannot compute (SHA384, SHA3-256, BLAKE2b-256) is skipped rather than
// read by its length: SHA3-256 is as long as SHA256, and guessing would report
// an intact download as corrupt.
const QRegularExpression HashNamePattern(
    QStringLiteral("^(sha|blake|b2|md[0-9]|shake|ripemd|sm3|crc|xxh|whirlpool|streebog|gost|tiger|k12)"),
    QRegularExpression::CaseInsensitiveOption);
const QRegularExpression PasteGroupSeparator(QStringLiteral("[\\s:]+"));
// Groups of a checksum written in blocks ("3f2a 9c01 ...") are short. Anything
// longer is a whole checksum, so two of them pasted together are not mistaken
// for one checksum of twice the length.
constexpr qsizetype MaxPastedGroupLength = 16;

bool looksLikeHashName(const QString& name)
{
    return canonicalHashName(name).has_value() || HashNamePattern.match(name).hasMatch();
}

QString stripQuotes(const QString& value)
{
    return QString(value).trimmed().remove(QRegularExpression(QStringLiteral("^\"|\"$")));
}

// The filename on a line without an algorithm tag: GNU style puts it after the
// checksum (with a leading '*' in binary mode); a few listings put it before.
QString plainFilename(const QString& before, const QString& after)
{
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

    return stripQuotes(filename);
}

// Reports an unsupported algorithm tag through `unsupportedTag` so the caller
// can say which algorithm a listing used when it holds nothing else.
std::optional<ParsedChecksum> parseLine(const QString& line, int lineNumber, QString* unsupportedTag)
{
    const QString stripped = QString(line).trimmed();
    if (stripped.isEmpty() || stripped.startsWith(QLatin1Char('#')) || stripped.startsWith(QLatin1Char(';'))) {
        return std::nullopt;
    }

    const auto match = ChecksumTokenPattern.match(stripped);
    if (!match.hasMatch()) {
        return std::nullopt;
    }

    const QString checksum = match.captured(1).toLower();
    const QString before = stripped.left(match.capturedStart(1)).trimmed();
    const QString after = stripped.mid(match.capturedEnd(1)).trimmed();

    QString tag;
    QString filename;
    if (const auto bsd = BsdPrefixPattern.match(before); bsd.hasMatch()) {
        if (looksLikeHashName(bsd.captured(1))) {
            tag = bsd.captured(1);
        }
        filename = stripQuotes(bsd.captured(2));
    } else if (const auto prefix = PrefixTagPattern.match(before);
               prefix.hasMatch() && looksLikeHashName(prefix.captured(1))) {
        tag = prefix.captured(1);
        filename = plainFilename({}, after);
    } else {
        filename = plainFilename(before, after);
    }

    QStringList candidates = algorithmsForChecksumLength(checksum.size());
    if (!tag.isEmpty()) {
        const auto named = canonicalHashName(tag);
        if (!named.has_value()) {
            if (unsupportedTag) {
                *unsupportedTag = tag;
            }
            return std::nullopt;
        }
        // A tag that disagrees with the checksum's length describes a
        // malformed line, not a checksum worth verifying against.
        if (!candidates.contains(*named)) {
            return std::nullopt;
        }
        candidates = {*named};
    }
    if (candidates.isEmpty()) {
        return std::nullopt;
    }

    ParsedChecksum parsed;
    parsed.algorithm = candidates.takeFirst();
    parsed.checksum = checksum;
    parsed.lineNumber = lineNumber;
    parsed.filename = filename;
    parsed.rawLine = stripped;
    parsed.alternatives = candidates;
    return parsed;
}

// What a checksum file's name says about the algorithm of its untagged lines.
std::optional<QString> algorithmHintFromSourceName(const QString& sourceName)
{
    const QString name = QFileInfo(sourceName).fileName().toLower();
    if (name.isEmpty()) {
        return std::nullopt;
    }
    if (name.contains(QStringLiteral("b2sum")) || name.endsWith(QStringLiteral(".b2")) ||
        name.contains(QStringLiteral("blake2b"))) {
        return QStringLiteral("BLAKE2b");
    }
    if (name.contains(QStringLiteral("sha512"))) {
        return QStringLiteral("SHA512");
    }
    if (name.contains(QStringLiteral("sha256"))) {
        return QStringLiteral("SHA256");
    }
    if (name.contains(QStringLiteral("sha1"))) {
        return QStringLiteral("SHA1");
    }
    if (name.contains(QStringLiteral("md5"))) {
        return QStringLiteral("MD5");
    }
    return std::nullopt;
}

QList<ParsedChecksum> parseEntries(const QString& text, const QString& sourceName, QStringList* unsupportedTags)
{
    QString normalized = text;
    int lineOffset = 0;
    // Only the signed part of a clearsigned listing is covered by its
    // signature. Lines before or after it are not, and must not be read as
    // checksums: whoever could add them could add a checksum of their own.
    const QByteArray utf8 = text.toUtf8();
    if (pgp::looksClearsigned(utf8)) {
        if (const auto clearsigned = pgp::parseClearsigned(utf8)) {
            normalized = QString::fromUtf8(clearsigned->text);
            lineOffset = clearsigned->firstLine - 1;
        }
    }
    normalized.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    normalized.replace(QLatin1Char('\r'), QLatin1Char('\n'));
    const QStringList lines = normalized.split(QLatin1Char('\n'));
    const auto hint = algorithmHintFromSourceName(sourceName);

    QList<ParsedChecksum> entries;
    for (int index = 0; index < lines.size(); ++index) {
        QString unsupportedTag;
        auto parsed = parseLine(lines.at(index), lineOffset + index + 1, &unsupportedTag);
        if (!parsed.has_value()) {
            if (unsupportedTags && !unsupportedTag.isEmpty() && !unsupportedTags->contains(unsupportedTag)) {
                unsupportedTags->append(unsupportedTag);
            }
            continue;
        }

        if (hint.has_value() && !parsed->alternatives.isEmpty() &&
            (parsed->algorithm == *hint || parsed->alternatives.contains(*hint))) {
            parsed->algorithm = *hint;
            parsed->alternatives.clear();
        }
        entries.append(*parsed);
    }
    return entries;
}

[[noreturn]] void throwNoSupportedChecksum(const QStringList& unsupportedTags)
{
    if (unsupportedTags.isEmpty()) {
        throw std::runtime_error("No supported checksum was found in the selected file.");
    }
    throw std::runtime_error(
        QStringLiteral("The selected file lists only %1 checksums, which this app cannot "
                       "compute. Supported hash types: %2.")
            .arg(unsupportedTags.join(QStringLiteral(", ")), supportedHashNames().join(QStringLiteral(", ")))
            .toStdString());
}

bool checksumCandidateMatchesIso(const ParsedChecksum& candidate, const QString& isoName)
{
    if (candidate.filename.isEmpty()) {
        return false;
    }

    const QString normalizedPath = QString(candidate.filename).replace(QLatin1Char('\\'), QLatin1Char('/'));
    return QFileInfo(normalizedPath).fileName().toLower() == isoName;
}

} // namespace

const QHash<QString, HashDetails>& supportedHashes()
{
    static const QHash<QString, HashDetails> hashes = {
        {QStringLiteral("SHA256"), {QStringLiteral("SHA256"), QCryptographicHash::Sha256, 64, false}},
        {QStringLiteral("SHA512"), {QStringLiteral("SHA512"), QCryptographicHash::Sha512, 128, false}},
        {QStringLiteral("BLAKE2b"), {QStringLiteral("BLAKE2b"), QCryptographicHash::Blake2b_512, 128, false}},
        {QStringLiteral("SHA1"), {QStringLiteral("SHA1"), QCryptographicHash::Sha1, 40, true}},
        {QStringLiteral("MD5"), {QStringLiteral("MD5"), QCryptographicHash::Md5, 32, true}},
    };
    return hashes;
}

QStringList supportedHashNames()
{
    // Most commonly published first: where two share a checksum length, the
    // earlier one is the likelier reading of a checksum of that length.
    return {
        QStringLiteral("SHA256"),
        QStringLiteral("SHA512"),
        QStringLiteral("BLAKE2b"),
        QStringLiteral("SHA1"),
        QStringLiteral("MD5")};
}

std::optional<QString> canonicalHashName(const QString& name)
{
    QString key = name.trimmed().toUpper();
    key.remove(QLatin1Char('-'));
    key.remove(QLatin1Char('_'));
    key.remove(QLatin1Char(' '));
    // The tools' own names: sha256sum, b2sum, and their SHA256SUMS listings.
    if (key.endsWith(QStringLiteral("SUMS"))) {
        key.chop(4);
    } else if (key.endsWith(QStringLiteral("SUM"))) {
        key.chop(3);
    }

    static const QHash<QString, QString> aliases = {
        {QStringLiteral("SHA256"), QStringLiteral("SHA256")},
        {QStringLiteral("SHA2256"), QStringLiteral("SHA256")},
        {QStringLiteral("SHA512"), QStringLiteral("SHA512")},
        {QStringLiteral("SHA2512"), QStringLiteral("SHA512")},
        {QStringLiteral("BLAKE2B"), QStringLiteral("BLAKE2b")},
        {QStringLiteral("BLAKE2B512"), QStringLiteral("BLAKE2b")},
        {QStringLiteral("B2"), QStringLiteral("BLAKE2b")},
        {QStringLiteral("SHA1"), QStringLiteral("SHA1")},
        {QStringLiteral("MD5"), QStringLiteral("MD5")},
    };
    const auto found = aliases.constFind(key);
    if (found == aliases.constEnd()) {
        return std::nullopt;
    }
    return found.value();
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

QStringList algorithmsForChecksumLength(qsizetype length)
{
    QStringList algorithms;
    for (const auto& algorithm : supportedHashNames()) {
        if (supportedHashes().value(algorithm).hexLength == length) {
            algorithms.append(algorithm);
        }
    }
    return algorithms;
}

std::optional<QString> algorithmFromChecksumLength(qsizetype length)
{
    const QStringList algorithms = algorithmsForChecksumLength(length);
    if (algorithms.isEmpty()) {
        return std::nullopt;
    }
    return algorithms.first();
}

std::optional<ParsedChecksum> parseChecksumLine(const QString& line, int lineNumber)
{
    return parseLine(line, lineNumber, nullptr);
}

QList<ParsedChecksum> parseChecksumEntries(const QString& text, const QString& sourceName)
{
    return parseEntries(text, sourceName, nullptr);
}

ParsedChecksum selectChecksumEntry(const QList<ParsedChecksum>& entries, const QString& isoPath)
{
    if (entries.isEmpty()) {
        throwNoSupportedChecksum({});
    }

    const QString isoName = isoPath.isEmpty() ? QString{} : QFileInfo(isoPath).fileName().toLower();
    if (!isoName.isEmpty()) {
        for (const ParsedChecksum& entry : entries) {
            if (checksumCandidateMatchesIso(entry, isoName)) {
                ParsedChecksum selected = entry;
                selected.filenameMatched = true;
                return selected;
            }
        }
    }
    return entries.first();
}

ParsedChecksum parseChecksumText(const QString& text, const QString& isoPath)
{
    QStringList unsupportedTags;
    const QList<ParsedChecksum> entries = parseEntries(text, {}, &unsupportedTags);
    if (entries.isEmpty()) {
        throwNoSupportedChecksum(unsupportedTags);
    }
    return selectChecksumEntry(entries, isoPath);
}

ChecksumListing readChecksumListing(const QString& checksumFilePath, qint64 maxSize)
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

    ChecksumListing listing;
    listing.path = checksumFilePath;
    listing.data = file.readAll();
    QByteArray text = listing.data;
    if (text.startsWith("\xEF\xBB\xBF")) {
        text.remove(0, 3);
    }

    QStringList unsupportedTags;
    listing.entries = parseEntries(QString::fromUtf8(text), info.fileName(), &unsupportedTags);
    if (listing.entries.isEmpty()) {
        throwNoSupportedChecksum(unsupportedTags);
    }
    return listing;
}

QList<ParsedChecksum> loadChecksumEntries(const QString& checksumFilePath, qint64 maxSize)
{
    return readChecksumListing(checksumFilePath, maxSize).entries;
}

ParsedChecksum loadChecksumFile(const QString& checksumFilePath, const QString& isoPath, qint64 maxSize)
{
    return selectChecksumEntry(loadChecksumEntries(checksumFilePath, maxSize), isoPath);
}

std::optional<ParsedChecksum> extractChecksum(const QString& text, const QString& isoPath)
{
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) {
        return std::nullopt;
    }

    // A bare checksum, or one written in short groups.
    const QStringList groups = trimmed.split(PasteGroupSeparator, Qt::SkipEmptyParts);
    bool grouped = true;
    for (const QString& group : groups) {
        if ((groups.size() > 1 && group.size() > MaxPastedGroupLength) || !AnyCaseHexPattern.match(group).hasMatch()) {
            grouped = false;
            break;
        }
    }
    if (grouped) {
        const QString compact = groups.join(QString()).toLower();
        QStringList candidates = algorithmsForChecksumLength(compact.size());
        if (!candidates.isEmpty()) {
            ParsedChecksum parsed;
            parsed.algorithm = candidates.takeFirst();
            parsed.checksum = compact;
            parsed.lineNumber = 1;
            parsed.rawLine = trimmed;
            parsed.alternatives = candidates;
            return parsed;
        }
    }

    // A line, or several, from a checksum listing.
    const QList<ParsedChecksum> entries = parseChecksumEntries(trimmed);
    if (entries.isEmpty()) {
        return std::nullopt;
    }
    return selectChecksumEntry(entries, isoPath);
}

std::optional<ParsedChecksum>
findEntryMatchingHashes(const QList<ParsedChecksum>& entries, const QHash<QString, QString>& computedHashes)
{
    for (const ParsedChecksum& entry : entries) {
        const QStringList readings = QStringList{entry.algorithm} + entry.alternatives;
        for (const QString& algorithm : readings) {
            const QString computed = computedHashes.value(algorithm);
            if (!computed.isEmpty() && computed == entry.checksum) {
                ParsedChecksum matched = entry;
                matched.algorithm = algorithm;
                matched.alternatives.clear();
                return matched;
            }
        }
    }
    return std::nullopt;
}

} // namespace iso
