#include "core/checksum.h"

#include "core/openpgp.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QtGlobal>

#include <stdexcept>

namespace iso {
namespace {

const QRegularExpression HexPattern(QStringLiteral("^[0-9a-f]+$"));
const QRegularExpression AnyCaseHexPattern(QStringLiteral("^[0-9a-fA-F]+$"));
// Any run of 32 or more hex digits that is not part of a longer one. Shorter
// runs cannot be a supported digest. Longer ones of an unsupported length are
// kept so that a labelled line ("SHA384 (x.iso) = ...") can be reported by name.
const QRegularExpression HexTokenPattern(QStringLiteral("(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])"));
// "SHA256 (example.iso) =", as `sha256sum --tag`, `b2sum --tag` and
// `openssl dgst` print it. Captures the algorithm and the filename.
const QRegularExpression BsdPrefixPattern(QStringLiteral("^([A-Za-z0-9/_-]+)\\s*\\((.+)\\)\\s*=$"));
// A bare algorithm name ahead of the checksum, as download pages and
// PowerShell's Get-FileHash write it: "SHA512: <checksum>".
const QRegularExpression PrefixTagPattern(QStringLiteral("^([A-Za-z0-9/_-]+)\\s*[:=]?$"));
// Names of hash algorithms in general, supported or not. A line tagged with one
// this app cannot compute (SHA384, SHA3-256, BLAKE2b-256) is skipped rather than
// read by its length: SHA3-256 is as long as SHA256, and guessing would report
// an intact download as corrupt.
const QRegularExpression HashNamePattern(
    QStringLiteral("^(sha|blake|b2|md[0-9]|shake|ripemd|sm3|crc|xxh|whirlpool|streebog|gost|tiger|k12)"),
    QRegularExpression::CaseInsensitiveOption);
// A comment announcing the algorithm of the entries below it. Gentoo's .DIGESTS
// files list each image twice, under "# BLAKE2B HASH" and then "# SHA512 HASH",
// and both digests are 128 characters long.
const QRegularExpression SectionHeaderPattern(
    QStringLiteral("^[#;]\\s*([A-Za-z0-9/_-]+)(?:\\s+(?:hash(?:es)?|checksums?|sums?|digests?))?\\s*:?$"),
    QRegularExpression::CaseInsensitiveOption);
const QRegularExpression PasteGroupSeparator(QStringLiteral("[\\s:]+"));
// Groups of a checksum written in blocks ("3f2a 9c01 ...") are short. Anything
// longer is a whole checksum, so two of them pasted together are not mistaken
// for one checksum of twice the length.
constexpr qsizetype MaxPastedGroupLength = 16;

// An algorithm declared for the lines below it by a section header, or for a
// whole file by its name: a supportedHashes() key, or an algorithm this app
// cannot compute, named as written.
struct DeclaredAlgorithm {
    QString name;
    bool supported = false;
};

// What one line of a checksum file holds: an entry for a supported algorithm,
// one for an algorithm that cannot be computed here, or neither.
struct LineReading {
    std::optional<ParsedChecksum> entry;
    std::optional<ParsedChecksum> unsupported;
};

QString squashLabel(const QString& label)
{
    QString squashed = label.toUpper();
    squashed.remove(QLatin1Char('-'));
    squashed.remove(QLatin1Char('_'));
    return squashed;
}

bool looksLikeHashName(const QString& name)
{
    return canonicalHashName(name).has_value() || HashNamePattern.match(name).hasMatch();
}

// Algorithms that turn up in checksum files but are not computed here. Knowing
// them is what lets a one-word comment be trusted as a section header rather
// than ordinary prose.
bool isKnownUnsupportedLabel(const QString& label)
{
    static const QSet<QString> known = {
        QStringLiteral("BLAKE2B256"),  QStringLiteral("BLAKE2B384"),  QStringLiteral("BLAKE2S"),
        QStringLiteral("BLAKE2S256"),  QStringLiteral("BLAKE3"),      QStringLiteral("SHA224"),
        QStringLiteral("SHA384"),      QStringLiteral("SHA2224"),     QStringLiteral("SHA2384"),
        QStringLiteral("SHA512/224"),  QStringLiteral("SHA512/256"),  QStringLiteral("SHA2512/224"),
        QStringLiteral("SHA2512/256"), QStringLiteral("SHA3"),        QStringLiteral("SHA3224"),
        QStringLiteral("SHA3256"),     QStringLiteral("SHA3384"),     QStringLiteral("SHA3512"),
        QStringLiteral("SHAKE128"),    QStringLiteral("SHAKE256"),    QStringLiteral("RIPEMD160"),
        QStringLiteral("RMD160"),      QStringLiteral("WHIRLPOOL"),   QStringLiteral("SM3"),
        QStringLiteral("STREEBOG256"), QStringLiteral("STREEBOG512"), QStringLiteral("GOST"),
        QStringLiteral("XXH64"),       QStringLiteral("XXH128"),      QStringLiteral("XXH3"),
    };
    return known.contains(squashLabel(label));
}

// The algorithm a section header names, if it names one. A comment that is a
// single ordinary word ("# Ubuntu") is not a header.
std::optional<DeclaredAlgorithm> sectionAlgorithm(const QString& label)
{
    if (const auto supported = canonicalHashName(label)) {
        return DeclaredAlgorithm{*supported, true};
    }
    if (isKnownUnsupportedLabel(label)) {
        return DeclaredAlgorithm{label.toUpper(), false};
    }
    return std::nullopt;
}

// What a checksum file's name says about the algorithm of its unlabelled lines.
std::optional<DeclaredAlgorithm> algorithmHintFromSourceName(const QString& sourceName)
{
    const QString name = QFileInfo(sourceName).fileName().toLower();
    if (name.isEmpty()) {
        return std::nullopt;
    }

    // Algorithms that cannot be computed here, but whose digests share a length
    // with one that can: SHA3-256 lines look exactly like SHA256 ones.
    static const QRegularExpression blake3(QStringLiteral("blake3|(?:^|[^a-z0-9])b3(?:sums?)?(?:[^a-z0-9]|$)"));
    static const QRegularExpression sha3Sized(QStringLiteral("sha3[-_]?(224|256|384|512)"));
    static const QRegularExpression sha3(QStringLiteral("sha3(?![0-9])"));
    static const QRegularExpression truncatedSha2(QStringLiteral("sha(224|384)"));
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

    if (name.contains(QStringLiteral("b2sum")) || name.endsWith(QStringLiteral(".b2")) ||
        name.contains(QStringLiteral("blake2b"))) {
        return DeclaredAlgorithm{QStringLiteral("BLAKE2b"), true};
    }
    if (name.contains(QStringLiteral("sha512"))) {
        return DeclaredAlgorithm{QStringLiteral("SHA512"), true};
    }
    if (name.contains(QStringLiteral("sha256"))) {
        return DeclaredAlgorithm{QStringLiteral("SHA256"), true};
    }
    if (name.contains(QStringLiteral("sha1"))) {
        return DeclaredAlgorithm{QStringLiteral("SHA1"), true};
    }
    if (name.contains(QStringLiteral("md5"))) {
        return DeclaredAlgorithm{QStringLiteral("MD5"), true};
    }
    return std::nullopt;
}

QString stripQuotes(const QString& value)
{
    static const QRegularExpression quotes(QStringLiteral("^\"|\"$"));
    return QString(value).trimmed().remove(quotes);
}

// The filename on a line without an algorithm tag: GNU style puts it after the
// checksum (with a leading '*' in binary mode); a few listings put it before.
QString plainFilename(const QString& before, const QString& after)
{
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

    return stripQuotes(filename);
}

// Reads one line. `context` is the algorithm a section header or the file's
// name declared for unlabelled lines; a label on the line itself wins over it.
LineReading readLine(const QString& line, int lineNumber, const std::optional<DeclaredAlgorithm>& context)
{
    const QString stripped = QString(line).trimmed();
    if (stripped.isEmpty() || stripped.startsWith(QLatin1Char('#')) || stripped.startsWith(QLatin1Char(';'))) {
        return {};
    }

    // The first run of hex of a supported length, or else the first run, which
    // a label on the line can still name ("SHA384 (x.iso) = ...").
    QRegularExpressionMatch match;
    auto tokens = HexTokenPattern.globalMatch(stripped);
    while (tokens.hasNext()) {
        const QRegularExpressionMatch token = tokens.next();
        if (!match.hasMatch()) {
            match = token;
        }
        if (!algorithmsForChecksumLength(token.capturedLength(0)).isEmpty()) {
            match = token;
            break;
        }
    }
    if (!match.hasMatch()) {
        return {};
    }

    ParsedChecksum parsed;
    parsed.checksum = match.captured(0).toLower();
    parsed.lineNumber = lineNumber;
    parsed.rawLine = stripped;
    const QString before = stripped.left(match.capturedStart(0)).trimmed();
    const QString after = stripped.mid(match.capturedEnd(0)).trimmed();

    QString tag;
    if (const auto bsd = BsdPrefixPattern.match(before); bsd.hasMatch()) {
        if (looksLikeHashName(bsd.captured(1))) {
            tag = bsd.captured(1);
        }
        parsed.filename = stripQuotes(bsd.captured(2));
    } else if (const auto prefix = PrefixTagPattern.match(before);
               prefix.hasMatch() && looksLikeHashName(prefix.captured(1))) {
        tag = prefix.captured(1);
        parsed.filename = plainFilename({}, after);
    } else {
        parsed.filename = plainFilename(before, after);
    }

    if (!tag.isEmpty()) {
        const auto named = canonicalHashName(tag);
        if (!named.has_value()) {
            parsed.algorithm = tag.toUpper();
            return {std::nullopt, parsed};
        }
        // A tag that disagrees with the checksum's length describes a
        // malformed line, not a checksum worth verifying against.
        if (supportedHashes().value(*named).hexLength != parsed.checksum.size()) {
            return {};
        }
        parsed.algorithm = *named;
        return {parsed, std::nullopt};
    }

    if (context.has_value() && !context->supported) {
        parsed.algorithm = context->name;
        return {std::nullopt, parsed};
    }

    QStringList candidates = algorithmsForChecksumLength(parsed.checksum.size());
    // A section header or file name settles a length two algorithms share. It
    // is looser than a label on the line, so a length it does not fit decides.
    if (context.has_value() && candidates.contains(context->name)) {
        candidates = {context->name};
    }
    if (candidates.isEmpty()) {
        return {};
    }
    parsed.algorithm = candidates.takeFirst();
    parsed.alternatives = candidates;
    return {parsed, std::nullopt};
}

QString entryFileKey(const ParsedChecksum& entry)
{
    if (entry.filename.isEmpty()) {
        return {};
    }
    const QString normalizedPath = QString(entry.filename).replace(QLatin1Char('\\'), QLatin1Char('/'));
    return QFileInfo(normalizedPath).fileName().toLower();
}

bool entryNamesIso(const ParsedChecksum& entry, const QString& isoName)
{
    return !entry.filename.isEmpty() && entryFileKey(entry) == isoName;
}

// The first entry for a strong algorithm, else the first entry. Only ever given
// entries for one file: some checksum files list an image's MD5 and SHA1 ahead
// of its SHA256.
ParsedChecksum preferredEntry(const QList<ParsedChecksum>& candidates)
{
    for (const ParsedChecksum& entry : candidates) {
        if (!supportedHashes().value(entry.algorithm).legacy) {
            return entry;
        }
    }
    return candidates.first();
}

QStringList algorithmNames(const QList<ParsedChecksum>& entries)
{
    QStringList names;
    for (const ParsedChecksum& entry : entries) {
        if (!names.contains(entry.algorithm)) {
            names.append(entry.algorithm);
        }
    }
    return names;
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
    return QStringLiteral("%1, which ISO Integrity Check cannot compute. Use the SHA256, SHA512 or BLAKE2b checksum "
                          "from the same download page instead.")
        .arg(subject);
}

ParsedChecksum selectEntry(
    const QList<ParsedChecksum>& entries,
    const QString& isoPath,
    const QList<ParsedChecksum>& unsupported,
    const QString& source)
{
    const QString isoFileName = isoPath.isEmpty() ? QString{} : QFileInfo(isoPath).fileName();
    const QString isoName = isoFileName.toLower();

    if (!isoName.isEmpty()) {
        QList<ParsedChecksum> forIso;
        for (const ParsedChecksum& entry : entries) {
            if (entryNamesIso(entry, isoName)) {
                forIso.append(entry);
            }
        }
        if (!forIso.isEmpty()) {
            ParsedChecksum selected = preferredEntry(forIso);
            selected.entryMatch = EntryMatch::MatchesIso;
            return selected;
        }

        // Falling back to another file's checksum would end in a mismatch that
        // hides the real problem: this ISO's only checksum cannot be computed.
        QList<ParsedChecksum> unsupportedForIso;
        for (const ParsedChecksum& entry : unsupported) {
            if (entryNamesIso(entry, isoName)) {
                unsupportedForIso.append(entry);
            }
        }
        if (!unsupportedForIso.isEmpty()) {
            throw std::runtime_error(
                unsupportedAlgorithmMessage(algorithmNames(unsupportedForIso), isoFileName, source).toStdString());
        }
    }

    if (entries.isEmpty()) {
        if (!unsupported.isEmpty()) {
            throw std::runtime_error(
                unsupportedAlgorithmMessage(algorithmNames(unsupported), {}, source).toStdString());
        }
        throw std::runtime_error("No supported checksum was found in the selected file.");
    }

    // Without a match, the file's first entry is used, as it always has been;
    // only its own alternatives compete with it.
    const QString firstFile = entryFileKey(entries.first());
    QList<ParsedChecksum> sameFile;
    for (const ParsedChecksum& entry : entries) {
        if (entryFileKey(entry) == firstFile) {
            sameFile.append(entry);
        }
    }
    ParsedChecksum selected = preferredEntry(sameFile);
    selected.entryMatch = isoName.isEmpty()             ? EntryMatch::NoIsoSelected
                          : selected.filename.isEmpty() ? EntryMatch::Unnamed
                                                        : EntryMatch::OtherFile;
    return selected;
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
        {QStringLiteral("BLAKE2"), QStringLiteral("BLAKE2b")},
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
    return readLine(line, lineNumber, std::nullopt).entry;
}

ChecksumListing parseChecksumListing(const QString& text, const QString& sourceName)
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
    const auto fileHint = algorithmHintFromSourceName(sourceName);

    ChecksumListing listing;
    std::optional<DeclaredAlgorithm> section;
    for (int index = 0; index < lines.size(); ++index) {
        const QString stripped = lines.at(index).trimmed();
        if (const auto header = SectionHeaderPattern.match(stripped); header.hasMatch()) {
            if (const auto declared = sectionAlgorithm(header.captured(1))) {
                section = declared;
                continue;
            }
        }

        const LineReading reading =
            readLine(stripped, lineOffset + index + 1, section.has_value() ? section : fileHint);
        if (reading.entry.has_value()) {
            listing.entries.append(*reading.entry);
        } else if (reading.unsupported.has_value()) {
            listing.unsupported.append(*reading.unsupported);
        }
    }
    return listing;
}

QList<ParsedChecksum> parseChecksumEntries(const QString& text, const QString& sourceName)
{
    return parseChecksumListing(text, sourceName).entries;
}

ParsedChecksum selectChecksumEntry(
    const QList<ParsedChecksum>& entries, const QString& isoPath, const QList<ParsedChecksum>& unsupported)
{
    return selectEntry(entries, isoPath, unsupported, QStringLiteral("The checksum file"));
}

ParsedChecksum parseChecksumText(const QString& text, const QString& isoPath, const QString& checksumFileName)
{
    const ChecksumListing listing = parseChecksumListing(text, checksumFileName);
    return selectChecksumEntry(listing.entries, isoPath, listing.unsupported);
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

    const QByteArray data = file.readAll();
    QByteArray text = data;
    if (text.startsWith("\xEF\xBB\xBF")) {
        text.remove(0, 3);
    }

    ChecksumListing listing = parseChecksumListing(QString::fromUtf8(text), info.fileName());
    listing.path = checksumFilePath;
    listing.data = data;
    if (listing.entries.isEmpty()) {
        // Says which algorithm the file uses when it is one that cannot be computed.
        selectChecksumEntry(listing.entries, {}, listing.unsupported);
    }
    return listing;
}

QList<ParsedChecksum> loadChecksumEntries(const QString& checksumFilePath, qint64 maxSize)
{
    return readChecksumListing(checksumFilePath, maxSize).entries;
}

ParsedChecksum loadChecksumFile(const QString& checksumFilePath, const QString& isoPath, qint64 maxSize)
{
    const ChecksumListing listing = readChecksumListing(checksumFilePath, maxSize);
    return selectChecksumEntry(listing.entries, isoPath, listing.unsupported);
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
            parsed.entryMatch = isoPath.isEmpty() ? EntryMatch::NoIsoSelected : EntryMatch::Unnamed;
            parsed.alternatives = candidates;
            return parsed;
        }
    }

    // A line, or several, from a checksum listing.
    const ChecksumListing listing = parseChecksumListing(trimmed);
    if (listing.entries.isEmpty() && listing.unsupported.isEmpty()) {
        return std::nullopt;
    }
    return selectEntry(listing.entries, isoPath, listing.unsupported, {});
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

    // A detached signature of a checksum file (SHA256SUMS.gpg) is not one.
    static const QStringList signatureExtensions = {
        QStringLiteral("asc"),
        QStringLiteral("gpg"),
        QStringLiteral("sig"),
        QStringLiteral("sign"),
    };
    if (signatureExtensions.contains(info.suffix().toLower())) {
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
