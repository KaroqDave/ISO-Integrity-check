#pragma once

#include <QCryptographicHash>
#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

namespace iso {

constexpr qint64 MaxChecksumFileSize = 1024 * 1024;

struct HashDetails {
    QString name;
    QCryptographicHash::Algorithm qtAlgorithm;
    qsizetype hexLength;
    bool legacy;
};

// How an imported entry relates to the ISO it will be compared against. Lets a
// caller warn when the entry is a fallback rather than the ISO's own line: a
// renamed download ("ubuntu (1).iso") is checked against whatever the file
// lists first, which should not happen silently.
enum class EntryMatch {
    NoIsoSelected, // There was no ISO to match against; the preferred entry was used.
    MatchesIso,    // The entry names the selected ISO.
    Unnamed,       // The entry names no file (a bare checksum), so nothing contradicts it.
    OtherFile,     // No entry names the selected ISO; an entry for another file was used.
};

struct ParsedChecksum {
    QString algorithm;
    QString checksum;
    int lineNumber = 0;
    QString filename;
    QString rawLine;
    EntryMatch entryMatch = EntryMatch::NoIsoSelected;
};

const QHash<QString, HashDetails>& supportedHashes();
QStringList supportedHashNames();
QString normalizeChecksum(const QString& value);
QList<qsizetype> checksumMismatchPositions(const QString& expectedChecksum, const QString& computedChecksum);
QString formatChecksumMismatchSummary(const QList<qsizetype>& mismatchPositions, qsizetype maxListed = 8);
std::optional<QString> validateExpectedChecksum(const QString& expectedChecksum, const QString& algorithm);
std::optional<QString> algorithmFromChecksumLength(qsizetype length);

// Parses one line of a checksum file. Returns only entries for supported
// algorithms: a line labelled with another one ("BLAKE2b (x.iso) = ...") comes
// back empty rather than being mistaken for the supported type of the same
// length.
std::optional<ParsedChecksum> parseChecksumLine(const QString& line, int lineNumber);

// Picks the entry to verify against from a whole checksum file. An entry that
// names the selected ISO wins, and among several for the same file a strong
// algorithm (SHA256, SHA512) is preferred over a legacy one. Throws
// std::runtime_error when the text holds no supported checksum, naming the
// algorithm when the entries are all of a type this app cannot compute.
//
// checksumFileName, when given, lets the file's name identify unlabelled
// entries the length alone would misread: Arch Linux's b2sums.txt holds
// 128-character BLAKE2b digests that look exactly like SHA512.
ParsedChecksum
parseChecksumText(const QString& text, const QString& isoPath = {}, const QString& checksumFileName = {});
ParsedChecksum
loadChecksumFile(const QString& checksumFilePath, const QString& isoPath = {}, qint64 maxSize = MaxChecksumFileSize);

// Pulls a checksum out of text copied from a download page or a checksum file:
// a bare digest, optionally written in space-separated groups; a
// "<hash>  <file>" line; "SHA256 (file) = <hash>"; or "SHA256: <hash>".
// Returns nullopt when the text holds no checksum. Throws std::runtime_error
// when the text names an algorithm that cannot be computed, such as BLAKE2b.
std::optional<ParsedChecksum> extractChecksum(const QString& text, const QString& isoPath = {});

// Whether a file name looks like a checksum list: *.sha256, *.sha512, *.sha1,
// *.md5 and their *sum spellings, *.txt, *SUMS, *.DIGESTS, and the CHECKSUM
// files Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD publish.
bool isChecksumFileName(const QString& path);

// Whether a file name looks like a download this app is pointed at: an ISO or
// raw disk image, a VM disk, a Windows or macOS image, or any of those
// compressed or archived (Raspberry Pi OS ships as .img.xz).
bool isImageFileName(const QString& path);

// Name filters for isImageFileName(), for a file dialog.
QStringList imageFileNameFilters();

} // namespace iso
