#pragma once

#include <QByteArray>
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
    // Other supported algorithms this checksum could equally belong to. Set
    // only when nothing on the line, above it or in the checksum file's name
    // said which algorithm it is and its length is shared: SHA512 and BLAKE2b
    // are both 128 characters. Verification must try every one, or an intact
    // download whose vendor published BLAKE2b reads as a corrupt SHA512 one.
    QStringList alternatives;
};

const QHash<QString, HashDetails>& supportedHashes();
QStringList supportedHashNames();
// The supported algorithm `name` refers to, ignoring case and accepting the
// spellings other tools print: SHA-256, SHA2-256, BLAKE2B-512 and so on.
std::optional<QString> canonicalHashName(const QString& name);
QString normalizeChecksum(const QString& value);
QList<qsizetype> checksumMismatchPositions(const QString& expectedChecksum, const QString& computedChecksum);
QString formatChecksumMismatchSummary(const QList<qsizetype>& mismatchPositions, qsizetype maxListed = 8);
std::optional<QString> validateExpectedChecksum(const QString& expectedChecksum, const QString& algorithm);
// Every supported algorithm whose checksum is `length` hex characters, the most
// commonly published first. Empty when none is.
QStringList algorithmsForChecksumLength(qsizetype length);
// The first of algorithmsForChecksumLength(): the likeliest reading of a
// checksum of this length, not necessarily the only one.
std::optional<QString> algorithmFromChecksumLength(qsizetype length);

// Parses one line of a checksum file. Returns only entries for supported
// algorithms: a line labelled with another one ("SHA3-256 (x.iso) = ...")
// comes back empty rather than being mistaken for the supported type of the
// same length.
std::optional<ParsedChecksum> parseChecksumLine(const QString& line, int lineNumber);

// The entries of a checksum file or of pasted text, in order.
struct ChecksumListing {
    // The file the entries were read from; empty for text.
    QString path;
    // Exactly the bytes the entries were read from, so that checking its
    // signature checks what is used.
    QByteArray data;
    QList<ParsedChecksum> entries;
    // Entries for algorithms this app cannot compute, with `algorithm` as the
    // file wrote it ("SHA3-256"). Kept so that an ISO listed only under one of
    // them is reported by name, not checked against another file's checksum.
    QList<ParsedChecksum> unsupported;
};

// Every entry in a checksum listing. `sourceName` is the listing's file name,
// which settles a length shared by two algorithms when the lines themselves do
// not: b2sums.txt holds BLAKE2b, SHA512SUMS holds SHA512. A comment heading a
// section ("# SHA512 HASH", as in Gentoo's .DIGESTS files) does the same for
// the lines below it. In clearsigned text only the signed part is read: lines
// around it are not covered by its signature, so anyone could have added them.
ChecksumListing parseChecksumListing(const QString& text, const QString& sourceName = {});
// The supported entries of parseChecksumListing().
QList<ParsedChecksum> parseChecksumEntries(const QString& text, const QString& sourceName = {});

// Picks the entry to verify against. An entry that names the selected ISO
// wins, and among several for the same file a strong algorithm (SHA256,
// SHA512, BLAKE2b) is preferred over a legacy one. When none names it, the
// first file's preferred entry is used, and entryMatch says so. Throws
// std::runtime_error when there is no entry, or when the ISO's only entries
// are in `unsupported`, naming their algorithm.
ParsedChecksum selectChecksumEntry(
    const QList<ParsedChecksum>& entries, const QString& isoPath = {}, const QList<ParsedChecksum>& unsupported = {});

// parseChecksumListing() and selectChecksumEntry() in one. Throws, naming the
// algorithm, when the text holds only checksums this app cannot compute.
ParsedChecksum
parseChecksumText(const QString& text, const QString& isoPath = {}, const QString& checksumFileName = {});

// Throws when the file cannot be read, is too large, or lists no supported
// checksum. A clearsigned file is read only from its signed part.
ChecksumListing readChecksumListing(const QString& checksumFilePath, qint64 maxSize = MaxChecksumFileSize);
QList<ParsedChecksum> loadChecksumEntries(const QString& checksumFilePath, qint64 maxSize = MaxChecksumFileSize);
ParsedChecksum
loadChecksumFile(const QString& checksumFilePath, const QString& isoPath = {}, qint64 maxSize = MaxChecksumFileSize);

// The checksum in text a user pasted, which is not always a bare checksum: a
// whole `sha256sum` line, a BSD-style line, "SHA256: <hash>", several lines of
// a SUMS file, or a checksum broken into space- or colon-separated groups.
// nullopt when the text holds no recognisable checksum, so the caller can leave
// it for validation to report. Throws std::runtime_error when the text names an
// algorithm that cannot be computed, such as SHA3-256.
std::optional<ParsedChecksum> extractChecksum(const QString& text, const QString& isoPath = {});

// The entry whose checksum equals the computed digest of its own algorithm (or
// of one of its alternatives, which then becomes its algorithm). This is how a
// renamed download is still recognised: the listing has no entry under its new
// name, but its contents match the entry it was published as.
std::optional<ParsedChecksum>
findEntryMatchingHashes(const QList<ParsedChecksum>& entries, const QHash<QString, QString>& computedHashes);

// Whether a file name looks like a checksum list: *.sha256, *.sha512, *.b2,
// *.sha1, *.md5 and their *sum spellings, *.txt, *SUMS, *.DIGESTS, and the
// CHECKSUM files Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD
// publish.
bool isChecksumFileName(const QString& path);

// Whether a file name looks like a download this app is pointed at: an ISO or
// raw disk image, a VM disk, a Windows or macOS image, or any of those
// compressed or archived (Raspberry Pi OS ships as .img.xz).
bool isImageFileName(const QString& path);

// Name filters for isImageFileName(), for a file dialog.
QStringList imageFileNameFilters();

} // namespace iso
