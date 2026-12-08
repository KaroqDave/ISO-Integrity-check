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

struct ParsedChecksum {
    QString algorithm;
    QString checksum;
    int lineNumber = 0;
    QString filename;
    QString rawLine;
    // Other supported algorithms this checksum could equally belong to. Set
    // only when nothing on the line or in the checksum file's name said which
    // algorithm it is and its length is shared: SHA512 and BLAKE2b are both 128
    // characters. Verification must try every one, or an intact download whose
    // vendor published BLAKE2b reads as a corrupt SHA512 one.
    QStringList alternatives;
    // Whether `filename` names the ISO being verified. False when the listing
    // had no entry for that ISO and the first supported entry stood in for it.
    bool filenameMatched = false;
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
std::optional<ParsedChecksum> parseChecksumLine(const QString& line, int lineNumber);
// Every supported entry in a checksum listing, in order. `sourceName` is the
// listing's file name, which settles a length shared by two algorithms when the
// lines themselves do not: b2sums.txt holds BLAKE2b, SHA512SUMS holds SHA512.
// In clearsigned text only the signed part is read: lines around it are not
// covered by its signature, so anyone could have added them.
QList<ParsedChecksum> parseChecksumEntries(const QString& text, const QString& sourceName = {});
// The entry whose filename is the ISO's, or the first entry when none is (with
// filenameMatched left false so callers can say so). Throws when empty.
ParsedChecksum selectChecksumEntry(const QList<ParsedChecksum>& entries, const QString& isoPath = {});
ParsedChecksum parseChecksumText(const QString& text, const QString& isoPath = {});

// A checksum file's bytes and the entries read from them.
struct ChecksumListing {
    QString path;
    // Exactly the bytes the entries were read from, so that checking its
    // signature checks what is used.
    QByteArray data;
    QList<ParsedChecksum> entries;
};

// Throws when the file cannot be read, is too large, or lists no supported
// checksum. A clearsigned file is read only from its signed part.
ChecksumListing readChecksumListing(const QString& checksumFilePath, qint64 maxSize = MaxChecksumFileSize);
QList<ParsedChecksum> loadChecksumEntries(const QString& checksumFilePath, qint64 maxSize = MaxChecksumFileSize);
ParsedChecksum
loadChecksumFile(const QString& checksumFilePath, const QString& isoPath = {}, qint64 maxSize = MaxChecksumFileSize);
// The checksum in text a user pasted, which is not always a bare checksum: a
// whole `sha256sum` line, a BSD-style line, several lines of a SUMS file, or a
// checksum broken into space- or colon-separated groups. nullopt when the text
// holds no recognisable checksum, so the caller can leave it for validation to
// report.
std::optional<ParsedChecksum> extractChecksum(const QString& text, const QString& isoPath = {});
// The entry whose checksum equals the computed digest of its own algorithm (or
// of one of its alternatives, which then becomes its algorithm). This is how a
// renamed download is still recognised: the listing has no entry under its new
// name, but its contents match the entry it was published as.
std::optional<ParsedChecksum>
findEntryMatchingHashes(const QList<ParsedChecksum>& entries, const QHash<QString, QString>& computedHashes);

} // namespace iso
