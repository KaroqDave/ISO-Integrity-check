#pragma once

#include "core/cosign.h"
#include "core/openpgp.h"

#include <QDateTime>
#include <QList>
#include <QString>
#include <QStringList>

namespace iso {

constexpr qint64 MaxKeyFileSize = 4 * 1024 * 1024;
constexpr qint64 MaxSignatureFileSize = 256 * 1024;

// The publishers' public keys the user has chosen to trust, one file each in a
// folder the app and the command-line tool share, in the data folder next to
// the program: OpenPGP keys in binary as <fingerprint>.pgp, cosign keys as
// <SHA-256 of the key>.pem.
//
// Trust is the user's decision, made by comparing a key's fingerprint with the
// one the publisher lists on its website. A key that arrived with the download
// proves nothing on its own: whoever could swap the ISO could swap the key.
//
// The keys built into the app (builtin_keys.h) are trusted as well, unless the
// user switches them off: the store keeps which ones, for both tools too.
class TrustedKeyStore {
  public:
    explicit TrustedKeyStore(QString directory = defaultDirectory());

    // <data directory>/trusted-keys (data_directory.h).
    static QString defaultDirectory();
    QString directory() const;

    // Every stored key that still reads; a damaged file is skipped.
    QList<pgp::PublicKey> keys() const;
    QList<cosign::PublicKey> cosignKeys() const;
    bool contains(const QString& fingerprint) const;
    // Throw std::runtime_error when the key cannot be saved.
    void add(const pgp::PublicKey& key);
    void add(const cosign::PublicKey& key);
    bool remove(const QString& fingerprint);

    // Whether the built-in key with this fingerprint is trusted: unless the
    // user switched it off.
    bool builtInKeyEnabled(const QString& fingerprint) const;
    // The fingerprints of the built-in keys the user switched off.
    QStringList disabledBuiltInKeys() const;
    // Throws std::runtime_error when the choice cannot be saved.
    void setBuiltInKeyEnabled(const QString& fingerprint, bool enabled);

  private:
    QString disabledListPath() const;
    QString filePath(const QString& fingerprint, const QString& extension = QStringLiteral("pgp")) const;
    void save(const QString& path, const QByteArray& contents) const;

    QString directory_;
};

// The keys signatures are checked against: those the user added, and the
// built-in ones they have not switched off.
struct TrustedKeys {
    QList<pgp::PublicKey> openPgp;
    QList<cosign::PublicKey> cosign;

    static TrustedKeys from(const TrustedKeyStore& store, bool includeBuiltIn = true);
};

// Reads the public keys in a key file. Throws std::runtime_error, with a
// sentence fit to show, when the file cannot be read or holds no usable key.
QList<pgp::PublicKey> readKeyFile(const QString& path);
// The same for a cosign public key (cosign.pub).
cosign::PublicKey readCosignKeyFile(const QString& path);

// Reads a small file whole, such as a key or a signature. Throws
// std::runtime_error naming it by `description` when it is missing, larger
// than `maxSize` or unreadable.
QByteArray readSmallFile(const QString& path, qint64 maxSize, const QString& description);

// The detached signature published next to a checksum file, under its name
// plus .gpg, .sig, .asc or .sign (SHA256SUMS.gpg, SHA256SUMS.sign, ...).
// Empty when there is none.
QString findDetachedSignature(const QString& checksumPath);

// What was found when looking for a checksum file's signature, and what
// checking it said.
struct ListingSignature {
    // Whether the file carries a signature at all: clearsigned, or with a
    // detached signature found next to it or given.
    bool found = false;
    bool clearsigned = false;
    QString signaturePath;
    pgp::SignatureVerdict verdict;

    bool valid() const { return found && verdict.status == pgp::SignatureStatus::Valid; }
};

// Checks the signature on a checksum file whose bytes are `data`: the
// signature in it when it is clearsigned, or else the detached signature at
// `signaturePath`, or the one found next to it when that is empty. `data` must
// be the very bytes its checksums were read from, so that what is checked is
// what is used.
ListingSignature checkListingSignature(
    const QString& checksumPath,
    const QByteArray& data,
    const QList<pgp::PublicKey>& keys,
    const QString& signaturePath = {},
    const QDateTime& now = QDateTime::currentDateTimeUtc());

} // namespace iso
