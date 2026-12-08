#pragma once

#include "core/openpgp.h"

#include <QDateTime>
#include <QList>
#include <QString>
#include <QStringList>

namespace iso {

constexpr qint64 MaxKeyFileSize = 4 * 1024 * 1024;
constexpr qint64 MaxSignatureFileSize = 256 * 1024;

// The publishers' public keys the user has chosen to trust, one binary key
// file each in a folder the app and the command-line tool share.
//
// Trust is the user's decision, made by comparing a key's fingerprint with the
// one the publisher lists on its website. A key that arrived with the download
// proves nothing on its own: whoever could swap the ISO could swap the key.
class TrustedKeyStore {
  public:
    explicit TrustedKeyStore(QString directory = defaultDirectory());

    // <generic data location>/KaroqDave/ISO Integrity Check/trusted-keys
    static QString defaultDirectory();
    QString directory() const;

    // Every stored key that still reads; a damaged file is skipped.
    QList<pgp::PublicKey> keys() const;
    bool contains(const QString& fingerprint) const;
    // Throws std::runtime_error when the key cannot be saved.
    void add(const pgp::PublicKey& key);
    bool remove(const QString& fingerprint);

  private:
    QString filePath(const QString& fingerprint) const;

    QString directory_;
};

// Reads the public keys in a key file. Throws std::runtime_error, with a
// sentence fit to show, when the file cannot be read or holds no usable key.
QList<pgp::PublicKey> readKeyFile(const QString& path);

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
