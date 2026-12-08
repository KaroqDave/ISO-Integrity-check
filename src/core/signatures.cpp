#include "core/signatures.h"

#include "core/builtin_keys.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QStandardPaths>

#include <stdexcept>
#include <utility>

namespace iso {

QByteArray readSmallFile(const QString& path, qint64 maxSize, const QString& description)
{
    const QFileInfo info(path);
    if (!info.isFile()) {
        throw std::runtime_error(QStringLiteral("The %1 does not exist.").arg(description).toStdString());
    }
    if (info.size() > maxSize) {
        throw std::runtime_error(QStringLiteral("The %1 is too large to be one (over %2 KB).")
                                     .arg(description)
                                     .arg(maxSize / 1024)
                                     .toStdString());
    }
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        throw std::runtime_error(
            QStringLiteral("The %1 could not be opened: %2").arg(description, file.errorString()).toStdString());
    }
    return file.readAll();
}

TrustedKeyStore::TrustedKeyStore(QString directory) : directory_(std::move(directory)) {}

QString TrustedKeyStore::defaultDirectory()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) +
           QStringLiteral("/KaroqDave/ISO Integrity Check/trusted-keys");
}

QString TrustedKeyStore::directory() const
{
    return directory_;
}

QString TrustedKeyStore::filePath(const QString& fingerprint, const QString& extension) const
{
    return QDir(directory_).filePath(fingerprint.toUpper() + QLatin1Char('.') + extension);
}

QList<pgp::PublicKey> TrustedKeyStore::keys() const
{
    QList<pgp::PublicKey> keys;
    const QDir dir(directory_);
    const QStringList files = dir.entryList({QStringLiteral("*.pgp")}, QDir::Files, QDir::Name);
    for (const QString& name : files) {
        const QString expected = QFileInfo(name).completeBaseName().toUpper();
        try {
            for (const pgp::PublicKey& key : readKeyFile(dir.filePath(name))) {
                // Only the key the file is named after: the name is what the
                // user agreed to trust.
                if (key.fingerprint() == expected) {
                    keys.append(key);
                }
            }
        } catch (const std::exception&) {
        }
    }
    return keys;
}

QList<cosign::PublicKey> TrustedKeyStore::cosignKeys() const
{
    QList<cosign::PublicKey> keys;
    const QDir dir(directory_);
    const QStringList files = dir.entryList({QStringLiteral("*.pem")}, QDir::Files, QDir::Name);
    for (const QString& name : files) {
        try {
            const cosign::PublicKey key = readCosignKeyFile(dir.filePath(name));
            if (key.fingerprint() == QFileInfo(name).completeBaseName().toUpper()) {
                keys.append(key);
            }
        } catch (const std::exception&) {
        }
    }
    return keys;
}

bool TrustedKeyStore::contains(const QString& fingerprint) const
{
    return QFileInfo(filePath(fingerprint)).isFile() ||
           QFileInfo(filePath(fingerprint, QStringLiteral("pem"))).isFile();
}

void TrustedKeyStore::save(const QString& path, const QByteArray& contents) const
{
    if (!QDir().mkpath(directory_)) {
        throw std::runtime_error(
            QStringLiteral("The folder for trusted keys could not be created: %1").arg(directory_).toStdString());
    }
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size() || !file.commit()) {
        throw std::runtime_error(
            QStringLiteral("The key could not be saved: %1").arg(file.errorString()).toStdString());
    }
}

void TrustedKeyStore::add(const pgp::PublicKey& key)
{
    save(filePath(key.fingerprint()), key.packets);
}

void TrustedKeyStore::add(const cosign::PublicKey& key)
{
    save(filePath(key.fingerprint(), QStringLiteral("pem")), key.toPem());
}

bool TrustedKeyStore::remove(const QString& fingerprint)
{
    const bool removedOpenPgp = QFile::remove(filePath(fingerprint));
    const bool removedCosign = QFile::remove(filePath(fingerprint, QStringLiteral("pem")));
    return removedOpenPgp || removedCosign;
}

QString TrustedKeyStore::disabledListPath() const
{
    return QDir(directory_).filePath(QStringLiteral("disabled-built-in-keys.txt"));
}

QStringList TrustedKeyStore::disabledBuiltInKeys() const
{
    QFile file(disabledListPath());
    if (!file.open(QIODevice::ReadOnly) || file.size() > MaxKeyFileSize) {
        return {};
    }
    QStringList fingerprints;
    for (const QByteArray& line : file.readAll().split('\n')) {
        const QString fingerprint = QString::fromLatin1(line.trimmed()).toUpper();
        if (!fingerprint.isEmpty()) {
            fingerprints.append(fingerprint);
        }
    }
    return fingerprints;
}

bool TrustedKeyStore::builtInKeyEnabled(const QString& fingerprint) const
{
    return !disabledBuiltInKeys().contains(fingerprint.toUpper());
}

void TrustedKeyStore::setBuiltInKeyEnabled(const QString& fingerprint, bool enabled)
{
    QStringList disabled = disabledBuiltInKeys();
    const QString key = fingerprint.toUpper();
    if (disabled.contains(key) != enabled) {
        return;
    }
    if (enabled) {
        disabled.removeAll(key);
    } else {
        disabled.append(key);
    }
    QByteArray contents;
    for (const QString& entry : disabled) {
        contents += entry.toLatin1() + '\n';
    }
    save(disabledListPath(), contents);
}

TrustedKeys TrustedKeys::from(const TrustedKeyStore& store, bool includeBuiltIn)
{
    TrustedKeys keys{store.keys(), store.cosignKeys()};
    // A cosign key file names no one; the app knows whose a built-in one is.
    for (cosign::PublicKey& key : keys.cosign) {
        if (const BuiltInKey* builtIn = findBuiltInKey(key.fingerprint())) {
            key.owner = builtIn->publisher;
        }
    }
    if (!includeBuiltIn) {
        return keys;
    }
    const QStringList disabled = store.disabledBuiltInKeys();
    for (const BuiltInKey& key : builtInKeys()) {
        // One the user added as well counts once.
        if (disabled.contains(key.fingerprint) || store.contains(key.fingerprint)) {
            continue;
        }
        if (key.openPgp) {
            keys.openPgp.append(*key.openPgp);
        } else if (key.cosign) {
            keys.cosign.append(*key.cosign);
        }
    }
    return keys;
}

QList<pgp::PublicKey> readKeyFile(const QString& path)
{
    return pgp::readPublicKeys(readSmallFile(path, MaxKeyFileSize, QStringLiteral("key file")));
}

cosign::PublicKey readCosignKeyFile(const QString& path)
{
    return cosign::readPublicKey(readSmallFile(path, MaxKeyFileSize, QStringLiteral("key file")));
}

QString findDetachedSignature(const QString& checksumPath)
{
    if (checksumPath.isEmpty()) {
        return {};
    }
    for (const char* suffix : {".gpg", ".sig", ".asc", ".sign"}) {
        const QString candidate = checksumPath + QLatin1String(suffix);
        if (QFileInfo(candidate).isFile()) {
            return candidate;
        }
    }
    return {};
}

ListingSignature checkListingSignature(
    const QString& checksumPath,
    const QByteArray& data,
    const QList<pgp::PublicKey>& keys,
    const QString& signaturePath,
    const QDateTime& now)
{
    ListingSignature result;
    if (signaturePath.isEmpty() && pgp::looksClearsigned(data)) {
        result.found = true;
        result.clearsigned = true;
        result.verdict = pgp::verifyClearsigned(data, keys, now);
        return result;
    }

    result.signaturePath = signaturePath.isEmpty() ? findDetachedSignature(checksumPath) : signaturePath;
    if (result.signaturePath.isEmpty()) {
        return result;
    }
    result.found = true;

    QByteArray signature;
    try {
        signature = readSmallFile(result.signaturePath, MaxSignatureFileSize, QStringLiteral("signature file"));
    } catch (const std::exception& error) {
        result.verdict.status = pgp::SignatureStatus::Malformed;
        result.verdict.message = QString::fromUtf8(error.what());
        return result;
    }
    // OpenBSD's signify and minisign write this; neither is OpenPGP.
    if (signature.startsWith("untrusted comment:")) {
        result.verdict.status = pgp::SignatureStatus::Unsupported;
        result.verdict.message =
            QStringLiteral("This is a signify or minisign signature, which this app cannot check.");
        return result;
    }
    result.verdict = pgp::verifyDetached(data, signature, keys, now);
    return result;
}

} // namespace iso
