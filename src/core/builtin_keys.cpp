#include "core/builtin_keys.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>

#include <exception>

namespace iso {
namespace {

const QString ResourceFolder = QStringLiteral(":/publisher-keys/");

QByteArray readResource(const QString& name)
{
    QFile file(ResourceFolder + name);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

QList<BuiltInKey> loadBuiltInKeys()
{
    QList<BuiltInKey> keys;
    const QJsonArray entries = QJsonDocument::fromJson(readResource(QStringLiteral("publishers.json")))
                                   .object()
                                   .value(QStringLiteral("keys"))
                                   .toArray();
    for (const QJsonValue& value : entries) {
        const QJsonObject entry = value.toObject();
        BuiltInKey key;
        key.publisher = entry.value(QStringLiteral("publisher")).toString();
        key.fingerprint = entry.value(QStringLiteral("fingerprint")).toString().toUpper();
        key.source = entry.value(QStringLiteral("source")).toString();
        const QString format = entry.value(QStringLiteral("format")).toString();
        const QByteArray data = readResource(entry.value(QStringLiteral("file")).toString());
        try {
            if (format == QLatin1String("openpgp")) {
                for (const pgp::PublicKey& candidate : pgp::readPublicKeys(data)) {
                    if (candidate.fingerprint() == key.fingerprint) {
                        key.openPgp = candidate;
                    }
                }
            } else if (format == QLatin1String("cosign")) {
                cosign::PublicKey candidate = cosign::readPublicKey(data);
                candidate.owner = key.publisher;
                if (candidate.fingerprint() == key.fingerprint) {
                    key.cosign = candidate;
                }
            }
        } catch (const std::exception&) {
        }
        // Only the key the entry names: the fingerprint is what was checked.
        if (!key.publisher.isEmpty() && (key.openPgp || key.cosign)) {
            keys.append(key);
        }
    }
    return keys;
}

} // namespace

QString BuiltInKey::displayName() const
{
    if (openPgp) {
        return openPgp->displayName();
    }
    return cosign ? cosign->displayName() : fingerprint;
}

const QList<BuiltInKey>& builtInKeys()
{
    static const QList<BuiltInKey> keys = loadBuiltInKeys();
    return keys;
}

const BuiltInKey* findBuiltInKey(const QString& fingerprint)
{
    const QString wanted = fingerprint.toUpper();
    for (const BuiltInKey& key : builtInKeys()) {
        if (key.fingerprint == wanted) {
            return &key;
        }
    }
    return nullptr;
}

} // namespace iso
