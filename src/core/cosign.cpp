#include "core/cosign.h"

#include "core/public_key_crypto.h"

#include <QCryptographicHash>
#include <QStringList>

#include <stdexcept>
#include <utility>

namespace iso::cosign {
namespace {

const QByteArray PemBegin = QByteArrayLiteral("-----BEGIN PUBLIC KEY-----");
const QByteArray PemEnd = QByteArrayLiteral("-----END PUBLIC KEY-----");

// Algorithm and curve identifiers, as DER-encoded OBJECT IDENTIFIERs.
const QByteArray EcPublicKeyOid = QByteArray::fromHex("2a8648ce3d0201");       // 1.2.840.10045.2.1
const QByteArray P256Oid = QByteArray::fromHex("2a8648ce3d030107");            // 1.2.840.10045.3.1.7
const QByteArray P384Oid = QByteArray::fromHex("2b81040022");                  // 1.3.132.0.34
const QByteArray RsaEncryptionOid = QByteArray::fromHex("2a864886f70d010101"); // 1.2.840.113549.1.1.1
const QByteArray Ed25519Oid = QByteArray::fromHex("2b6570");                   // 1.3.101.112

struct InvalidDer : std::runtime_error {
    InvalidDer() : std::runtime_error("invalid DER") {}
};

// A strict DER reader for the few structures here: definite lengths in their
// shortest form, and nothing left over.
class DerReader {
  public:
    explicit DerReader(QByteArray data) : data_(std::move(data)) {}

    bool atEnd() const { return position_ == data_.size(); }

    // The contents of the next element, which must have `tag`.
    QByteArray read(unsigned char tag)
    {
        if (position_ + 2 > data_.size() || static_cast<unsigned char>(data_.at(position_)) != tag) {
            throw InvalidDer();
        }
        ++position_;
        qsizetype length = static_cast<unsigned char>(data_.at(position_++));
        if (length & 0x80) {
            const int count = static_cast<int>(length & 0x7f);
            if (count < 1 || count > 2 || position_ + count > data_.size()) {
                throw InvalidDer();
            }
            length = 0;
            for (int i = 0; i < count; ++i) {
                length = (length << 8) | static_cast<unsigned char>(data_.at(position_++));
            }
            // The long form only for lengths that need it, without leading zeros.
            if (length < 0x80 || (count == 2 && length < 0x100)) {
                throw InvalidDer();
            }
        }
        if (position_ + length > data_.size()) {
            throw InvalidDer();
        }
        const QByteArray contents = data_.mid(position_, length);
        position_ += length;
        return contents;
    }

  private:
    QByteArray data_;
    qsizetype position_ = 0;
};

// A positive INTEGER's value without its sign byte; throws if it is negative
// or not minimally encoded.
QByteArray positiveInteger(const QByteArray& contents)
{
    if (contents.isEmpty() || (static_cast<unsigned char>(contents.at(0)) & 0x80) != 0) {
        throw InvalidDer();
    }
    if (contents.size() > 1 && contents.at(0) == '\0' && (static_cast<unsigned char>(contents.at(1)) & 0x80) == 0) {
        throw InvalidDer();
    }
    return contents.at(0) == '\0' ? contents.mid(1) : contents;
}

std::optional<Signature> parseDerSignature(const QByteArray& der)
{
    try {
        DerReader outer(der);
        DerReader sequence(outer.read(0x30));
        if (!outer.atEnd()) {
            return std::nullopt;
        }
        Signature signature;
        signature.r = positiveInteger(sequence.read(0x02));
        signature.s = positiveInteger(sequence.read(0x02));
        if (!sequence.atEnd() || signature.r.size() > 32 || signature.s.size() > 32) {
            return std::nullopt;
        }
        return signature;
    } catch (const InvalidDer&) {
        return std::nullopt;
    }
}

} // namespace

QString PublicKey::fingerprint() const
{
    return QString::fromLatin1(QCryptographicHash::hash(spki, QCryptographicHash::Sha256).toHex().toUpper());
}

QString PublicKey::displayName() const
{
    const QString name = QStringLiteral("cosign key %1").arg(formatFingerprint(fingerprint(), 4));
    return owner.isEmpty() ? name : QStringLiteral("%1 %2").arg(owner, name);
}

QByteArray PublicKey::toPem() const
{
    QByteArray pem = PemBegin + '\n';
    const QByteArray encoded = spki.toBase64();
    for (qsizetype i = 0; i < encoded.size(); i += 64) {
        pem += encoded.mid(i, 64) + '\n';
    }
    return pem + PemEnd + '\n';
}

bool looksLikePublicKey(const QByteArray& data)
{
    return data.trimmed().startsWith(PemBegin);
}

bool looksLikePrivateKey(const QByteArray& data)
{
    const QByteArray trimmed = data.trimmed();
    const qsizetype lineEnd = trimmed.indexOf('\n');
    const QByteArray firstLine = (lineEnd < 0 ? trimmed : trimmed.left(lineEnd)).trimmed();
    return firstLine.startsWith("-----BEGIN ") && firstLine.endsWith("PRIVATE KEY-----");
}

PublicKey readPublicKey(const QByteArray& data)
{
    const qsizetype begin = data.indexOf(PemBegin);
    const qsizetype end = data.indexOf(PemEnd, begin < 0 ? 0 : begin);
    if (begin < 0 || end < 0) {
        throw std::runtime_error("This is not a PEM public key.");
    }
    const QByteArray body = data.mid(begin + PemBegin.size(), end - begin - PemBegin.size()).simplified();
    const auto decoded =
        QByteArray::fromBase64Encoding(QByteArray(body).replace(' ', ""), QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded) {
        throw std::runtime_error("The public key's text is damaged: it is not valid base64.");
    }

    PublicKey key;
    key.spki = decoded.decoded;
    QByteArray algorithm;
    QByteArray parameters;
    QByteArray bitString;
    try {
        DerReader outer(key.spki);
        DerReader info(outer.read(0x30));
        if (!outer.atEnd()) {
            throw InvalidDer();
        }
        DerReader identifier(info.read(0x30));
        algorithm = identifier.read(0x06);
        if (!identifier.atEnd()) {
            // ECDSA names its curve here; RSA has a NULL and Ed25519 nothing.
            try {
                parameters = identifier.read(0x06);
            } catch (const InvalidDer&) {
                parameters.clear();
            }
        }
        bitString = info.read(0x03);
        if (!info.atEnd()) {
            throw InvalidDer();
        }
    } catch (const InvalidDer&) {
        throw std::runtime_error("The public key is damaged: its structure cannot be read.");
    }

    if (algorithm == RsaEncryptionOid || algorithm == Ed25519Oid) {
        throw std::runtime_error(
            QStringLiteral("This is %1 public key. Cosign signatures can only be checked with ECDSA P-256 keys, which "
                           "is what cosign makes.")
                .arg(algorithm == Ed25519Oid ? QStringLiteral("an Ed25519") : QStringLiteral("an RSA"))
                .toStdString());
    }
    if (algorithm != EcPublicKeyOid) {
        throw std::runtime_error("This public key uses an algorithm this app cannot check signatures with.");
    }
    if (parameters != P256Oid) {
        throw std::runtime_error(
            QStringLiteral("This is an ECDSA key on %1. Only the P-256 curve, which cosign uses, is supported.")
                .arg(parameters == P384Oid ? QStringLiteral("the P-384 curve") : QStringLiteral("another curve"))
                .toStdString());
    }
    // A BIT STRING with no unused bits around the point.
    if (bitString.size() != 66 || bitString.at(0) != '\0' || bitString.at(1) != '\x04') {
        throw std::runtime_error("The public key's point is not in the uncompressed form cosign writes.");
    }
    key.point = bitString.mid(1);
    return key;
}

std::optional<Signature> parseSignature(const QByteArray& data)
{
    const QByteArray trimmed = data.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 512) {
        return std::nullopt;
    }
    // Raw DER, as some tools write it.
    if (trimmed.at(0) == '\x30') {
        if (auto signature = parseDerSignature(data)) {
            return signature;
        }
    }
    QByteArray text = trimmed;
    text.replace('\n', "").replace('\r', "");
    const auto decoded = QByteArray::fromBase64Encoding(text, QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded) {
        return std::nullopt;
    }
    return parseDerSignature(decoded.decoded);
}

bool verify(const PublicKey& key, const Signature& signature, const QByteArray& sha256)
{
    return sha256.size() == 32 && crypto::verifyEcdsaP256(key.point, signature.r, signature.s, sha256);
}

QString formatFingerprint(const QString& hex, int groups)
{
    QStringList parts;
    for (qsizetype i = 0; i < hex.size() && parts.size() < groups; i += 4) {
        parts.append(hex.mid(i, 4).toUpper());
    }
    return parts.join(QLatin1Char(' '));
}

} // namespace iso::cosign
