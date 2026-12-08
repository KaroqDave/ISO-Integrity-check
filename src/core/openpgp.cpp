#include "core/openpgp.h"

#include "core/public_key_crypto.h"

#include <QCryptographicHash>
#include <QTimeZone>

#include <algorithm>
#include <functional>
#include <stdexcept>

namespace iso::pgp {
namespace {

// Thrown inside this file for data that does not parse; the public functions
// turn it into a verdict or a sentence. The text completes "... because ...".
struct MalformedData : std::runtime_error {
    using std::runtime_error::runtime_error;
};

constexpr int TagSignature = 2;
constexpr int TagSecretKey = 5;
constexpr int TagPublicKey = 6;
constexpr int TagMarker = 10;
constexpr int TagTrust = 12;
constexpr int TagUserId = 13;
constexpr int TagPublicSubkey = 14;
constexpr int TagUserAttribute = 17;

constexpr int AlgorithmRsa = 1;
constexpr int AlgorithmRsaEncryptOnly = 2;
constexpr int AlgorithmRsaSignOnly = 3;
constexpr int AlgorithmEddsaLegacy = 22;
constexpr int AlgorithmEd25519 = 27;

constexpr int SignatureBinary = 0x00;
constexpr int SignatureText = 0x01;
constexpr int SignatureCertificationFirst = 0x10;
constexpr int SignatureCertificationLast = 0x13;
constexpr int SignatureSubkeyBinding = 0x18;
constexpr int SignaturePrimaryKeyBinding = 0x19;
constexpr int SignatureDirectKey = 0x1f;
constexpr int SignatureKeyRevocation = 0x20;
constexpr int SignatureSubkeyRevocation = 0x28;
constexpr int SignatureCertificationRevocation = 0x30;

constexpr int HashSha1 = 2;
constexpr int KeyFlagSign = 0x02;
// RSA keys below this are too weak to rely on; NIST withdrew 1024-bit RSA for
// signatures in 2013.
constexpr int MinimumRsaBits = 2048;

// 1.3.6.1.4.1.11591.15.1, Ed25519 in the legacy EdDSA encoding.
const QByteArray Ed25519LegacyOid = QByteArray::fromHex("2b06010401da470f01");

// ---------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------

class ByteReader {
  public:
    explicit ByteReader(QByteArray data) : data_(std::move(data)) {}

    bool atEnd() const { return pos_ >= data_.size(); }
    qsizetype position() const { return pos_; }

    quint32 u8()
    {
        need(1);
        return static_cast<unsigned char>(data_.at(pos_++));
    }

    quint32 u16()
    {
        const quint32 high = u8();
        return (high << 8) | u8();
    }

    quint32 u32()
    {
        const quint32 high = u16();
        return (high << 16) | u16();
    }

    QByteArray bytes(qint64 count)
    {
        need(count);
        QByteArray result = data_.mid(pos_, static_cast<qsizetype>(count));
        pos_ += static_cast<qsizetype>(count);
        return result;
    }

    // A multiprecision integer: a 16-bit bit count, then the big-endian value.
    QByteArray mpi()
    {
        const quint32 bits = u16();
        return bytes((bits + 7) / 8);
    }

  private:
    void need(qint64 count) const
    {
        if (count < 0 || count > data_.size() - pos_) {
            throw MalformedData("it ends in the middle of a field");
        }
    }

    QByteArray data_;
    qsizetype pos_ = 0;
};

QByteArray bigEndian(quint32 value, int bytes)
{
    QByteArray out(bytes, '\0');
    for (int i = bytes - 1; i >= 0; --i) {
        out[i] = static_cast<char>(value & 0xff);
        value >>= 8;
    }
    return out;
}

QByteArray leftPadded(const QByteArray& value, qsizetype size)
{
    return value.size() >= size ? value : QByteArray(size - value.size(), '\0') + value;
}

QByteArray withoutTrailingWhitespace(QByteArray line)
{
    while (!line.isEmpty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
        line.chop(1);
    }
    return line;
}

QDateTime toDateTime(qint64 seconds)
{
    return QDateTime::fromSecsSinceEpoch(seconds, QTimeZone::utc());
}

QString formatDate(qint64 seconds)
{
    return toDateTime(seconds).toString(QStringLiteral("yyyy-MM-dd"));
}

// ---------------------------------------------------------------------------
// ASCII armor and packets
// ---------------------------------------------------------------------------

quint32 crc24(const QByteArray& data)
{
    quint32 crc = 0xB704CE;
    for (const char byte : data) {
        crc ^= static_cast<quint32>(static_cast<unsigned char>(byte)) << 16;
        for (int bit = 0; bit < 8; ++bit) {
            crc <<= 1;
            if ((crc & 0x1000000) != 0) {
                crc ^= 0x1864CFB;
            }
        }
    }
    return crc & 0xFFFFFF;
}

struct ArmorBlock {
    QByteArray type;
    QByteArray data;
};

// Every armored block in `text` but the "SIGNED MESSAGE" framing of a
// clearsigned text, whose signature follows as a block of its own.
QList<ArmorBlock> decodeArmor(const QByteArray& text)
{
    const QList<QByteArray> lines = text.split('\n');
    QList<ArmorBlock> blocks;
    for (qsizetype i = 0; i < lines.size(); ++i) {
        const QByteArray line = lines.at(i).trimmed();
        if (line.size() < 20 || !line.startsWith("-----BEGIN PGP ") || !line.endsWith("-----")) {
            continue;
        }
        const QByteArray type = line.mid(15, line.size() - 20);
        if (type == "SIGNED MESSAGE") {
            continue;
        }
        const QByteArray endLine = "-----END PGP " + type + "-----";

        // Armor headers ("Version: ...", "Comment: ...") end at a blank line.
        // Base64 has no colon, so a line without one is data whose producer
        // left the blank line out.
        ++i;
        while (i < lines.size()) {
            const QByteArray header = lines.at(i).trimmed();
            if (header.isEmpty()) {
                ++i;
                break;
            }
            if (!header.contains(':')) {
                break;
            }
            ++i;
        }

        QByteArray base64;
        QByteArray checksum;
        bool closed = false;
        for (; i < lines.size(); ++i) {
            const QByteArray bodyLine = lines.at(i).trimmed();
            if (bodyLine == endLine) {
                closed = true;
                break;
            }
            if (bodyLine.startsWith("-----")) {
                break;
            }
            if (bodyLine.startsWith('=')) {
                checksum = bodyLine.mid(1);
            } else {
                base64 += bodyLine;
            }
        }
        if (!closed) {
            throw MalformedData("an armored block has no matching END line");
        }

        const auto decoded = QByteArray::fromBase64Encoding(base64, QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded) {
            throw MalformedData("its armor is not valid base64");
        }
        if (!checksum.isEmpty()) {
            const auto crc = QByteArray::fromBase64Encoding(checksum, QByteArray::AbortOnBase64DecodingErrors);
            if (!crc || (*crc).size() != 3 || bigEndian(crc24(*decoded), 3) != *crc) {
                throw MalformedData("its armor checksum does not match, so it was damaged on the way");
            }
        }
        blocks.append({type, *decoded});
    }
    return blocks;
}

// The packets in `input`, binary as it is or decoded from every armored block.
QByteArray toBinary(const QByteArray& input, QList<QByteArray>* armorTypes = nullptr)
{
    QByteArray data = input;
    if (data.startsWith("\xEF\xBB\xBF")) {
        data.remove(0, 3);
    }
    // A packet header always has its top bit set; text never starts with one.
    if (!data.isEmpty() && (static_cast<unsigned char>(data.at(0)) & 0x80) != 0) {
        return data;
    }
    if (!data.contains("-----BEGIN PGP ")) {
        throw MalformedData("it is not OpenPGP data");
    }
    QByteArray binary;
    for (const ArmorBlock& block : decodeArmor(data)) {
        binary += block.data;
        if (armorTypes) {
            armorTypes->append(block.type);
        }
    }
    return binary;
}

struct Packet {
    int tag = 0;
    QByteArray body;
    // Header and body, as they appeared.
    QByteArray raw;
};

QList<Packet> readPackets(const QByteArray& data)
{
    QList<Packet> packets;
    ByteReader reader(data);
    while (!reader.atEnd()) {
        const qsizetype start = reader.position();
        const quint32 header = reader.u8();
        if ((header & 0x80) == 0) {
            throw MalformedData("it is not OpenPGP data");
        }

        int tag = 0;
        qint64 length = 0;
        if ((header & 0x40) != 0) {
            tag = static_cast<int>(header & 0x3f);
            const quint32 first = reader.u8();
            if (first < 192) {
                length = first;
            } else if (first < 224) {
                length = ((static_cast<qint64>(first) - 192) << 8) + reader.u8() + 192;
            } else if (first == 255) {
                length = reader.u32();
            } else {
                // Partial lengths are for streamed data, never keys or signatures.
                throw MalformedData("it is a streamed message rather than keys or signatures");
            }
        } else {
            tag = static_cast<int>((header >> 2) & 0x0f);
            switch (header & 0x03) {
            case 0:
                length = reader.u8();
                break;
            case 1:
                length = reader.u16();
                break;
            case 2:
                length = reader.u32();
                break;
            default:
                length = data.size() - reader.position();
                break;
            }
        }

        Packet packet;
        packet.tag = tag;
        packet.body = reader.bytes(length);
        packet.raw = data.mid(start, reader.position() - start);
        packets.append(packet);
    }
    return packets;
}

// ---------------------------------------------------------------------------
// Keys and signatures
// ---------------------------------------------------------------------------

bool isRsa(int algorithm)
{
    return algorithm == AlgorithmRsa || algorithm == AlgorithmRsaEncryptOnly || algorithm == AlgorithmRsaSignOnly;
}

bool canVerifyWith(const KeyMaterial& key)
{
    return key.version == 4 && ((isRsa(key.algorithm) && !key.rsaModulus.isEmpty()) || key.ed25519Key.size() == 32);
}

KeyMaterial parseKeyMaterial(const QByteArray& body)
{
    KeyMaterial key;
    key.body = body;
    ByteReader reader(body);
    key.version = static_cast<int>(reader.u8());
    if (key.version != 4) {
        return key;
    }
    key.createdAt = reader.u32();
    key.algorithm = static_cast<int>(reader.u8());
    if (isRsa(key.algorithm)) {
        key.rsaModulus = reader.mpi();
        key.rsaExponent = reader.mpi();
    } else if (key.algorithm == AlgorithmEddsaLegacy) {
        const QByteArray oid = reader.bytes(reader.u8());
        const QByteArray point = reader.mpi();
        // The point is prefixed with 0x40 to mark its native encoding.
        if (oid == Ed25519LegacyOid && point.size() == 33 && point.at(0) == 0x40) {
            key.ed25519Key = point.mid(1);
        }
    } else if (key.algorithm == AlgorithmEd25519) {
        key.ed25519Key = reader.bytes(32);
    }

    // A version 4 fingerprint is the SHA-1 of the key packet as a signature
    // over the key hashes it.
    QCryptographicHash sha1(QCryptographicHash::Sha1);
    sha1.addData(QByteArrayView("\x99", 1));
    sha1.addData(bigEndian(static_cast<quint32>(body.size()), 2));
    sha1.addData(body);
    key.fingerprint = sha1.result();
    key.keyId = key.fingerprint.right(8);
    return key;
}

struct Signature {
    int version = 0;
    int type = -1;
    int keyAlgorithm = 0;
    int hashAlgorithm = 0;
    // Version through the hashed subpackets: the part of the packet the
    // signature covers.
    QByteArray hashedPart;
    QByteArray left16;
    QByteArray rsaSignature;
    QByteArray ed25519Signature;

    // From the hashed subpackets, which the signature covers.
    std::optional<qint64> createdAt;
    std::optional<qint64> validFor;
    std::optional<qint64> keyValidFor;
    std::optional<quint32> keyFlags;
    bool primaryUserId = false;
    std::optional<quint32> revocationCode;
    QString revocationReason;
    bool unknownCritical = false;

    // From either area. Unhashed values only say which key to try; the
    // signature check itself is what authenticates them.
    QByteArray embeddedSignature;
    QByteArray issuerFingerprint;
    QByteArray issuerKeyId;
};

void readSubpackets(const QByteArray& area, bool hashed, Signature& signature)
{
    ByteReader reader(area);
    while (!reader.atEnd()) {
        qint64 length = reader.u8();
        if (length >= 192 && length < 255) {
            length = ((length - 192) << 8) + reader.u8() + 192;
        } else if (length == 255) {
            length = reader.u32();
        }
        if (length < 1) {
            throw MalformedData("a signature subpacket is empty");
        }
        const quint32 typeByte = reader.u8();
        const bool critical = (typeByte & 0x80) != 0;
        const quint32 type = typeByte & 0x7f;
        const QByteArray data = reader.bytes(length - 1);
        ByteReader value(data);

        switch (type) {
        case 2:
            if (hashed) {
                signature.createdAt = value.u32();
            }
            break;
        case 3:
            if (hashed) {
                signature.validFor = value.u32();
            }
            break;
        case 9:
            if (hashed) {
                signature.keyValidFor = value.u32();
            }
            break;
        case 16:
            if (data.size() == 8 && signature.issuerKeyId.isEmpty()) {
                signature.issuerKeyId = data;
            }
            break;
        case 25:
            if (hashed) {
                signature.primaryUserId = value.u8() != 0;
            }
            break;
        case 27:
            if (hashed && !data.isEmpty()) {
                signature.keyFlags = value.u8();
            }
            break;
        case 29:
            if (hashed) {
                signature.revocationCode = value.u8();
                signature.revocationReason = QString::fromUtf8(data.mid(1));
            }
            break;
        case 32:
            if (signature.embeddedSignature.isEmpty()) {
                signature.embeddedSignature = data;
            }
            break;
        case 33:
            if (data.size() == 21 && data.at(0) == 4 && signature.issuerFingerprint.isEmpty()) {
                signature.issuerFingerprint = data.mid(1);
            }
            break;
        // Understood, and nothing in them bears on what is checked here.
        case 4:
        case 5:
        case 6:
        case 7:
        case 11:
        case 12:
        case 21:
        case 22:
        case 23:
        case 24:
        case 26:
        case 28:
        case 30:
        case 31:
        case 34:
        case 35:
        case 37:
        case 38:
        case 39:
            break;
        default:
            // A signer marks a subpacket critical when a verifier that does
            // not understand it must not accept the signature (notations
            // included).
            if (critical && hashed) {
                signature.unknownCritical = true;
            }
            break;
        }
    }
}

Signature parseSignature(const QByteArray& body)
{
    Signature signature;
    ByteReader reader(body);
    signature.version = static_cast<int>(reader.u8());
    if (signature.version != 4) {
        return signature;
    }
    signature.type = static_cast<int>(reader.u8());
    signature.keyAlgorithm = static_cast<int>(reader.u8());
    signature.hashAlgorithm = static_cast<int>(reader.u8());
    const QByteArray hashedArea = reader.bytes(reader.u16());
    signature.hashedPart = body.left(reader.position());
    const QByteArray unhashedArea = reader.bytes(reader.u16());
    signature.left16 = reader.bytes(2);

    if (isRsa(signature.keyAlgorithm)) {
        signature.rsaSignature = reader.mpi();
    } else if (signature.keyAlgorithm == AlgorithmEddsaLegacy) {
        // R and S in their native encodings, stored as integers, so leading
        // zero bytes were dropped.
        const QByteArray r = reader.mpi();
        const QByteArray s = reader.mpi();
        if (r.size() <= 32 && s.size() <= 32) {
            signature.ed25519Signature = leftPadded(r, 32) + leftPadded(s, 32);
        }
    } else if (signature.keyAlgorithm == AlgorithmEd25519) {
        signature.ed25519Signature = reader.bytes(64);
    }

    readSubpackets(hashedArea, true, signature);
    readSubpackets(unhashedArea, false, signature);
    return signature;
}

std::optional<QCryptographicHash::Algorithm> qtHashAlgorithm(int id)
{
    switch (id) {
    case HashSha1:
        return QCryptographicHash::Sha1;
    case 8:
        return QCryptographicHash::Sha256;
    case 9:
        return QCryptographicHash::Sha384;
    case 10:
        return QCryptographicHash::Sha512;
    case 11:
        return QCryptographicHash::Sha224;
    default:
        return std::nullopt;
    }
}

std::optional<crypto::DigestAlgorithm> digestAlgorithm(int id)
{
    switch (id) {
    case HashSha1:
        return crypto::DigestAlgorithm::Sha1;
    case 8:
        return crypto::DigestAlgorithm::Sha256;
    case 9:
        return crypto::DigestAlgorithm::Sha384;
    case 10:
        return crypto::DigestAlgorithm::Sha512;
    case 11:
        return crypto::DigestAlgorithm::Sha224;
    default:
        return std::nullopt;
    }
}

QString hashAlgorithmName(int id)
{
    switch (id) {
    case 1:
        return QStringLiteral("MD5");
    case HashSha1:
        return QStringLiteral("SHA-1");
    case 3:
        return QStringLiteral("RIPEMD-160");
    case 8:
        return QStringLiteral("SHA-256");
    case 9:
        return QStringLiteral("SHA-384");
    case 10:
        return QStringLiteral("SHA-512");
    case 11:
        return QStringLiteral("SHA-224");
    case 12:
        return QStringLiteral("SHA3-256");
    case 14:
        return QStringLiteral("SHA3-512");
    default:
        return QStringLiteral("hash algorithm %1").arg(id);
    }
}

// What a version 4 signature hashes after the data it signs: its own hashed
// part, then 0x04 0xff and that part's length.
QByteArray signatureTrailer(const Signature& signature)
{
    return signature.hashedPart + QByteArrayLiteral("\x04\xff") +
           bigEndian(static_cast<quint32>(signature.hashedPart.size()), 4);
}

// The digest a signature over `content` is made from. Empty for a hash
// algorithm this app does not implement.
QByteArray signatureDigest(const Signature& signature, const QByteArray& content)
{
    const auto qtAlgorithm = qtHashAlgorithm(signature.hashAlgorithm);
    if (!qtAlgorithm) {
        return {};
    }
    QCryptographicHash hash(*qtAlgorithm);
    hash.addData(content);
    hash.addData(signatureTrailer(signature));
    return hash.result();
}

// Whether `signature` is a valid signature by `key`, given the digest it was
// made from (the signed data followed by the signature's trailer).
bool digestMatches(const Signature& signature, const KeyMaterial& key, const QByteArray& digest)
{
    const auto digestId = digestAlgorithm(signature.hashAlgorithm);
    if (!digestId || digest.isEmpty() || digest.left(2) != signature.left16) {
        return false;
    }

    if (isRsa(key.algorithm) && isRsa(signature.keyAlgorithm) && !key.rsaModulus.isEmpty()) {
        return crypto::verifyRsaPkcs1(key.rsaModulus, key.rsaExponent, signature.rsaSignature, *digestId, digest);
    }
    if (key.ed25519Key.size() == 32 && signature.keyAlgorithm == key.algorithm &&
        signature.ed25519Signature.size() == 64) {
        // OpenPGP's Ed25519 signs the digest, not the data.
        return crypto::verifyEd25519(key.ed25519Key, signature.ed25519Signature, digest);
    }
    return false;
}

// Whether `signature` is a valid signature by `key` over `content`, the data
// it signs.
bool signatureMatches(const Signature& signature, const KeyMaterial& key, const QByteArray& content)
{
    return digestMatches(signature, key, signatureDigest(signature, content));
}

bool mayBeIssuedBy(const Signature& signature, const KeyMaterial& key)
{
    if (!signature.issuerFingerprint.isEmpty()) {
        return signature.issuerFingerprint == key.fingerprint;
    }
    if (!signature.issuerKeyId.isEmpty()) {
        return signature.issuerKeyId == key.keyId;
    }
    return true;
}

QByteArray keyHashPrefix(const KeyMaterial& key)
{
    return QByteArray("\x99", 1) + bigEndian(static_cast<quint32>(key.body.size()), 2) + key.body;
}

QByteArray userIdHashPrefix(const QByteArray& userId)
{
    return QByteArray("\xb4", 1) + bigEndian(static_cast<quint32>(userId.size()), 4) + userId;
}

// A signature `signer` made over one of its own components (a user ID, a
// subkey, itself). SHA-1 is still accepted here, as GnuPG and Sequoia accept
// it, because older distribution keys were certified with it and a collision
// gains an attacker nothing on a key's own self-signature.
bool selfSignatureHolds(
    const Signature& signature, const KeyMaterial& signer, const QByteArray& content, qint64 notBefore)
{
    return signature.version == 4 && signature.createdAt.has_value() && !signature.unknownCritical &&
           *signature.createdAt >= notBefore && mayBeIssuedBy(signature, signer) &&
           signatureMatches(signature, signer, content);
}

void applyRevocation(KeyMaterial& key, const Signature& revocation)
{
    // Reasons 1 (superseded) and 3 (retired) leave signatures made before the
    // revocation standing. No reason, or 2 (compromised), withdraws them all.
    const bool soft =
        revocation.revocationCode.has_value() && (*revocation.revocationCode == 1 || *revocation.revocationCode == 3);
    const qint64 at = *revocation.createdAt;
    if (!key.revokedAt.has_value() || (key.softRevocation && !soft) ||
        (key.softRevocation == soft && at < *key.revokedAt)) {
        key.revokedAt = at;
        key.softRevocation = soft;
        key.revocationReason = revocation.revocationReason;
    }
}

// The embedded signature by which a signing subkey certifies the key it belongs
// to. Without it anyone could bind someone else's signing subkey to their own
// key and claim its signatures, so GnuPG insists on it, and so does this.
bool backSignatureHolds(const Signature& binding, const KeyMaterial& subkey, const QByteArray& content)
{
    if (binding.embeddedSignature.isEmpty()) {
        return false;
    }
    try {
        const Signature back = parseSignature(binding.embeddedSignature);
        return back.type == SignaturePrimaryKeyBinding && selfSignatureHolds(back, subkey, content, subkey.createdAt);
    } catch (const MalformedData&) {
        return false;
    }
}

std::optional<PublicKey> evaluateKey(const QList<Packet>& block, QStringList& problems)
{
    PublicKey key;
    key.primary = parseKeyMaterial(block.first().body);
    if (key.primary.version != 4) {
        problems.append(
            QStringLiteral("The file holds a version %1 key, which this app cannot read.").arg(key.primary.version));
        return std::nullopt;
    }
    if (!canVerifyWith(key.primary)) {
        problems.append(QStringLiteral("The key %1 is a %2 key, which this app cannot check signatures from.")
                            .arg(formatFingerprint(key.primary.fingerprint), keyAlgorithmName(key.primary)));
        return std::nullopt;
    }

    struct Component {
        int tag = 0;
        QByteArray body;
        QList<Signature> signatures;
    };
    QList<Signature> directSignatures;
    QList<Component> components;
    for (qsizetype i = 1; i < block.size(); ++i) {
        const Packet& packet = block.at(i);
        if (packet.tag == TagSignature) {
            try {
                const Signature signature = parseSignature(packet.body);
                if (components.isEmpty()) {
                    directSignatures.append(signature);
                } else {
                    components.last().signatures.append(signature);
                }
            } catch (const MalformedData&) {
                // Someone else's unreadable certification is no reason to
                // reject the key; an unreadable self-signature simply does not
                // count.
            }
        } else if (packet.tag == TagUserId || packet.tag == TagUserAttribute || packet.tag == TagPublicSubkey) {
            components.append({packet.tag, packet.body, {}});
        }
    }

    const QByteArray primaryPrefix = keyHashPrefix(key.primary);
    std::optional<Signature> latestSelfSignature;
    const auto considerSelfSignature = [&latestSelfSignature](const Signature& signature) {
        if (!latestSelfSignature || *signature.createdAt > *latestSelfSignature->createdAt) {
            latestSelfSignature = signature;
        }
    };

    for (const Signature& signature : directSignatures) {
        if (!selfSignatureHolds(signature, key.primary, primaryPrefix, key.primary.createdAt)) {
            continue;
        }
        if (signature.type == SignatureDirectKey) {
            considerSelfSignature(signature);
        } else if (signature.type == SignatureKeyRevocation) {
            applyRevocation(key.primary, signature);
        }
    }

    QStringList primaryUserIds;
    QStringList otherUserIds;
    for (const Component& component : components) {
        if (component.tag != TagUserId) {
            continue;
        }
        const QByteArray content = primaryPrefix + userIdHashPrefix(component.body);
        std::optional<Signature> certification;
        std::optional<qint64> revokedAt;
        for (const Signature& signature : component.signatures) {
            const bool isCertification =
                signature.type >= SignatureCertificationFirst && signature.type <= SignatureCertificationLast;
            if (!isCertification && signature.type != SignatureCertificationRevocation) {
                continue;
            }
            if (!selfSignatureHolds(signature, key.primary, content, key.primary.createdAt)) {
                continue;
            }
            if (isCertification) {
                if (!certification || *signature.createdAt > *certification->createdAt) {
                    certification = signature;
                }
            } else if (!revokedAt || *signature.createdAt > *revokedAt) {
                revokedAt = *signature.createdAt;
            }
        }
        if (!certification || (revokedAt && *revokedAt >= *certification->createdAt)) {
            continue;
        }
        considerSelfSignature(*certification);
        (certification->primaryUserId ? primaryUserIds : otherUserIds).append(QString::fromUtf8(component.body));
    }
    key.userIds = primaryUserIds + otherUserIds;

    if (!latestSelfSignature) {
        problems.append(QStringLiteral("The key %1 carries no valid signature by its own owner, so it is not a "
                                       "usable key.")
                            .arg(formatFingerprint(key.primary.fingerprint)));
        return std::nullopt;
    }
    key.primary.canSign = !latestSelfSignature->keyFlags || (*latestSelfSignature->keyFlags & KeyFlagSign) != 0;
    if (latestSelfSignature->keyValidFor.value_or(0) > 0) {
        key.primary.expiresAt = key.primary.createdAt + *latestSelfSignature->keyValidFor;
    }

    for (const Component& component : components) {
        if (component.tag != TagPublicSubkey) {
            continue;
        }
        KeyMaterial subkey;
        try {
            subkey = parseKeyMaterial(component.body);
        } catch (const MalformedData&) {
            continue;
        }
        if (subkey.version != 4) {
            continue;
        }

        const QByteArray content = primaryPrefix + keyHashPrefix(subkey);
        std::optional<Signature> binding;
        for (const Signature& signature : component.signatures) {
            if (signature.type != SignatureSubkeyBinding && signature.type != SignatureSubkeyRevocation) {
                continue;
            }
            if (!selfSignatureHolds(signature, key.primary, content, subkey.createdAt)) {
                continue;
            }
            if (signature.type == SignatureSubkeyRevocation) {
                applyRevocation(subkey, signature);
            } else if (!binding || *signature.createdAt > *binding->createdAt) {
                binding = signature;
            }
        }
        if (!binding) {
            continue;
        }

        const bool flaggedForSigning = !binding->keyFlags || (*binding->keyFlags & KeyFlagSign) != 0;
        subkey.canSign = flaggedForSigning && canVerifyWith(subkey) && backSignatureHolds(*binding, subkey, content);
        if (binding->keyValidFor.value_or(0) > 0) {
            subkey.expiresAt = subkey.createdAt + *binding->keyValidFor;
        }
        key.subkeys.append(subkey);
    }

    for (const Packet& packet : block) {
        if (packet.tag != TagTrust) {
            key.packets += packet.raw;
        }
    }
    return key;
}

// ---------------------------------------------------------------------------
// Signatures over documents
// ---------------------------------------------------------------------------

SignatureVerdict malformedVerdict(const QString& reason)
{
    SignatureVerdict verdict;
    verdict.status = SignatureStatus::Malformed;
    verdict.message = QStringLiteral("The signature could not be read: %1.").arg(reason);
    return verdict;
}

QString issuerLabel(const Signature& signature)
{
    if (!signature.issuerFingerprint.isEmpty()) {
        return formatFingerprint(signature.issuerFingerprint);
    }
    if (!signature.issuerKeyId.isEmpty()) {
        return QStringLiteral("key ID %1").arg(formatFingerprint(signature.issuerKeyId));
    }
    return {};
}

// The digest a document signature was made from, or nullopt while the file it
// signs has yet to be read.
using DigestSource = std::function<std::optional<QByteArray>(const Signature&)>;

struct Evaluation {
    SignatureVerdict verdict;
    // Only reading the file can settle it: a trusted key may have made it.
    // `verdict.signer` is that key.
    bool pending = false;
};

Evaluation evaluateDocumentSignature(
    const Signature& signature, const DigestSource& digestFor, const QList<PublicKey>& keys, qint64 now)
{
    Evaluation evaluation;
    SignatureVerdict& verdict = evaluation.verdict;
    verdict.issuer = issuerLabel(signature);
    const auto conclude = [&evaluation](SignatureStatus status, const QString& message) {
        evaluation.verdict.status = status;
        evaluation.verdict.message = message;
        if (evaluation.verdict.signer) {
            evaluation.verdict.signerFingerprint = evaluation.verdict.signer->fingerprint();
        }
        return evaluation;
    };

    if (signature.version != 4) {
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral("This is a version %1 signature, which this app cannot check.").arg(signature.version));
    }
    if (signature.type != SignatureBinary && signature.type != SignatureText) {
        return conclude(SignatureStatus::Malformed, QStringLiteral("This is not a signature over a file."));
    }
    if (!signature.createdAt) {
        return conclude(SignatureStatus::Malformed, QStringLiteral("The signature does not say when it was made."));
    }
    const qint64 created = *signature.createdAt;
    verdict.signedAt = toDateTime(created);

    struct Candidate {
        const PublicKey* key = nullptr;
        const KeyMaterial* material = nullptr;
    };
    QList<Candidate> candidates;
    for (const PublicKey& key : keys) {
        if (mayBeIssuedBy(signature, key.primary)) {
            candidates.append({&key, &key.primary});
        }
        for (const KeyMaterial& subkey : key.subkeys) {
            if (mayBeIssuedBy(signature, subkey)) {
                candidates.append({&key, &subkey});
            }
        }
    }
    const bool namesIssuer = !verdict.issuer.isEmpty();
    if (candidates.isEmpty()) {
        return conclude(
            SignatureStatus::UnknownKey,
            namesIssuer ? QStringLiteral("Signed by a key you have not added: %1.").arg(verdict.issuer)
                        : QStringLiteral("The signature does not say which key made it."));
    }

    if (signature.unknownCritical) {
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral("The signature relies on a feature this app does not understand, so it cannot be checked."));
    }
    if (signature.hashAlgorithm == HashSha1) {
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral(
                "The signature uses SHA-1, which is no longer safe for signatures, so it cannot be relied on."));
    }
    if (!digestAlgorithm(signature.hashAlgorithm)) {
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral("The signature uses %1, which this app cannot check.")
                .arg(hashAlgorithmName(signature.hashAlgorithm)));
    }

    const std::optional<QByteArray> digest = digestFor(signature);
    if (!digest) {
        evaluation.pending = true;
        verdict.signer = *candidates.first().key;
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral("Signed by %1, a key you trust. The signature is checked when the file is read.")
                .arg(verdict.signer->displayName()));
    }

    const Candidate* verifiedBy = nullptr;
    const Candidate* uncheckable = nullptr;
    for (const Candidate& candidate : candidates) {
        if (!canVerifyWith(*candidate.material)) {
            uncheckable = &candidate;
            continue;
        }
        if (digestMatches(signature, *candidate.material, *digest)) {
            verifiedBy = &candidate;
            break;
        }
    }

    if (!verifiedBy) {
        if (!namesIssuer) {
            return conclude(
                SignatureStatus::UnknownKey,
                QStringLiteral(
                    "The signature does not say which key made it, and none of the keys you trust verifies it."));
        }
        if (uncheckable && candidates.size() == 1) {
            return conclude(
                SignatureStatus::Unsupported,
                QStringLiteral("Signed with a %1 key, which this app cannot check.")
                    .arg(keyAlgorithmName(*uncheckable->material)));
        }
        verdict.signer = *candidates.first().key;
        return conclude(
            SignatureStatus::Invalid,
            QStringLiteral("The signature from %1 does not match: the file was changed after it was signed, or the "
                           "signature belongs to another file.")
                .arg(verdict.signer->displayName()));
    }

    const PublicKey& key = *verifiedBy->key;
    const KeyMaterial& material = *verifiedBy->material;
    verdict.signer = key;
    const QString name = key.displayName();

    if (isRsa(material.algorithm) && crypto::rsaModulusBits(material.rsaModulus) < MinimumRsaBits) {
        return conclude(
            SignatureStatus::Unsupported,
            QStringLiteral("Signed with a %1-bit RSA key, which is too weak to rely on.")
                .arg(crypto::rsaModulusBits(material.rsaModulus)));
    }
    if (!material.canSign) {
        return conclude(
            SignatureStatus::Invalid,
            QStringLiteral("Signed by a key of %1 that is not certified for signing, so it cannot be trusted.")
                .arg(name));
    }
    if (created < material.createdAt) {
        return conclude(
            SignatureStatus::Invalid, QStringLiteral("The signature claims a date before %1's key existed.").arg(name));
    }
    for (const KeyMaterial* holder : {&key.primary, &material}) {
        if (holder->revokedAt && (!holder->softRevocation || created >= *holder->revokedAt)) {
            const QString reason = holder->revocationReason.trimmed().isEmpty()
                                       ? QString{}
                                       : QStringLiteral(" (\"%1\")").arg(holder->revocationReason.trimmed());
            return conclude(
                SignatureStatus::Invalid,
                QStringLiteral("Signed by %1, whose key was revoked on %2%3.")
                    .arg(name, formatDate(*holder->revokedAt), reason));
        }
        if (holder->expiresAt && created > *holder->expiresAt) {
            return conclude(
                SignatureStatus::Invalid,
                QStringLiteral("Signed after %1's key expired on %2.").arg(name, formatDate(*holder->expiresAt)));
        }
    }
    if (signature.validFor.value_or(0) > 0 && now > created + *signature.validFor) {
        return conclude(
            SignatureStatus::Invalid,
            QStringLiteral("The signature from %1 expired on %2.")
                .arg(name, formatDate(created + *signature.validFor)));
    }

    return conclude(
        SignatureStatus::Valid, QStringLiteral("Good signature from %1, made on %2.").arg(name, formatDate(created)));
}

int evaluationRank(const Evaluation& evaluation)
{
    if (evaluation.pending) {
        // Behind a verdict that is already good or bad, ahead of the rest.
        return 2;
    }
    switch (evaluation.verdict.status) {
    case SignatureStatus::Invalid:
        return 0;
    case SignatureStatus::Valid:
        return 1;
    case SignatureStatus::UnknownKey:
        return 3;
    case SignatureStatus::Unsupported:
        return 4;
    case SignatureStatus::Malformed:
        return 5;
    }
    return 6;
}

QList<Signature> readSignatures(const QByteArray& data)
{
    QList<Signature> signatures;
    for (const Packet& packet : readPackets(toBinary(data))) {
        if (packet.tag == TagSignature) {
            signatures.append(parseSignature(packet.body));
        } else if (packet.tag != TagMarker) {
            throw MalformedData("it holds more than signatures");
        }
    }
    if (signatures.isEmpty()) {
        throw MalformedData("it holds no signature");
    }
    return signatures;
}

Evaluation evaluateAll(
    const QList<Signature>& signatures,
    const DigestSource& digestFor,
    const QList<PublicKey>& keys,
    const QDateTime& now)
{
    std::optional<Evaluation> best;
    for (const Signature& signature : signatures) {
        Evaluation evaluation = evaluateDocumentSignature(signature, digestFor, keys, now.toSecsSinceEpoch());
        if (!best || evaluationRank(evaluation) < evaluationRank(*best)) {
            best = evaluation;
        }
    }
    return *best;
}

// Digests of data held in memory, as binary or canonical text.
DigestSource inMemoryDigests(const QByteArray& binaryContent, const QByteArray& textContent)
{
    return [&binaryContent, &textContent](const Signature& signature) -> std::optional<QByteArray> {
        return signatureDigest(signature, signature.type == SignatureText ? textContent : binaryContent);
    };
}

// A signature over a file read in one pass can only be checked if it treats
// the file as binary: a text signature hashes it with its line endings changed.
std::optional<DigestRequest> streamedRequest(const Signature& signature)
{
    const auto algorithm = qtHashAlgorithm(signature.hashAlgorithm);
    if (signature.version != 4 || signature.type != SignatureBinary || !algorithm ||
        signature.hashAlgorithm == HashSha1) {
        return std::nullopt;
    }
    return DigestRequest{*algorithm, signatureTrailer(signature)};
}

// Text signatures cannot be checked over a streamed file; they are reported
// as such rather than as unknown or pending.
std::optional<Evaluation> unstreamable(const Signature& signature)
{
    if (signature.version == 4 && signature.type == SignatureText) {
        Evaluation evaluation;
        evaluation.verdict.issuer = issuerLabel(signature);
        evaluation.verdict.status = SignatureStatus::Unsupported;
        evaluation.verdict.message = QStringLiteral(
            "This is a signature made for text files, which changes line endings before hashing, so it cannot be "
            "checked over a disk image.");
        return evaluation;
    }
    return std::nullopt;
}

Evaluation evaluateStreamed(
    const QList<Signature>& signatures,
    const QList<DigestRequest>& requests,
    const QList<QByteArray>& digests,
    const QList<PublicKey>& keys,
    const QDateTime& now)
{
    const DigestSource digestFor = [&requests, &digests](const Signature& signature) -> std::optional<QByteArray> {
        // Signatures that are never hashed for (an unsupported hash, SHA-1,
        // another version) are settled before their digest is asked for.
        const auto request = streamedRequest(signature);
        if (!request) {
            return std::nullopt;
        }
        const qsizetype index = requests.indexOf(*request);
        if (index < 0 || index >= digests.size()) {
            return std::nullopt;
        }
        return digests.at(index);
    };

    std::optional<Evaluation> best;
    for (const Signature& signature : signatures) {
        Evaluation evaluation = unstreamable(signature).value_or(
            evaluateDocumentSignature(signature, digestFor, keys, now.toSecsSinceEpoch()));
        if (!best || evaluationRank(evaluation) < evaluationRank(*best)) {
            best = evaluation;
        }
    }
    return *best;
}

// Line endings as CR LF, which a text signature (as opposed to a binary one)
// is computed over.
QByteArray withCrLfLineEndings(const QByteArray& data)
{
    QByteArray out;
    out.reserve(data.size() + data.count('\n'));
    for (qsizetype i = 0; i < data.size(); ++i) {
        const char byte = data.at(i);
        if (byte == '\n' && (i == 0 || data.at(i - 1) != '\r')) {
            out.append('\r');
        }
        out.append(byte);
    }
    return out;
}

struct ClearsignedParts {
    ClearsignedText text;
    // What the signature covers: each line without trailing whitespace, CR LF
    // between lines, and none after the last.
    QByteArray canonical;
};

std::optional<ClearsignedParts> splitClearsigned(const QByteArray& document)
{
    const QList<QByteArray> lines = document.split('\n');
    qsizetype i = 0;
    while (i < lines.size() && lines.at(i).trimmed() != "-----BEGIN PGP SIGNED MESSAGE-----") {
        ++i;
    }
    if (i == lines.size()) {
        return std::nullopt;
    }

    // Only "Hash:" headers belong here. Anything else is how text was once
    // smuggled in to look signed when it was not.
    for (++i; i < lines.size(); ++i) {
        const QByteArray header = withoutTrailingWhitespace(lines.at(i));
        if (header.isEmpty()) {
            break;
        }
        if (!header.startsWith("Hash:")) {
            return std::nullopt;
        }
    }
    if (i == lines.size()) {
        return std::nullopt;
    }

    const qsizetype bodyStart = i + 1;
    qsizetype bodyEnd = bodyStart;
    while (bodyEnd < lines.size() && withoutTrailingWhitespace(lines.at(bodyEnd)) != "-----BEGIN PGP SIGNATURE-----") {
        ++bodyEnd;
    }
    qsizetype signatureEnd = bodyEnd;
    while (signatureEnd < lines.size() && lines.at(signatureEnd).trimmed() != "-----END PGP SIGNATURE-----") {
        ++signatureEnd;
    }
    if (signatureEnd >= lines.size()) {
        return std::nullopt;
    }

    ClearsignedParts parts;
    QList<QByteArray> textLines;
    QList<QByteArray> canonicalLines;
    for (qsizetype line = bodyStart; line < bodyEnd; ++line) {
        QByteArray text = lines.at(line);
        if (text.endsWith('\r')) {
            text.chop(1);
        }
        if (text.startsWith("- ")) {
            text.remove(0, 2);
        }
        canonicalLines.append(withoutTrailingWhitespace(text));
        textLines.append(text);
    }
    parts.text.text = textLines.join('\n');
    parts.text.firstLine = static_cast<int>(bodyStart + 1);
    parts.canonical = canonicalLines.join("\r\n");

    try {
        const QList<ArmorBlock> blocks = decodeArmor(lines.mid(bodyEnd, signatureEnd - bodyEnd + 1).join('\n'));
        if (blocks.size() != 1 || blocks.first().type != "SIGNATURE") {
            return std::nullopt;
        }
        parts.text.signature = blocks.first().data;
    } catch (const MalformedData&) {
        return std::nullopt;
    }
    return parts;
}

} // namespace

QString PublicKey::fingerprint() const
{
    return QString::fromLatin1(primary.fingerprint.toHex().toUpper());
}

QString PublicKey::displayName() const
{
    return userIds.isEmpty() ? formatFingerprint(primary.fingerprint) : userIds.first();
}

Contents identify(const QByteArray& data)
{
    if (looksClearsigned(data)) {
        return Contents::ClearsignedText;
    }
    try {
        QList<QByteArray> armorTypes;
        const QList<Packet> packets = readPackets(toBinary(data, &armorTypes));
        if (armorTypes.contains("PRIVATE KEY BLOCK")) {
            return Contents::PrivateKey;
        }
        for (const Packet& packet : packets) {
            switch (packet.tag) {
            case TagMarker:
                continue;
            case TagSignature:
                return Contents::Signatures;
            case TagPublicKey:
                return Contents::PublicKeys;
            case TagSecretKey:
                return Contents::PrivateKey;
            default:
                return Contents::Other;
            }
        }
    } catch (const MalformedData&) {
    }
    return Contents::Other;
}

QList<PublicKey> readPublicKeys(const QByteArray& data)
{
    QList<Packet> packets;
    try {
        packets = readPackets(toBinary(data));
    } catch (const MalformedData& error) {
        throw std::runtime_error(QStringLiteral("The file is not a usable OpenPGP public key: %1.")
                                     .arg(QString::fromUtf8(error.what()))
                                     .toStdString());
    }

    QList<PublicKey> keys;
    QStringList problems;
    bool sawPrivateKey = false;
    for (qsizetype i = 0; i < packets.size();) {
        const int tag = packets.at(i).tag;
        qsizetype end = i + 1;
        while (end < packets.size() && packets.at(end).tag != TagPublicKey && packets.at(end).tag != TagSecretKey) {
            ++end;
        }
        if (tag == TagSecretKey) {
            sawPrivateKey = true;
        } else if (tag == TagPublicKey) {
            try {
                if (auto key = evaluateKey(packets.mid(i, end - i), problems)) {
                    keys.append(*key);
                }
            } catch (const MalformedData& error) {
                problems.append(QStringLiteral("A key in the file could not be read: %1.").arg(error.what()));
            }
        }
        i = end;
    }

    if (keys.isEmpty()) {
        if (sawPrivateKey) {
            throw std::runtime_error(
                "The file holds a private key. Choose the publisher's public key instead; a private key should "
                "never leave its owner.");
        }
        throw std::runtime_error(
            problems.isEmpty() ? std::string("The file holds no OpenPGP public key.") : problems.first().toStdString());
    }
    return keys;
}

QString formatFingerprint(const QString& hex)
{
    const QString upper = hex.toUpper();
    QStringList groups;
    for (qsizetype i = 0; i < upper.size(); i += 4) {
        groups.append(upper.mid(i, 4));
    }
    // GnuPG's two halves, for a 40-character version 4 fingerprint.
    if (groups.size() == 10) {
        return groups.mid(0, 5).join(QLatin1Char(' ')) + QStringLiteral("  ") + groups.mid(5).join(QLatin1Char(' '));
    }
    return groups.join(QLatin1Char(' '));
}

QString formatFingerprint(const QByteArray& fingerprint)
{
    return formatFingerprint(QString::fromLatin1(fingerprint.toHex()));
}

QString keyAlgorithmName(const KeyMaterial& key)
{
    switch (key.algorithm) {
    case AlgorithmRsa:
    case AlgorithmRsaEncryptOnly:
    case AlgorithmRsaSignOnly:
        return QStringLiteral("RSA %1").arg(crypto::rsaModulusBits(key.rsaModulus));
    case 16:
        return QStringLiteral("Elgamal");
    case 17:
        return QStringLiteral("DSA");
    case 18:
        return QStringLiteral("ECDH");
    case 19:
        return QStringLiteral("ECDSA");
    case AlgorithmEddsaLegacy:
        return key.ed25519Key.isEmpty() ? QStringLiteral("EdDSA") : QStringLiteral("Ed25519");
    case 25:
        return QStringLiteral("X25519");
    case 26:
        return QStringLiteral("X448");
    case AlgorithmEd25519:
        return QStringLiteral("Ed25519");
    case 28:
        return QStringLiteral("Ed448");
    default:
        return QStringLiteral("algorithm %1").arg(key.algorithm);
    }
}

SignatureVerdict
verifyDetached(const QByteArray& data, const QByteArray& signature, const QList<PublicKey>& keys, const QDateTime& now)
{
    QList<Signature> signatures;
    try {
        signatures = readSignatures(signature);
    } catch (const MalformedData& error) {
        return malformedVerdict(QString::fromUtf8(error.what()));
    }
    const QByteArray text = withCrLfLineEndings(data);
    return evaluateAll(signatures, inMemoryDigests(data, text), keys, now).verdict;
}

QList<DigestRequest> digestRequests(const QByteArray& signature)
{
    QList<DigestRequest> requests;
    try {
        for (const Signature& parsed : readSignatures(signature)) {
            const auto request = streamedRequest(parsed);
            if (request && !requests.contains(*request)) {
                requests.append(*request);
            }
        }
    } catch (const MalformedData&) {
    }
    return requests;
}

DetachedPreview previewDetached(const QByteArray& signature, const QList<PublicKey>& keys, const QDateTime& now)
{
    DetachedPreview preview;
    QList<Signature> signatures;
    try {
        signatures = readSignatures(signature);
    } catch (const MalformedData& error) {
        preview.settled = malformedVerdict(QString::fromUtf8(error.what()));
        return preview;
    }
    const Evaluation evaluation = evaluateStreamed(signatures, digestRequests(signature), {}, keys, now);
    preview.issuer = evaluation.verdict.issuer;
    if (evaluation.pending) {
        preview.expectedSigner = evaluation.verdict.signer;
    } else {
        preview.settled = evaluation.verdict;
    }
    return preview;
}

SignatureVerdict verifyDetachedDigests(
    const QByteArray& signature, const QList<QByteArray>& digests, const QList<PublicKey>& keys, const QDateTime& now)
{
    QList<Signature> signatures;
    try {
        signatures = readSignatures(signature);
    } catch (const MalformedData& error) {
        return malformedVerdict(QString::fromUtf8(error.what()));
    }
    const Evaluation evaluation = evaluateStreamed(signatures, digestRequests(signature), digests, keys, now);
    if (evaluation.pending) {
        SignatureVerdict verdict = evaluation.verdict;
        verdict.status = SignatureStatus::Unsupported;
        verdict.message = QStringLiteral("The file was not hashed the way its signature needs, so it was not checked.");
        return verdict;
    }
    return evaluation.verdict;
}

bool looksClearsigned(const QByteArray& document)
{
    return document.contains("-----BEGIN PGP SIGNED MESSAGE-----");
}

std::optional<ClearsignedText> parseClearsigned(const QByteArray& document)
{
    if (auto parts = splitClearsigned(document)) {
        return parts->text;
    }
    return std::nullopt;
}

SignatureVerdict verifyClearsigned(const QByteArray& document, const QList<PublicKey>& keys, const QDateTime& now)
{
    const auto parts = splitClearsigned(document);
    if (!parts) {
        return malformedVerdict(QStringLiteral("its clearsigned framing is broken"));
    }
    QList<Signature> signatures;
    try {
        signatures = readSignatures(parts->text.signature);
    } catch (const MalformedData& error) {
        return malformedVerdict(QString::fromUtf8(error.what()));
    }
    // Clearsigned text is always signed in its canonical text form.
    return evaluateAll(signatures, inMemoryDigests(parts->canonical, parts->canonical), keys, now).verdict;
}

} // namespace iso::pgp
