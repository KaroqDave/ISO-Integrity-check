#include "core/builtin_keys.h"
#include "core/checksum.h"
#include "core/data_directory.h"
#include "core/discovery.h"
#include "core/openpgp.h"
#include "core/public_key_crypto.h"
#include "core/signatures.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSet>
#include <QTemporaryDir>
#include <QTimeZone>
#include <QtTest>

#ifndef ISO_TEST_DATA_DIR
#error "ISO_TEST_DATA_DIR must point at tests/data"
#endif

using namespace iso;

namespace {

// After every fixture signature and revocation, so expiry checks are stable.
const QDateTime Now(QDate(2026, 1, 1), QTime(0, 0), QTimeZone::utc());
// The content the fixtures' SHA256SUMS and CHECKSUM list for example.iso.
const QByteArray ExampleIsoContent = "ISO Integrity Check test image\n";
// Ubuntu's built-in release key, which signed the real SHA256SUMS in
// tests/data/builtin-keys.
const QString UbuntuFingerprint = QStringLiteral("843938DF228D22F7B3742BC0D94AA3F0EFE21092");

QString fixturePath(const QString& name)
{
    return QStringLiteral(ISO_TEST_DATA_DIR "/openpgp/") + name;
}

QByteArray fixture(const QString& name)
{
    QFile file(fixturePath(name));
    if (!file.open(QIODevice::ReadOnly)) {
        qFatal("Missing fixture %s", qPrintable(name));
    }
    return file.readAll();
}

QList<pgp::PublicKey> keysFrom(const QStringList& names)
{
    QList<pgp::PublicKey> keys;
    for (const QString& name : names) {
        keys += pgp::readPublicKeys(fixture(name));
    }
    return keys;
}

QString fingerprintOf(const QString& name)
{
    for (const QByteArray& line : fixture(QStringLiteral("fingerprints.txt")).split('\n')) {
        const QList<QByteArray> parts = line.split(' ');
        if (parts.size() == 2 && QString::fromLatin1(parts.at(0)) == name) {
            return QString::fromLatin1(parts.at(1));
        }
    }
    qFatal("No fingerprint for %s", qPrintable(name));
    return {};
}

pgp::SignatureVerdict verifySums(const QString& signature, const QStringList& keyFiles)
{
    return pgp::verifyDetached(fixture(QStringLiteral("SHA256SUMS")), fixture(signature), keysFrom(keyFiles), Now);
}

bool writeFile(const QString& path, const QByteArray& data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}

} // namespace

class SignatureTests : public QObject {
    Q_OBJECT

  private slots:
    void ed25519MatchesRfc8032Vectors();
    void ed25519RejectsMalleatedSignature();
    void readsArmoredAndBinaryKeys();
    void rsaDetachedSignatureVerifies();
    void ed25519SubkeySignatureVerifies();
    void rsaSigningSubkeySignatureVerifies();
    void textSignatureCoversEitherLineEnding();
    void alteredFileIsInvalid();
    void unknownKeyIsNamed();
    void trustedSignatureAmongSeveralCounts();
    void sha1SignatureIsNotRelied();
    void weakRsaKeyIsNotRelied();
    void dsaKeyIsRefused();
    void privateKeyIsRefused();
    void tamperedUserIdInvalidatesKey();
    void compromisedKeyWithdrawsSignatures();
    void supersededKeyKeepsEarlierSignatures();
    void expiredKeyKeepsEarlierSignatures();
    void clearsignedListingVerifies();
    void clearsignedEditIsInvalid();
    void clearsignedListingReadsOnlySignedLines();
    void clearsignedExtraHeaderIsMalformed();
    void damagedArmorIsMalformed();
    void identifiesFileContents();
    void formatsFingerprints();
    void trustedKeyStoreKeepsKeys();
    void builtInKeysAreTheListedOnes();
    void builtInKeyVerifiesARealRelease();
    void builtInKeysCanBeSwitchedOff();
    void dataFolderIsNextToTheProgram();
    void listingSignatureIsFoundNextToChecksumFile();
    void signifySignatureIsReportedUnsupported();
    void discoveryFindsSignedListingForIso();
    void discoveryIgnoresListingsWithoutTheIso();
    void discoveryFindsListingsForAnyDiskImage();
    void discoverySkipsListingsWithOnlyUnsupportedEntriesForTheIso();
};

void SignatureTests::ed25519MatchesRfc8032Vectors()
{
    // RFC 8032, section 7.1, tests 1 to 3.
    const QByteArray key1 = QByteArray::fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const QByteArray sig1 = QByteArray::fromHex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595b"
        "be24655141438e7a100b");
    QVERIFY(crypto::verifyEd25519(key1, sig1, QByteArray()));
    QVERIFY(!crypto::verifyEd25519(key1, sig1, QByteArray("x")));

    const QByteArray key2 = QByteArray::fromHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const QByteArray sig2 = QByteArray::fromHex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb430"
        "2aeeb00d291612bb0c00");
    QVERIFY(crypto::verifyEd25519(key2, sig2, QByteArray::fromHex("72")));
    QVERIFY(!crypto::verifyEd25519(key1, sig2, QByteArray::fromHex("72")));

    const QByteArray key3 = QByteArray::fromHex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const QByteArray sig3 = QByteArray::fromHex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716e"
        "d28dc027beceea1ec40a");
    QVERIFY(crypto::verifyEd25519(key3, sig3, QByteArray::fromHex("af82")));
}

void SignatureTests::ed25519RejectsMalleatedSignature()
{
    const QByteArray key = QByteArray::fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    QByteArray signature = QByteArray::fromHex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595b"
        "be24655141438e7a100b");
    // S + L is the same scalar modulo L, so it passes the curve equation; only
    // the S < L check catches it.
    const QByteArray order = QByteArray::fromHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    int carry = 0;
    for (int i = 0; i < 32; ++i) {
        const int sum =
            static_cast<unsigned char>(signature.at(32 + i)) + static_cast<unsigned char>(order.at(i)) + carry;
        signature[32 + i] = static_cast<char>(sum & 0xff);
        carry = sum >> 8;
    }
    QCOMPARE(carry, 0);
    QVERIFY(!crypto::verifyEd25519(key, signature, QByteArray()));
}

void SignatureTests::readsArmoredAndBinaryKeys()
{
    const auto rsa = pgp::readPublicKeys(fixture(QStringLiteral("rsa.asc")));
    QCOMPARE(rsa.size(), 1);
    QCOMPARE(rsa.first().fingerprint(), fingerprintOf(QStringLiteral("rsa")));
    QCOMPARE(rsa.first().userIds, QStringList{QStringLiteral("Test RSA Signer <rsa@example.invalid>")});
    QCOMPARE(pgp::keyAlgorithmName(rsa.first().primary), QStringLiteral("RSA 3072"));
    QVERIFY(rsa.first().primary.canSign);

    const auto subkey = pgp::readPublicKeys(fixture(QStringLiteral("subkey.gpg")));
    QCOMPARE(subkey.size(), 1);
    QCOMPARE(subkey.first().fingerprint(), fingerprintOf(QStringLiteral("subkey")));
    QVERIFY(!subkey.first().primary.canSign);
    QCOMPARE(subkey.first().subkeys.size(), 1);
    QVERIFY(subkey.first().subkeys.first().canSign);

    const auto ed25519 = pgp::readPublicKeys(fixture(QStringLiteral("ed25519.asc")));
    QCOMPARE(pgp::keyAlgorithmName(ed25519.first().primary), QStringLiteral("Ed25519"));
    // A signing subkey and GnuPG's default encryption subkey, which cannot sign.
    QCOMPARE(ed25519.first().subkeys.size(), 1);

    // The stored form reads back as the same key.
    const auto reread = pgp::readPublicKeys(rsa.first().packets);
    QCOMPARE(reread.first().fingerprint(), rsa.first().fingerprint());
}

void SignatureTests::rsaDetachedSignatureVerifies()
{
    const pgp::SignatureVerdict verdict = verifySums(QStringLiteral("SHA256SUMS.gpg"), {QStringLiteral("rsa.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
    QVERIFY(verdict.signer.has_value());
    QCOMPARE(verdict.signer->fingerprint(), fingerprintOf(QStringLiteral("rsa")));
    QCOMPARE(verdict.signedAt, QDateTime(QDate(2025, 1, 1), QTime(0, 0), QTimeZone::utc()));
    QCOMPARE(
        verdict.message,
        QStringLiteral("Good signature from Test RSA Signer <rsa@example.invalid>, made on 2025-01-01."));
}

void SignatureTests::ed25519SubkeySignatureVerifies()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.ed25519.asc"), {QStringLiteral("ed25519.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
    QCOMPARE(verdict.signer->fingerprint(), fingerprintOf(QStringLiteral("ed25519")));
}

void SignatureTests::rsaSigningSubkeySignatureVerifies()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.subkey.sig"), {QStringLiteral("subkey.gpg")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
    QCOMPARE(verdict.signer->fingerprint(), fingerprintOf(QStringLiteral("subkey")));
}

void SignatureTests::textSignatureCoversEitherLineEnding()
{
    const auto keys = keysFrom({QStringLiteral("rsa.asc")});
    const QByteArray lf = fixture(QStringLiteral("SHA256SUMS"));
    QByteArray crlf = lf;
    crlf.replace("\n", "\r\n");
    const QByteArray textSignature = fixture(QStringLiteral("SHA256SUMS.text.sig"));
    QCOMPARE(pgp::verifyDetached(lf, textSignature, keys, Now).status, pgp::SignatureStatus::Valid);
    QCOMPARE(pgp::verifyDetached(crlf, textSignature, keys, Now).status, pgp::SignatureStatus::Valid);

    // A binary signature covers the exact bytes, line endings included.
    const QByteArray binarySignature = fixture(QStringLiteral("SHA256SUMS.gpg"));
    QCOMPARE(pgp::verifyDetached(crlf, binarySignature, keys, Now).status, pgp::SignatureStatus::Invalid);
}

void SignatureTests::alteredFileIsInvalid()
{
    QByteArray altered = fixture(QStringLiteral("SHA256SUMS"));
    altered[0] = altered.at(0) == 'a' ? 'b' : 'a';
    for (const auto& [signature, key] :
         {std::pair{QStringLiteral("SHA256SUMS.gpg"), QStringLiteral("rsa.asc")},
          std::pair{QStringLiteral("SHA256SUMS.ed25519.asc"), QStringLiteral("ed25519.asc")}}) {
        const pgp::SignatureVerdict verdict = pgp::verifyDetached(altered, fixture(signature), keysFrom({key}), Now);
        QCOMPARE(verdict.status, pgp::SignatureStatus::Invalid);
        QVERIFY2(verdict.message.contains(QStringLiteral("does not match")), qPrintable(verdict.message));
    }
}

void SignatureTests::unknownKeyIsNamed()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.unknown.sig"), {QStringLiteral("rsa.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::UnknownKey);
    QCOMPARE(verdict.issuer, pgp::formatFingerprint(fingerprintOf(QStringLiteral("unknown"))));
    QVERIFY(!verdict.signer.has_value());
    QVERIFY2(verdict.message.contains(verdict.issuer), qPrintable(verdict.message));

    // Trusting no key at all is the same answer.
    QCOMPARE(verifySums(QStringLiteral("SHA256SUMS.unknown.sig"), {}).status, pgp::SignatureStatus::UnknownKey);
}

void SignatureTests::trustedSignatureAmongSeveralCounts()
{
    // Ubuntu once signed with an old and a new key side by side: the one the
    // user trusts is the one that counts.
    const QString two = QStringLiteral("SHA256SUMS.two.sig");
    QCOMPARE(verifySums(two, {QStringLiteral("rsa.asc")}).status, pgp::SignatureStatus::Valid);
    QCOMPARE(verifySums(two, {QStringLiteral("unknown.asc")}).status, pgp::SignatureStatus::Valid);
    QCOMPARE(verifySums(two, {}).status, pgp::SignatureStatus::UnknownKey);
}

void SignatureTests::sha1SignatureIsNotRelied()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.sha1.sig"), {QStringLiteral("rsa.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Unsupported);
    QVERIFY2(verdict.message.contains(QStringLiteral("SHA-1")), qPrintable(verdict.message));
}

void SignatureTests::weakRsaKeyIsNotRelied()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.weak.sig"), {QStringLiteral("weak.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Unsupported);
    QVERIFY2(verdict.message.contains(QStringLiteral("1024-bit")), qPrintable(verdict.message));
}

void SignatureTests::dsaKeyIsRefused()
{
    try {
        pgp::readPublicKeys(fixture(QStringLiteral("dsa.asc")));
        QFAIL("A DSA key was accepted");
    } catch (const std::runtime_error& error) {
        QVERIFY2(QString::fromUtf8(error.what()).contains(QStringLiteral("DSA")), error.what());
    }
}

void SignatureTests::privateKeyIsRefused()
{
    // The public key with its first packet relabelled as a secret key, which
    // is how a private key export starts.
    QByteArray packets = pgp::readPublicKeys(fixture(QStringLiteral("rsa.asc"))).first().packets;
    const auto header = static_cast<unsigned char>(packets.at(0));
    packets[0] = static_cast<char>((header & 0x40) != 0 ? 0xC5 : (header & ~0x3C) | (5 << 2));
    QCOMPARE(pgp::identify(packets), pgp::Contents::PrivateKey);
    try {
        pgp::readPublicKeys(packets);
        QFAIL("A private key was accepted");
    } catch (const std::runtime_error& error) {
        QVERIFY2(QString::fromUtf8(error.what()).contains(QStringLiteral("private key")), error.what());
    }
}

void SignatureTests::tamperedUserIdInvalidatesKey()
{
    QByteArray packets = pgp::readPublicKeys(fixture(QStringLiteral("rsa.asc"))).first().packets;
    const qsizetype at = packets.indexOf("Test RSA Signer");
    QVERIFY(at > 0);
    packets[at] = 'B';
    try {
        pgp::readPublicKeys(packets);
        QFAIL("A key with a forged user ID was accepted");
    } catch (const std::runtime_error& error) {
        QVERIFY2(QString::fromUtf8(error.what()).contains(QStringLiteral("own owner")), error.what());
    }
}

void SignatureTests::compromisedKeyWithdrawsSignatures()
{
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.compromised.sig"), {QStringLiteral("compromised.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Invalid);
    QVERIFY2(verdict.message.contains(QStringLiteral("revoked on 2025-06-01")), qPrintable(verdict.message));
    QVERIFY2(verdict.message.contains(QStringLiteral("Key material leaked")), qPrintable(verdict.message));
}

void SignatureTests::supersededKeyKeepsEarlierSignatures()
{
    // Signed on 2025-01-01, superseded on 2025-06-01.
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.superseded.sig"), {QStringLiteral("superseded.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
}

void SignatureTests::expiredKeyKeepsEarlierSignatures()
{
    // Signed on 2024-06-01 by a key that expired at the end of 2024.
    const auto keys = keysFrom({QStringLiteral("expiring.asc")});
    QVERIFY(keys.first().primary.expiresAt.has_value());
    const pgp::SignatureVerdict verdict =
        verifySums(QStringLiteral("SHA256SUMS.expiring.sig"), {QStringLiteral("expiring.asc")});
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
}

void SignatureTests::clearsignedListingVerifies()
{
    const auto ed25519 = keysFrom({QStringLiteral("ed25519.asc")});
    QCOMPARE(
        pgp::verifyClearsigned(fixture(QStringLiteral("CHECKSUM")), ed25519, Now).status, pgp::SignatureStatus::Valid);
    QCOMPARE(
        pgp::verifyClearsigned(fixture(QStringLiteral("CHECKSUM.crlf")), ed25519, Now).status,
        pgp::SignatureStatus::Valid);
    QCOMPARE(
        pgp::verifyClearsigned(fixture(QStringLiteral("CHECKSUM.rsa")), keysFrom({QStringLiteral("rsa.asc")}), Now)
            .status,
        pgp::SignatureStatus::Valid);
    QCOMPARE(
        pgp::verifyClearsigned(fixture(QStringLiteral("CHECKSUM")), keysFrom({QStringLiteral("rsa.asc")}), Now).status,
        pgp::SignatureStatus::UnknownKey);
}

void SignatureTests::clearsignedEditIsInvalid()
{
    const auto keys = keysFrom({QStringLiteral("ed25519.asc")});
    QByteArray edited = fixture(QStringLiteral("CHECKSUM"));
    const qsizetype at = edited.indexOf("SHA256 (example.iso) = ") + 23;
    edited[at] = edited.at(at) == '0' ? '1' : '0';
    QCOMPARE(pgp::verifyClearsigned(edited, keys, Now).status, pgp::SignatureStatus::Invalid);

    // Trailing whitespace is outside what the signature covers, by design.
    QByteArray padded = fixture(QStringLiteral("CHECKSUM"));
    padded.replace("# example.iso: 31 bytes\n", "# example.iso: 31 bytes  \t\n");
    QCOMPARE(pgp::verifyClearsigned(padded, keys, Now).status, pgp::SignatureStatus::Valid);
}

void SignatureTests::clearsignedListingReadsOnlySignedLines()
{
    // Lines added around the signed text are covered by nothing, so they must
    // not be read as checksums however plausible they look.
    const QString forged = QStringLiteral("%1  example.iso\n").arg(QString(64, QLatin1Char('f')));
    const QByteArray document = forged.toUtf8() + fixture(QStringLiteral("CHECKSUM")) + forged.toUtf8();

    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("CHECKSUM"));
    QVERIFY(writeFile(path, document));

    const ChecksumListing listing = readChecksumListing(path);
    QCOMPARE(listing.entries.size(), 1);
    QCOMPARE(listing.entries.first().filename, QStringLiteral("example.iso"));
    QCOMPARE(
        listing.entries.first().checksum,
        QString::fromLatin1(QCryptographicHash::hash(ExampleIsoContent, QCryptographicHash::Sha256).toHex()));
    // Line 1 is the forged line, then the clearsigned framing and a comment.
    QCOMPARE(listing.entries.first().lineNumber, 6);
    QCOMPARE(listing.data, document);

    const ListingSignature signature =
        checkListingSignature(path, listing.data, keysFrom({QStringLiteral("ed25519.asc")}), {}, Now);
    QVERIFY(signature.clearsigned);
    QVERIFY(signature.valid());
}

void SignatureTests::clearsignedExtraHeaderIsMalformed()
{
    QByteArray document = fixture(QStringLiteral("CHECKSUM"));
    document.replace("Hash: SHA512\n", "Hash: SHA512\nNote: this line looks signed but is not\n");
    QVERIFY(!pgp::parseClearsigned(document).has_value());
    QCOMPARE(
        pgp::verifyClearsigned(document, keysFrom({QStringLiteral("ed25519.asc")}), Now).status,
        pgp::SignatureStatus::Malformed);
}

void SignatureTests::damagedArmorIsMalformed()
{
    QByteArray armored = fixture(QStringLiteral("SHA256SUMS.ed25519.asc"));
    const qsizetype checksumLine = armored.lastIndexOf("\n=") + 2;
    armored[checksumLine] = armored.at(checksumLine) == 'A' ? 'B' : 'A';
    const pgp::SignatureVerdict verdict = pgp::verifyDetached(
        fixture(QStringLiteral("SHA256SUMS")), armored, keysFrom({QStringLiteral("ed25519.asc")}), Now);
    QCOMPARE(verdict.status, pgp::SignatureStatus::Malformed);
    QVERIFY2(verdict.message.contains(QStringLiteral("damaged")), qPrintable(verdict.message));

    QCOMPARE(
        pgp::verifyDetached(fixture(QStringLiteral("SHA256SUMS")), "not a signature", {}, Now).status,
        pgp::SignatureStatus::Malformed);
}

void SignatureTests::identifiesFileContents()
{
    QCOMPARE(pgp::identify(fixture(QStringLiteral("rsa.asc"))), pgp::Contents::PublicKeys);
    QCOMPARE(pgp::identify(fixture(QStringLiteral("subkey.gpg"))), pgp::Contents::PublicKeys);
    QCOMPARE(pgp::identify(fixture(QStringLiteral("SHA256SUMS.gpg"))), pgp::Contents::Signatures);
    QCOMPARE(pgp::identify(fixture(QStringLiteral("SHA256SUMS.ed25519.asc"))), pgp::Contents::Signatures);
    QCOMPARE(pgp::identify(fixture(QStringLiteral("CHECKSUM"))), pgp::Contents::ClearsignedText);
    QCOMPARE(pgp::identify(fixture(QStringLiteral("SHA256SUMS"))), pgp::Contents::Other);
}

void SignatureTests::formatsFingerprints()
{
    QCOMPARE(
        pgp::formatFingerprint(QStringLiteral("843938df228d22f7b3742bc0d94aa3f0efe21092")),
        QStringLiteral("8439 38DF 228D 22F7 B374  2BC0 D94A A3F0 EFE2 1092"));
    QCOMPARE(pgp::formatFingerprint(QByteArray::fromHex("d94aa3f0efe21092")), QStringLiteral("D94A A3F0 EFE2 1092"));
}

void SignatureTests::trustedKeyStoreKeepsKeys()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    TrustedKeyStore store(dir.filePath(QStringLiteral("keys")));
    QVERIFY(store.keys().isEmpty());

    const pgp::PublicKey key = keysFrom({QStringLiteral("subkey.gpg")}).first();
    store.add(key);
    QVERIFY(store.contains(key.fingerprint()));
    const QList<pgp::PublicKey> stored = store.keys();
    QCOMPARE(stored.size(), 1);
    QCOMPARE(stored.first().fingerprint(), key.fingerprint());
    // A stored key still verifies through its subkey.
    QCOMPARE(
        pgp::verifyDetached(
            fixture(QStringLiteral("SHA256SUMS")), fixture(QStringLiteral("SHA256SUMS.subkey.sig")), stored, Now)
            .status,
        pgp::SignatureStatus::Valid);

    // A damaged file is skipped, not fatal.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("keys/0000000000000000000000000000000000000000.pgp")), "junk"));
    QCOMPARE(store.keys().size(), 1);

    QVERIFY(store.remove(key.fingerprint()));
    QVERIFY(!store.contains(key.fingerprint()));
    QVERIFY(store.keys().isEmpty());
}

void SignatureTests::builtInKeysAreTheListedOnes()
{
    QFile index(QStringLiteral(ISO_TEST_DATA_DIR "/../../resources/publisher-keys/publishers.json"));
    QVERIFY(index.open(QIODevice::ReadOnly));
    const QJsonArray entries =
        QJsonDocument::fromJson(index.readAll()).object().value(QStringLiteral("keys")).toArray();
    QVERIFY(!entries.isEmpty());
    // None was left out for a fingerprint that does not match, or for not
    // reading at all.
    QCOMPARE(builtInKeys().size(), entries.size());

    const qint64 now = QDateTime::currentSecsSinceEpoch();
    QSet<QString> seen;
    for (const BuiltInKey& key : builtInKeys()) {
        const QByteArray name = key.fingerprint.toLatin1();
        QVERIFY2(key.openPgp.has_value() != key.cosign.has_value(), name.constData());
        QVERIFY2(!key.publisher.isEmpty() && key.source.startsWith(QStringLiteral("https://")), name.constData());
        QVERIFY2(!seen.contains(key.fingerprint), name.constData());
        seen.insert(key.fingerprint);
        QCOMPARE(findBuiltInKey(key.fingerprint.toLower()), &key);
        if (key.openPgp) {
            QCOMPARE(key.openPgp->fingerprint(), key.fingerprint);
            // A key that has expired or been revoked has to leave the app.
            QVERIFY2(!key.openPgp->primary.revokedAt, name.constData());
            QVERIFY2(!key.openPgp->primary.expiresAt || *key.openPgp->primary.expiresAt > now, name.constData());
        } else {
            QCOMPARE(key.cosign->fingerprint(), key.fingerprint);
        }
    }
    QCOMPARE(findBuiltInKey({}), nullptr);
}

void SignatureTests::builtInKeyVerifiesARealRelease()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const TrustedKeyStore store(dir.filePath(QStringLiteral("keys")));
    const QString sums = QStringLiteral(ISO_TEST_DATA_DIR "/builtin-keys/ubuntu-26.04.1-SHA256SUMS");
    QFile file(sums);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const QByteArray data = file.readAll();

    // Nothing was added: Ubuntu's key is built in.
    const ListingSignature listing =
        checkListingSignature(sums, data, TrustedKeys::from(store).openPgp, sums + QStringLiteral(".gpg"));
    QCOMPARE(listing.verdict.status, pgp::SignatureStatus::Valid);
    QCOMPARE(listing.verdict.signerFingerprint, UbuntuFingerprint);
    QVERIFY(findBuiltInKey(UbuntuFingerprint));
    QCOMPARE(findBuiltInKey(UbuntuFingerprint)->publisher, QStringLiteral("Ubuntu"));

    // Without the built-in keys, it is a key still to be added.
    const ListingSignature without =
        checkListingSignature(sums, data, TrustedKeys::from(store, false).openPgp, sums + QStringLiteral(".gpg"));
    QCOMPARE(without.verdict.status, pgp::SignatureStatus::UnknownKey);
    QCOMPARE(without.verdict.issuer, pgp::formatFingerprint(UbuntuFingerprint));
}

void SignatureTests::builtInKeysCanBeSwitchedOff()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString folder = dir.filePath(QStringLiteral("keys"));
    TrustedKeyStore store(folder);
    const auto count = [](const TrustedKeys& keys) { return keys.openPgp.size() + keys.cosign.size(); };
    const qsizetype all = builtInKeys().size();
    QCOMPARE(count(TrustedKeys::from(store)), all);
    QCOMPARE(count(TrustedKeys::from(store, false)), 0);
    QVERIFY(store.builtInKeyEnabled(UbuntuFingerprint));

    store.setBuiltInKeyEnabled(UbuntuFingerprint.toLower(), false);
    // Kept for the next run, and for the other tool.
    TrustedKeyStore reopened(folder);
    QVERIFY(!reopened.builtInKeyEnabled(UbuntuFingerprint));
    QCOMPARE(reopened.disabledBuiltInKeys(), QStringList{UbuntuFingerprint});
    const TrustedKeys withoutUbuntu = TrustedKeys::from(reopened);
    QCOMPARE(count(withoutUbuntu), all - 1);
    for (const pgp::PublicKey& key : withoutUbuntu.openPgp) {
        QVERIFY(key.fingerprint() != UbuntuFingerprint);
    }
    // Built-in keys are not among the ones the user added.
    QVERIFY(reopened.keys().isEmpty());
    QVERIFY(!reopened.contains(UbuntuFingerprint));

    // Added by the user as well, it counts once, and switching the built-in
    // one off does not take back the user's own trust.
    reopened.add(*findBuiltInKey(UbuntuFingerprint)->openPgp);
    QCOMPARE(count(TrustedKeys::from(reopened)), all);
    reopened.setBuiltInKeyEnabled(UbuntuFingerprint, true);
    QCOMPARE(count(TrustedKeys::from(reopened)), all);
    QVERIFY(reopened.remove(UbuntuFingerprint));
    QCOMPARE(count(TrustedKeys::from(reopened)), all);
    QVERIFY(reopened.builtInKeyEnabled(UbuntuFingerprint));
    QVERIFY(reopened.disabledBuiltInKeys().isEmpty());
}

void SignatureTests::dataFolderIsNextToTheProgram()
{
    const QString programFolder = QCoreApplication::applicationDirPath();
    const QString nextToProgram = QDir(programFolder).filePath(QStringLiteral("ISO Integrity Check data"));
    QCOMPARE(dataDirectory(), nextToProgram);
    QCOMPARE(TrustedKeyStore::defaultDirectory(), QDir(nextToProgram).filePath(QStringLiteral("trusted-keys")));

    // An AppImage runs from a read-only mount ($APPDIR): its data goes next to
    // the .AppImage file ($APPIMAGE) instead.
    const auto restore = qScopeGuard([] {
        qunsetenv("APPIMAGE");
        qunsetenv("APPDIR");
    });
    QTemporaryDir downloads;
    QVERIFY(downloads.isValid());
    qputenv("APPIMAGE", downloads.filePath(QStringLiteral("ISO-Integrity-Check-x86_64.AppImage")).toUtf8());
    qputenv("APPDIR", QFileInfo(programFolder).absolutePath().toUtf8());
    QCOMPARE(dataDirectory(), QDir(downloads.path()).filePath(QStringLiteral("ISO Integrity Check data")));

    // The variables are passed on to whatever an AppImage starts: a program
    // outside the mount keeps its data next to itself.
    QTemporaryDir otherMount;
    QVERIFY(otherMount.isValid());
    qputenv("APPDIR", otherMount.path().toUtf8());
    QCOMPARE(dataDirectory(), nextToProgram);

    setDataDirectory(downloads.path());
    QCOMPARE(dataDirectory(), downloads.path());
    setDataDirectory({});
    QCOMPARE(dataDirectory(), nextToProgram);
    // Asking where it is creates nothing.
    QVERIFY(!QFileInfo::exists(nextToProgram));
}

void SignatureTests::listingSignatureIsFoundNextToChecksumFile()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString sums = dir.filePath(QStringLiteral("SHA256SUMS"));
    QVERIFY(writeFile(sums, fixture(QStringLiteral("SHA256SUMS"))));
    const auto keys = keysFrom({QStringLiteral("rsa.asc")});

    const ListingSignature unsigned_ =
        checkListingSignature(sums, fixture(QStringLiteral("SHA256SUMS")), keys, {}, Now);
    QVERIFY(!unsigned_.found);

    QVERIFY(writeFile(sums + QStringLiteral(".sign"), fixture(QStringLiteral("SHA256SUMS.gpg"))));
    QCOMPARE(findDetachedSignature(sums), sums + QStringLiteral(".sign"));
    const ListingSignature found = checkListingSignature(sums, fixture(QStringLiteral("SHA256SUMS")), keys, {}, Now);
    QVERIFY(found.found);
    QVERIFY(!found.clearsigned);
    QCOMPARE(found.signaturePath, sums + QStringLiteral(".sign"));
    QVERIFY(found.valid());

    // The bytes given are what is checked, not whatever is on disk now.
    QByteArray altered = fixture(QStringLiteral("SHA256SUMS"));
    altered.append("# appended\n");
    QCOMPARE(checkListingSignature(sums, altered, keys, {}, Now).verdict.status, pgp::SignatureStatus::Invalid);
}

void SignatureTests::signifySignatureIsReportedUnsupported()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString sums = dir.filePath(QStringLiteral("SHA256"));
    QVERIFY(writeFile(sums, fixture(QStringLiteral("SHA256SUMS"))));
    QVERIFY(writeFile(sums + QStringLiteral(".sig"), "untrusted comment: verify with openbsd-76-base.pub\nRWQ=\n"));
    const ListingSignature signature = checkListingSignature(sums, fixture(QStringLiteral("SHA256SUMS")), {}, {}, Now);
    QVERIFY(signature.found);
    QCOMPARE(signature.verdict.status, pgp::SignatureStatus::Unsupported);
    QVERIFY2(signature.verdict.message.contains(QStringLiteral("signify")), qPrintable(signature.verdict.message));
}

void SignatureTests::discoveryFindsSignedListingForIso()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString iso = dir.filePath(QStringLiteral("example.iso"));
    QVERIFY(writeFile(iso, ExampleIsoContent));
    const QString sha256 =
        QString::fromLatin1(QCryptographicHash::hash(ExampleIsoContent, QCryptographicHash::Sha256).toHex());

    // A file named after the ISO holding a bare checksum counts.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("example.iso.sha256")), sha256.toLatin1() + "\n"));
    auto found = findChecksumFileFor(iso);
    QVERIFY(found.has_value());
    QCOMPARE(QFileInfo(found->listing.path).fileName(), QStringLiteral("example.iso.sha256"));
    QCOMPARE(found->entry.checksum, sha256);
    QVERIFY(!found->signatureAvailable);

    // A signed listing beats it.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("SHA256SUMS")), fixture(QStringLiteral("SHA256SUMS"))));
    QVERIFY(writeFile(dir.filePath(QStringLiteral("SHA256SUMS.gpg")), fixture(QStringLiteral("SHA256SUMS.gpg"))));
    found = findChecksumFileFor(iso);
    QVERIFY(found.has_value());
    QCOMPARE(QFileInfo(found->listing.path).fileName(), QStringLiteral("SHA256SUMS"));
    QVERIFY(found->signatureAvailable);
    QCOMPARE(found->entry.entryMatch, EntryMatch::MatchesIso);
    QCOMPARE(found->entry.checksum, sha256);

    // So does a clearsigned one, which is also signed.
    QVERIFY(QFile::remove(dir.filePath(QStringLiteral("SHA256SUMS.gpg"))));
    QVERIFY(writeFile(dir.filePath(QStringLiteral("Fedora-CHECKSUM")), fixture(QStringLiteral("CHECKSUM"))));
    found = findChecksumFileFor(iso);
    QVERIFY(found.has_value());
    QCOMPARE(QFileInfo(found->listing.path).fileName(), QStringLiteral("Fedora-CHECKSUM"));
    QVERIFY(found->signatureAvailable);
}

void SignatureTests::discoveryIgnoresListingsWithoutTheIso()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString iso = dir.filePath(QStringLiteral("renamed.iso"));
    QVERIFY(writeFile(iso, ExampleIsoContent));
    // Lists example.iso and other.iso, but not renamed.iso.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("SHA256SUMS")), fixture(QStringLiteral("SHA256SUMS"))));
    // Named after a different ISO.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("example.iso.sha256")), QByteArray(64, 'a') + "\n"));
    // Not a checksum file by its name, however it reads.
    QVERIFY(writeFile(dir.filePath(QStringLiteral("notes.txt")), QByteArray(64, 'b') + "  renamed.iso\n"));
    QVERIFY(!findChecksumFileFor(iso).has_value());
    QVERIFY(!findChecksumFileFor(dir.filePath(QStringLiteral("missing.iso"))).has_value());
}

void SignatureTests::discoveryFindsListingsForAnyDiskImage()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString image = dir.filePath(QStringLiteral("raspios-arm64.img.xz"));
    QVERIFY(writeFile(image, ExampleIsoContent));
    const QString sha256 =
        QString::fromLatin1(QCryptographicHash::hash(ExampleIsoContent, QCryptographicHash::Sha256).toHex());
    QVERIFY(writeFile(dir.filePath(QStringLiteral("raspios-arm64.img.xz.sha256")), sha256.toLatin1() + "\n"));

    const auto found = findChecksumFileFor(image);
    QVERIFY(found.has_value());
    QCOMPARE(found->entry.checksum, sha256);
}

void SignatureTests::discoverySkipsListingsWithOnlyUnsupportedEntriesForTheIso()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString iso = dir.filePath(QStringLiteral("distro.iso"));
    QVERIFY(writeFile(iso, ExampleIsoContent));
    // Lists the ISO, but only under an algorithm that cannot be computed: the
    // other file's SHA256 must not be taken for it.
    QVERIFY(writeFile(
        dir.filePath(QStringLiteral("CHECKSUMS")),
        "SHA3-256 (distro.iso) = " + QByteArray(64, 'a') + "\nSHA256 (other.iso) = " + QByteArray(64, 'b') + "\n"));
    QVERIFY(!findChecksumFileFor(iso).has_value());
}

int runSignatureTests(int argc, char* argv[])
{
    SignatureTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "test_signatures.moc"
