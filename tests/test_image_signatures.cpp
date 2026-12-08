#include "core/cosign.h"
#include "core/image_signature.h"
#include "core/openpgp.h"
#include "core/public_key_crypto.h"
#include "core/signatures.h"
#include "core/verifier.h"

#include <QCryptographicHash>
#include <QFile>
#include <QTemporaryDir>
#include <QTimeZone>
#include <QtTest>

#ifndef ISO_TEST_DATA_DIR
#error "ISO_TEST_DATA_DIR must point at tests/data"
#endif

using namespace iso;

namespace {

const QDateTime Now(QDate(2026, 1, 1), QTime(0, 0), QTimeZone::utc());
// The image the fixtures sign.
const QByteArray ExampleIsoContent = "ISO Integrity Check test image\n";

// Bazzite's cosign.pub, as published in its repository: a real key, to show
// the format cosign writes is read.
const QByteArray BazziteCosignKey = "-----BEGIN PUBLIC KEY-----\n"
                                    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHLRpBfPRYiMl9wb7s6fx47PzzNWu\n"
                                    "3zyJgXhWEvxoOgwv9CpwjbvUwR9qHxNMWkJhuGE6cjDA2hpy1I6NbA+24Q==\n"
                                    "-----END PUBLIC KEY-----\n";

QString fixturePath(const QString& name)
{
    return QStringLiteral(ISO_TEST_DATA_DIR "/image-signatures/") + name;
}

QByteArray fixture(const QString& name)
{
    QFile file(fixturePath(name));
    if (!file.open(QIODevice::ReadOnly)) {
        qFatal("Missing fixture %s", qPrintable(name));
    }
    return file.readAll();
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

bool writeFile(const QString& path, const QByteArray& data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}

TrustedKeys trusted(const QStringList& openPgpFiles, const QStringList& cosignFiles = {})
{
    TrustedKeys keys;
    for (const QString& name : openPgpFiles) {
        keys.openPgp += pgp::readPublicKeys(fixture(name));
    }
    for (const QString& name : cosignFiles) {
        keys.cosign.append(cosign::readPublicKey(fixture(name)));
    }
    return keys;
}

// Writes `content` as example.iso into `dir` with the named fixture signature
// beside it as example.iso.sig, reads the image as Verify would, and checks
// the signature against `keys`.
pgp::SignatureVerdict signAndCheck(
    const QTemporaryDir& dir, const QString& signatureFixture, const QByteArray& content, const TrustedKeys& keys)
{
    const QString image = dir.filePath(QStringLiteral("example.iso"));
    if (!writeFile(image, content) ||
        !writeFile(dir.filePath(QStringLiteral("example.iso.sig")), fixture(signatureFixture))) {
        qFatal("Could not write the test files");
    }
    const QString signaturePath = findImageSignatureFile(image);
    const ImageSignature signature = readImageSignature(signaturePath);
    const FileDigests digests = calculateFileDigests(
        image, QStringList{QStringLiteral("SHA512")} + signature.hashesNeeded(), signature.trailingDigestsNeeded());
    return checkImageSignature(signature, digests.hashes, digests.trailing, keys, Now);
}

} // namespace

class ImageSignatureTests : public QObject {
    Q_OBJECT

  private slots:
    void ecdsaP256VerifiesAndRejects();
    void cosignKeysAreRead();
    void cosignSignaturesAreParsed();
    void signatureFormatsAreIdentified();
    void trailingDigestsHashTheTrailerAfterTheFile();
    void openPgpImageSignatureVerifies();
    void openPgpImageSignaturePreviewNamesTheSigner();
    void alteredImageFailsOpenPgpSignature();
    void textSignatureOverImageIsUnsupported();
    void cosignImageSignatureVerifies();
    void cosignSignatureWithoutMatchingKeySaysSo();
    void keylessCosignSignatureIsReportedUnsupported();
    void trustedKeyStoreKeepsCosignKeys();
};

void ImageSignatureTests::ecdsaP256VerifiesAndRejects()
{
    // Made with Python's cryptography package, from a fixed private key.
    const QByteArray point = QByteArray::fromHex(
        "04d8cd12ea5c67f2f8a00c1124893edcfa6754c4d6cede6be13bdf2295c810a97fa5a89d2d2a360c0ca9a4d6c7c9ed4b28d3e199d662"
        "7f2e696d689c310a5b0f48");
    const QByteArray r = QByteArray::fromHex("4a4264acb639e18e59e96bb79ab4f262e1365c36bb1a5345ee170e142e95391c");
    const QByteArray s = QByteArray::fromHex("9aa8d87ed050dbde3edefe0fd27c29e155cd07fa3b186ca15262a1732e52f722");
    const QByteArray digest = QCryptographicHash::hash(ExampleIsoContent, QCryptographicHash::Sha256);
    QVERIFY(crypto::verifyEcdsaP256(point, r, s, digest));

    // Another digest, or a changed r or s.
    QVERIFY(!crypto::verifyEcdsaP256(point, r, s, QCryptographicHash::hash("other", QCryptographicHash::Sha256)));
    QByteArray changedR = r;
    changedR[31] = static_cast<char>(changedR.at(31) ^ 1);
    QVERIFY(!crypto::verifyEcdsaP256(point, changedR, s, digest));

    // ECDSA accepts n - s as well as s: the same signature, mirrored.
    const QByteArray n = QByteArray::fromHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    QByteArray mirrored(32, '\0');
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        const int value = static_cast<unsigned char>(n.at(i)) - static_cast<unsigned char>(s.at(i)) - borrow;
        mirrored[i] = static_cast<char>(value & 0xff);
        borrow = value < 0 ? 1 : 0;
    }
    QVERIFY(crypto::verifyEcdsaP256(point, r, mirrored, digest));

    // Out of range: zero, or n itself.
    QVERIFY(!crypto::verifyEcdsaP256(point, QByteArray(32, '\0'), s, digest));
    QVERIFY(!crypto::verifyEcdsaP256(point, r, n, digest));

    // A key that is not a point on the curve, or not uncompressed.
    QByteArray offCurve = point;
    offCurve[64] = static_cast<char>(offCurve.at(64) ^ 1);
    QVERIFY(!crypto::verifyEcdsaP256(offCurve, r, s, digest));
    QByteArray compressed = point.left(33);
    compressed[0] = '\x02';
    QVERIFY(!crypto::verifyEcdsaP256(compressed, r, s, digest));
}

void ImageSignatureTests::cosignKeysAreRead()
{
    const cosign::PublicKey bazzite = cosign::readPublicKey(BazziteCosignKey);
    QCOMPARE(bazzite.point.size(), 65);
    QCOMPARE(bazzite.fingerprint(), QStringLiteral("EFAAE036A5AFEFCFE2C64686DB0311AB64E57AE794BE634D80C25286695336A6"));
    QCOMPARE(bazzite.displayName(), QStringLiteral("cosign key EFAA E036 A5AF EFCF"));
    // Written back as it was read.
    QCOMPARE(bazzite.toPem(), BazziteCosignKey);
    QVERIFY(cosign::looksLikePublicKey(BazziteCosignKey));
    QVERIFY(!cosign::looksLikePublicKey(fixture(QStringLiteral("image-rsa.asc"))));

    QCOMPARE(cosign::readPublicKey(fixture(QStringLiteral("cosign.pub"))).fingerprint(), fingerprintOf("cosign"));

    // Other kinds of PEM key are named, not misread.
    const QByteArray ed25519Key = "-----BEGIN PUBLIC KEY-----\n"
                                  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
                                  "-----END PUBLIC KEY-----\n";
    try {
        cosign::readPublicKey(ed25519Key);
        QFAIL("An Ed25519 key was accepted");
    } catch (const std::runtime_error& error) {
        QVERIFY2(QString::fromUtf8(error.what()).contains(QStringLiteral("Ed25519")), error.what());
    }
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, cosign::readPublicKey("-----BEGIN PUBLIC KEY-----\n!!\n"));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, cosign::readPublicKey("not a key"));
}

void ImageSignatureTests::cosignSignaturesAreParsed()
{
    const auto signature = cosign::parseSignature(fixture(QStringLiteral("example.iso.cosign.sig")));
    QVERIFY(signature.has_value());
    QVERIFY(!signature->r.isEmpty() && signature->r.size() <= 32);
    QVERIFY(!signature->s.isEmpty() && signature->s.size() <= 32);

    // A trailing newline, as an editor might add, changes nothing.
    QVERIFY(cosign::parseSignature(fixture(QStringLiteral("example.iso.cosign.sig")) + "\n").has_value());
    // Nor does the signature written as raw DER.
    const QByteArray der = QByteArray::fromBase64(fixture(QStringLiteral("example.iso.cosign.sig")));
    QVERIFY(cosign::parseSignature(der).has_value());

    QVERIFY(!cosign::parseSignature("not base64 at all!").has_value());
    QVERIFY(!cosign::parseSignature(QByteArray("hello world").toBase64()).has_value());
    QVERIFY(!cosign::parseSignature(fixture(QStringLiteral("example.iso.sig"))).has_value());
}

void ImageSignatureTests::signatureFormatsAreIdentified()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const auto read = [&dir](const QByteArray& content) {
        const QString path = dir.filePath(QStringLiteral("image.iso.sig"));
        if (!writeFile(path, content)) {
            qFatal("Could not write the signature");
        }
        return readImageSignature(path);
    };

    const ImageSignature openPgp = read(fixture(QStringLiteral("example.iso.sig")));
    QCOMPARE(openPgp.format, ImageSignatureFormat::OpenPgp);
    QVERIFY(!openPgp.problem);
    QCOMPARE(openPgp.trailingDigestsNeeded().size(), 1);
    QCOMPARE(openPgp.trailingDigestsNeeded().first().algorithm, QCryptographicHash::Sha256);
    QVERIFY(openPgp.hashesNeeded().isEmpty());

    const ImageSignature cosignSignature = read(fixture(QStringLiteral("example.iso.cosign.sig")));
    QCOMPARE(cosignSignature.format, ImageSignatureFormat::Cosign);
    QVERIFY(!cosignSignature.problem);
    QCOMPARE(cosignSignature.hashesNeeded(), QStringList{QStringLiteral("SHA256")});
    QVERIFY(cosignSignature.trailingDigestsNeeded().isEmpty());

    const ImageSignature minisign = read("untrusted comment: signature from minisign secret key\nRWQf6LRC...\n");
    QCOMPARE(minisign.format, ImageSignatureFormat::Other);
    QVERIFY(minisign.problem.has_value());
    QCOMPARE(minisign.problem->status, pgp::SignatureStatus::Unsupported);

    const ImageSignature garbage = read("this is not a signature\n");
    QCOMPARE(garbage.format, ImageSignatureFormat::Other);
    QCOMPARE(garbage.problem->status, pgp::SignatureStatus::Malformed);

    // Found under any of the usual extensions.
    const QString image = dir.filePath(QStringLiteral("distro.img.xz"));
    QVERIFY(writeFile(image, ExampleIsoContent));
    QVERIFY(findImageSignatureFile(image).isEmpty());
    QVERIFY(writeFile(image + QStringLiteral(".asc"), fixture(QStringLiteral("example.iso.ed25519.asc"))));
    QCOMPARE(findImageSignatureFile(image), image + QStringLiteral(".asc"));
}

void ImageSignatureTests::trailingDigestsHashTheTrailerAfterTheFile()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("data.bin"));
    // Over a read chunk, so the trailer follows several updates.
    QByteArray content(5 * 1024 * 1024 + 17, '\0');
    for (qsizetype i = 0; i < content.size(); ++i) {
        content[i] = static_cast<char>((i * 31) & 0xff);
    }
    QVERIFY(writeFile(path, content));

    const QByteArray trailer = QByteArrayLiteral("\x04\x00\x01\x02\x04\xff\x00\x00\x00\x03");
    const FileDigests digests = calculateFileDigests(
        path,
        {QStringLiteral("SHA256")},
        {{QCryptographicHash::Sha256, trailer},
         {QCryptographicHash::Sha384, trailer},
         {QCryptographicHash::Sha512, {}}});
    QCOMPARE(digests.trailing.size(), 3);
    QCOMPARE(digests.trailing.at(0), QCryptographicHash::hash(content + trailer, QCryptographicHash::Sha256));
    QCOMPARE(digests.trailing.at(1), QCryptographicHash::hash(content + trailer, QCryptographicHash::Sha384));
    QCOMPARE(digests.trailing.at(2), QCryptographicHash::hash(content, QCryptographicHash::Sha512));
    // The plain digest is unaffected by the trailers.
    QCOMPARE(
        digests.hashes.value(QStringLiteral("SHA256")),
        QString::fromLatin1(QCryptographicHash::hash(content, QCryptographicHash::Sha256).toHex()));
}

void ImageSignatureTests::openPgpImageSignatureVerifies()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());

    const pgp::SignatureVerdict rsa = signAndCheck(
        dir, QStringLiteral("example.iso.sig"), ExampleIsoContent, trusted({QStringLiteral("image-rsa.asc")}));
    QCOMPARE(rsa.status, pgp::SignatureStatus::Valid);
    QVERIFY(rsa.signer.has_value());
    QCOMPARE(rsa.signer->fingerprint(), fingerprintOf("image-rsa"));
    QCOMPARE(rsa.signedAt, QDateTime(QDate(2025, 1, 1), QTime(0, 0), QTimeZone::utc()));

    // Ed25519 over SHA-512, armored.
    const pgp::SignatureVerdict ed25519 = signAndCheck(
        dir,
        QStringLiteral("example.iso.ed25519.asc"),
        ExampleIsoContent,
        trusted({QStringLiteral("image-ed25519.asc")}));
    QCOMPARE(ed25519.status, pgp::SignatureStatus::Valid);
    QCOMPARE(ed25519.signer->fingerprint(), fingerprintOf("image-ed25519"));
}

void ImageSignatureTests::openPgpImageSignaturePreviewNamesTheSigner()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("example.iso.sig"));
    QVERIFY(writeFile(path, fixture(QStringLiteral("example.iso.sig"))));
    const ImageSignature signature = readImageSignature(path);

    // With the key trusted, only reading the image can settle it.
    const ImageSignaturePreview known =
        previewImageSignature(signature, trusted({QStringLiteral("image-rsa.asc")}), Now);
    QVERIFY(!known.settled);
    QCOMPARE(known.expectedSigner, QStringLiteral("Test Image Signer <image@example.invalid>"));

    // Without it, reading the image changes nothing: the key is unknown.
    const ImageSignaturePreview unknown =
        previewImageSignature(signature, trusted({QStringLiteral("image-ed25519.asc")}), Now);
    QVERIFY(unknown.settled.has_value());
    QCOMPARE(unknown.settled->status, pgp::SignatureStatus::UnknownKey);
    QCOMPARE(unknown.settled->issuer, pgp::formatFingerprint(fingerprintOf("image-rsa")));
}

void ImageSignatureTests::alteredImageFailsOpenPgpSignature()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QByteArray altered = ExampleIsoContent;
    altered[0] = 'i';
    const pgp::SignatureVerdict verdict =
        signAndCheck(dir, QStringLiteral("example.iso.sig"), altered, trusted({QStringLiteral("image-rsa.asc")}));
    QCOMPARE(verdict.status, pgp::SignatureStatus::Invalid);
    QVERIFY2(verdict.message.contains(QStringLiteral("does not match")), qPrintable(verdict.message));
}

void ImageSignatureTests::textSignatureOverImageIsUnsupported()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const pgp::SignatureVerdict verdict = signAndCheck(
        dir, QStringLiteral("example.iso.text.sig"), ExampleIsoContent, trusted({QStringLiteral("image-rsa.asc")}));
    QCOMPARE(verdict.status, pgp::SignatureStatus::Unsupported);
    QVERIFY2(verdict.message.contains(QStringLiteral("text files")), qPrintable(verdict.message));
}

void ImageSignatureTests::cosignImageSignatureVerifies()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const pgp::SignatureVerdict verdict = signAndCheck(
        dir,
        QStringLiteral("example.iso.cosign.sig"),
        ExampleIsoContent,
        trusted({}, {QStringLiteral("other-cosign.pub"), QStringLiteral("cosign.pub")}));
    QCOMPARE(verdict.status, pgp::SignatureStatus::Valid);
    QVERIFY2(
        verdict.message.contains(cosign::formatFingerprint(fingerprintOf("cosign"), 4)), qPrintable(verdict.message));

    // One changed byte in the image.
    QByteArray altered = ExampleIsoContent;
    altered[1] = 'x';
    const pgp::SignatureVerdict changed = signAndCheck(
        dir, QStringLiteral("example.iso.cosign.sig"), altered, trusted({}, {QStringLiteral("cosign.pub")}));
    QCOMPARE(changed.status, pgp::SignatureStatus::UnknownKey);
    QVERIFY2(changed.message.contains(QStringLiteral("not the one that was signed")), qPrintable(changed.message));
}

void ImageSignatureTests::cosignSignatureWithoutMatchingKeySaysSo()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("example.iso.sig"));
    QVERIFY(writeFile(path, fixture(QStringLiteral("example.iso.cosign.sig"))));
    const ImageSignature signature = readImageSignature(path);

    // No cosign key at all: settled before reading.
    const ImageSignaturePreview none = previewImageSignature(signature, trusted({QStringLiteral("image-rsa.asc")}));
    QVERIFY(none.settled.has_value());
    QCOMPARE(none.settled->status, pgp::SignatureStatus::UnknownKey);
    QVERIFY2(none.settled->message.contains(QStringLiteral("cosign")), qPrintable(none.settled->message));

    // Some other publisher's cosign key: only reading the image tells.
    const ImageSignaturePreview other =
        previewImageSignature(signature, trusted({}, {QStringLiteral("other-cosign.pub")}));
    QVERIFY(!other.settled);
    const pgp::SignatureVerdict verdict = signAndCheck(
        dir,
        QStringLiteral("example.iso.cosign.sig"),
        ExampleIsoContent,
        trusted({}, {QStringLiteral("other-cosign.pub")}));
    QCOMPARE(verdict.status, pgp::SignatureStatus::UnknownKey);
}

void ImageSignatureTests::keylessCosignSignatureIsReportedUnsupported()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("example.iso.sig"));
    QVERIFY(writeFile(path, fixture(QStringLiteral("example.iso.cosign.sig"))));
    QVERIFY(writeFile(dir.filePath(QStringLiteral("example.iso.pem")), "-----BEGIN CERTIFICATE-----\n"));
    const ImageSignature signature = readImageSignature(path);
    QCOMPARE(signature.format, ImageSignatureFormat::Cosign);
    QVERIFY(signature.problem.has_value());
    QCOMPARE(signature.problem->status, pgp::SignatureStatus::Unsupported);
    QVERIFY2(signature.problem->message.contains(QStringLiteral("keyless")), qPrintable(signature.problem->message));
    QVERIFY(signature.hashesNeeded().isEmpty());
}

void ImageSignatureTests::trustedKeyStoreKeepsCosignKeys()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    TrustedKeyStore store(dir.filePath(QStringLiteral("keys")));
    const cosign::PublicKey key = cosign::readPublicKey(fixture(QStringLiteral("cosign.pub")));
    store.add(key);
    store.add(pgp::readPublicKeys(fixture(QStringLiteral("image-rsa.asc"))).first());

    QCOMPARE(store.cosignKeys().size(), 1);
    QCOMPARE(store.cosignKeys().first().fingerprint(), key.fingerprint());
    QCOMPARE(store.keys().size(), 1);
    QVERIFY(store.contains(key.fingerprint()));
    QVERIFY(store.contains(key.fingerprint().toLower()));

    // A key file renamed to another key's fingerprint is not trusted as that one.
    QVERIFY(QFile::copy(
        store.directory() + QStringLiteral("/") + key.fingerprint() + QStringLiteral(".pem"),
        store.directory() + QStringLiteral("/") + fingerprintOf("other-cosign") + QStringLiteral(".pem")));
    QCOMPARE(store.cosignKeys().size(), 1);

    QVERIFY(store.remove(key.fingerprint()));
    QVERIFY(!store.contains(key.fingerprint()));
    QCOMPARE(store.keys().size(), 1);
}

int runImageSignatureTests(int argc, char* argv[])
{
    ImageSignatureTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "test_image_signatures.moc"
