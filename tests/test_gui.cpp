// Drives MainWindow on Qt's offscreen platform, through the same widgets a user
// touches, for the behaviour that lives in the window rather than in the core:
// what pasting does, when Verify answers from digests already computed, and how
// a checksum listing is matched to the selected ISO, and what is said about
// the signature of a checksum file found next to it, and of the ISO itself.

#include "core/builtin_keys.h"
#include "core/cosign.h"
#include "core/data_directory.h"
#include "core/signatures.h"
#include "gui/app_settings.h"
#include "gui/file_dialogs.h"
#include "gui/main_window.h"
#include "gui/theme.h"
#include "gui/trusted_keys_dialog.h"

#include <QAbstractButton>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>

#include <memory>

#ifndef ISO_APP_VERSION
#define ISO_APP_VERSION "0.0.0-dev"
#endif
#ifndef ISO_BUILD_LABEL
#define ISO_BUILD_LABEL ""
#endif

namespace {

constexpr int RunTimeoutMs = 20000;

// tests/data/openpgp: SHA256SUMS lists example.iso, whose contents are these,
// and other.iso; SHA256SUMS.gpg is the RSA fixture key's signature of it.
const QByteArray ExampleIso = QByteArrayLiteral("ISO Integrity Check test image\n");
const QString ExampleSha256 = QStringLiteral("3dadb6f77d46ae8e28f652e729234b1daa83db6fcea631525cc2265c3fd6cc0b");
const QString OtherSha256Start = QStringLiteral("349626652bbf");
const QString RsaFingerprint = QStringLiteral("6169666B3F731E5239B3EA61F6D9C92CB77414AD");

QString fixture(const QString& name)
{
    return QStringLiteral(ISO_TEST_DATA_DIR "/openpgp/") + name;
}

QByteArray readFixture(const QString& name)
{
    QFile file(fixture(name));
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

void trustFixtureKey(const QString& name)
{
    iso::TrustedKeyStore().add(iso::readKeyFile(fixture(name)).first());
}

// tests/data/image-signatures: signatures over example.iso itself, holding
// ExampleIso, by OpenPGP and cosign fixture keys.
QString imageFixture(const QString& name)
{
    return QStringLiteral(ISO_TEST_DATA_DIR "/image-signatures/") + name;
}

QByteArray readImageFixture(const QString& name)
{
    QFile file(imageFixture(name));
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

void trustImageKey(const QString& name)
{
    if (name.endsWith(QStringLiteral(".pub"))) {
        iso::TrustedKeyStore().add(iso::readCosignKeyFile(imageFixture(name)));
    } else {
        iso::TrustedKeyStore().add(iso::readKeyFile(imageFixture(name)).first());
    }
}

const QString ImageRsaFingerprint = QStringLiteral("1DD641ACFB3CB8DF843371D1E617C5C7C7F68442");
const QString CosignFingerprint = QStringLiteral("E309FAAA48BA9F7EA937A9233ADDE95A1E2036CF39B43751918935426C4A6E68");

// tests/data/builtin-keys: Ubuntu 26.04.1's real SHA256SUMS, signed with
// Ubuntu's release key, which is built into the app.
QByteArray readBuiltInKeyFixture(const QString& name)
{
    QFile file(QStringLiteral(ISO_TEST_DATA_DIR "/builtin-keys/") + name);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

const QString UbuntuFingerprint = QStringLiteral("843938DF228D22F7B3742BC0D94AA3F0EFE21092");
const QString UbuntuDesktopSha256 = QStringLiteral("601e30fbf5d97759367c632e2c33630665039b7e2158fd068403da3ccf1bda1f");

QString hexDigest(const QByteArray& data, QCryptographicHash::Algorithm algorithm)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, algorithm).toHex());
}

QByteArray sampleBytes(int seed, qsizetype size = 256 * 1024)
{
    QByteArray data;
    data.reserve(size);
    for (qsizetype i = 0; i < size; ++i) {
        data.append(static_cast<char>((i * 31 + seed * 7 + (i >> 9)) & 0xFF));
    }
    return data;
}

template <typename T>
T* widgetNamed(QWidget* root, const QString& accessibleName)
{
    for (T* candidate : root->findChildren<T*>()) {
        if (candidate->accessibleName() == accessibleName) {
            return candidate;
        }
    }
    return nullptr;
}

} // namespace

class MainWindowTests : public QObject {
    Q_OBJECT

  private slots:
    void init();
    void cleanup();
    void pastedLineKeepsOnlyTheChecksum();
    void pastedGroupedChecksumIsJoined();
    void verifyAnswersFromCachedDigestsWithoutRereading();
    void changedFileIsReadAgain();
    void pastedBlake2bChecksumMatches();
    void fixedTypeIsNotSwitchedBetweenTypesOfTheSameLength();
    void renamedDownloadMatchesItsListingEntry();
    void choosingTheIsoAfterImportPicksItsEntry();
    void enteredLineIsReducedToItsChecksum();
    void diskImageOpenedWithTheAppIsAccepted();
    void isoListedOnlyUnderUnsupportedAlgorithmIsReported();
    void checksumFoundNextToTheIsoNamesItsSigner();
    void badSignatureStopsVerification();
    void clearsignedChecksumFileIsChecked();
    void foundChecksumIsDroppedForAnIsoItDoesNotList();
    void findingChecksumFilesCanBeSwitchedOff();
    void openedKeyIsTrustedAfterConfirmation();
    void openedSignatureImportsTheFileItSigns();
    void isoSignatureNextToItIsChecked();
    void isoSignatureIsCheckedWithItsChecksum();
    void changedIsoFailsItsSignature();
    void cosignKeyAddedAfterVerifyAnswersFromTheCache();
    void cosignSignatureByAnotherKeyIsNotConfirmed();
    void droppedIsoSignatureIsUsedForARenamedDownload();
    void builtInKeyConfirmsARealChecksumFile();
    void switchedOffBuiltInKeyCanBeSwitchedBackOn();
    void trustedKeysDialogListsBuiltInKeys();
    void settingsAndKeysAreKeptInTheDataFolder();
    void fileFiltersAreGivenToWindowsInItsForm();
    void previewBuildIsNamedInTheTitleAndAbout();
    void rendersTheMainWindow_data();
    void rendersTheMainWindow();

  private:
    void openWindow(iso::Theme theme = iso::Theme::System);
    QString writeFile(const QString& name, const QByteArray& data);
    QString copyFixture(const QString& name);
    // Presses the button labelled `buttonText` on the next message box, and
    // keeps what the box said in `shown`.
    void answerNextMessageBox(const QString& buttonText, QString* shown);
    void pasteIntoExpected(const QString& text);
    void clickVerifyAndWait();
    QString statusText() const { return status_->text(); }

    std::unique_ptr<QTemporaryDir> dir_;
    std::unique_ptr<MainWindow> window_;
    QLineEdit* expected_ = nullptr;
    QLineEdit* computed_ = nullptr;
    QLabel* status_ = nullptr;
    QLabel* detail_ = nullptr;
    QPushButton* verify_ = nullptr;
    QComboBox* hashType_ = nullptr;
    QLabel* signature_ = nullptr;
    QPushButton* addKey_ = nullptr;
    QLabel* imageSignature_ = nullptr;
    QPushButton* addImageKey_ = nullptr;
    QPointer<QTimer> answerTimer_;
};

void MainWindowTests::init()
{
    dir_ = std::make_unique<QTemporaryDir>();
    QVERIFY(dir_->isValid());

    // Each test starts with the default settings and no trusted keys: no data
    // folder at all, as on a first run.
    QDir(iso::dataDirectory()).removeRecursively();

    openWindow();
}

void MainWindowTests::openWindow(iso::Theme theme)
{
    window_ = std::make_unique<MainWindow>(theme);
    window_->show();
    QVERIFY(QTest::qWaitForWindowExposed(window_.get()));

    expected_ = widgetNamed<QLineEdit>(window_.get(), QStringLiteral("Expected checksum"));
    computed_ = widgetNamed<QLineEdit>(window_.get(), QStringLiteral("Computed checksum"));
    status_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Verification status"));
    detail_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Verification details"));
    verify_ = widgetNamed<QPushButton>(window_.get(), QStringLiteral("Calculate or verify checksum"));
    hashType_ = widgetNamed<QComboBox>(window_.get(), QStringLiteral("Hash type"));
    signature_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Checksum file signature"));
    addKey_ = widgetNamed<QPushButton>(window_.get(), QStringLiteral("Add publisher key"));
    imageSignature_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Image signature"));
    addImageKey_ = widgetNamed<QPushButton>(window_.get(), QStringLiteral("Add image signing key"));
    QVERIFY(expected_ && computed_ && status_ && detail_ && verify_ && hashType_ && signature_ && addKey_);
    QVERIFY(imageSignature_ && addImageKey_);
}

void MainWindowTests::cleanup()
{
    delete answerTimer_;
    window_.reset();
    dir_.reset();
}

QString MainWindowTests::copyFixture(const QString& name)
{
    return writeFile(name, readFixture(name));
}

void MainWindowTests::answerNextMessageBox(const QString& buttonText, QString* shown)
{
    delete answerTimer_;
    answerTimer_ = new QTimer(this);
    answerTimer_->setInterval(20);
    QTimer* timer = answerTimer_;
    connect(timer, &QTimer::timeout, this, [timer, buttonText, shown]() {
        auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
        if (!box) {
            return;
        }
        for (QAbstractButton* button : box->buttons()) {
            if (button->text() == buttonText) {
                *shown = box->text() + QLatin1Char('\n') + box->informativeText();
                timer->stop();
                button->click();
                return;
            }
        }
    });
    answerTimer_->start();
}

QString MainWindowTests::writeFile(const QString& name, const QByteArray& data)
{
    const QString path = dir_->filePath(name);
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || file.write(data) != data.size()) {
        return {};
    }
    return path;
}

void MainWindowTests::pasteIntoExpected(const QString& text)
{
    QApplication::clipboard()->setText(text);
    expected_->setFocus();
    expected_->selectAll();
    QTest::keySequence(expected_, QKeySequence(QKeySequence::Paste));
}

void MainWindowTests::clickVerifyAndWait()
{
    QTest::mouseClick(verify_, Qt::LeftButton);
    QTRY_COMPARE_WITH_TIMEOUT(verify_->text(), QStringLiteral("Calculate / Verify"), RunTimeoutMs);
}

void MainWindowTests::pastedLineKeepsOnlyTheChecksum()
{
    const QByteArray data = sampleBytes(1);
    const QString isoPath = writeFile(QStringLiteral("sample.iso"), data);
    window_->handleLaunchArgs({isoPath});
    const QString sha256 = hexDigest(data, QCryptographicHash::Sha256);

    pasteIntoExpected(QStringLiteral("%1  sample.iso\n").arg(sha256.toUpper()));
    QCOMPARE(expected_->text(), sha256);

    // Several lines of a SUMS file: the one for this ISO is kept.
    pasteIntoExpected(QStringLiteral("%1  other.iso\n%2 *sample.iso\n").arg(QString(64, QLatin1Char('a')), sha256));
    QCOMPARE(expected_->text(), sha256);

    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
}

void MainWindowTests::pastedGroupedChecksumIsJoined()
{
    const QString checksum = QStringLiteral("0123456789abcdef").repeated(4);
    QString grouped;
    for (qsizetype i = 0; i < checksum.size(); i += 8) {
        grouped += checksum.mid(i, 8) + QLatin1Char(' ');
    }

    pasteIntoExpected(grouped);
    QCOMPARE(expected_->text(), checksum);

    // A bare checksum pastes through QLineEdit's own paste, untouched.
    pasteIntoExpected(checksum.toUpper());
    QCOMPARE(expected_->text(), checksum.toUpper());
}

void MainWindowTests::verifyAnswersFromCachedDigestsWithoutRereading()
{
    const QByteArray data = sampleBytes(2);
    const QString isoPath = writeFile(QStringLiteral("sample.iso"), data);
    window_->handleLaunchArgs({isoPath});

    // Auto with nothing pasted computes SHA256 and, as a hedge, SHA512.
    clickVerifyAndWait();
    QCOMPARE(computed_->text(), hexDigest(data, QCryptographicHash::Sha256));

    pasteIntoExpected(hexDigest(data, QCryptographicHash::Sha512));
    QTest::mouseClick(verify_, Qt::LeftButton);

    // Answered synchronously: no run was started, so the button never turned
    // into Cancel and the verdict is already there.
    QCOMPARE(verify_->text(), QStringLiteral("Calculate / Verify"));
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("without re-reading")), qPrintable(detail_->text()));
    QCOMPARE(computed_->text(), hexDigest(data, QCryptographicHash::Sha512));
}

void MainWindowTests::changedFileIsReadAgain()
{
    const QByteArray original = sampleBytes(3);
    const QString isoPath = writeFile(QStringLiteral("sample.iso"), original);
    window_->handleLaunchArgs({isoPath});
    clickVerifyAndWait();

    // A different size is enough to change the file's identity.
    const QByteArray replaced = sampleBytes(4, original.size() + 1);
    QVERIFY(!writeFile(QStringLiteral("sample.iso"), replaced).isEmpty());
    pasteIntoExpected(hexDigest(original, QCryptographicHash::Sha256));

    QTest::mouseClick(verify_, Qt::LeftButton);
    QCOMPARE(verify_->text(), QStringLiteral("Cancel"));
    QTRY_COMPARE_WITH_TIMEOUT(verify_->text(), QStringLiteral("Calculate / Verify"), RunTimeoutMs);
    QVERIFY2(statusText().contains(QStringLiteral("Mismatch:")), qPrintable(statusText()));
    QCOMPARE(computed_->text(), hexDigest(replaced, QCryptographicHash::Sha256));
}

void MainWindowTests::pastedBlake2bChecksumMatches()
{
    const QByteArray data = sampleBytes(5);
    const QString isoPath = writeFile(QStringLiteral("archlinux.iso"), data);
    window_->handleLaunchArgs({isoPath});

    const QString blake2b = hexDigest(data, QCryptographicHash::Blake2b_512);
    pasteIntoExpected(blake2b);
    clickVerifyAndWait();

    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("BLAKE2b")), qPrintable(detail_->text()));
    QCOMPARE(computed_->text(), blake2b);
}

void MainWindowTests::fixedTypeIsNotSwitchedBetweenTypesOfTheSameLength()
{
    hashType_->setCurrentIndex(hashType_->findData(QStringLiteral("BLAKE2b")));
    QCOMPARE(hashType_->currentData().toString(), QStringLiteral("BLAKE2b"));

    pasteIntoExpected(QString(128, QLatin1Char('c')));
    QCOMPARE(hashType_->currentData().toString(), QStringLiteral("BLAKE2b"));

    // A length only another type has still switches it.
    pasteIntoExpected(QString(64, QLatin1Char('c')));
    QCOMPARE(hashType_->currentData().toString(), QStringLiteral("SHA256"));

    // From there, a checksum that could be SHA512 or BLAKE2b switches to Auto,
    // which checks both, rather than to a guess between them.
    pasteIntoExpected(QString(128, QLatin1Char('c')));
    QCOMPARE(hashType_->currentData().toString(), QStringLiteral("AUTO"));
}

void MainWindowTests::renamedDownloadMatchesItsListingEntry()
{
    const QByteArray data = sampleBytes(6);
    const QString isoPath = writeFile(QStringLiteral("distro (1).iso"), data);
    const QString sha256 = hexDigest(data, QCryptographicHash::Sha256);
    const QString sumsPath = writeFile(
        QStringLiteral("SHA256SUMS"),
        QStringLiteral("%1  other.iso\n%2  distro.iso\n").arg(QString(64, QLatin1Char('a')), sha256).toUtf8());

    window_->handleLaunchArgs({isoPath, sumsPath});
    // No entry carries the browser's " (1)", so the first stands in for now.
    QCOMPARE(expected_->text(), QString(64, QLatin1Char('a')));
    QVERIFY2(detail_->text().contains(QStringLiteral("no entry named")), qPrintable(detail_->text()));

    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(statusText().contains(QStringLiteral("distro.iso")), qPrintable(statusText()));
    QCOMPARE(expected_->text(), sha256);
    QCOMPARE(computed_->text(), sha256);
}

void MainWindowTests::choosingTheIsoAfterImportPicksItsEntry()
{
    const QByteArray data = sampleBytes(7);
    const QString sha256 = hexDigest(data, QCryptographicHash::Sha256);
    const QString sumsPath = writeFile(
        QStringLiteral("SHA256SUMS"),
        QStringLiteral("%1  other.iso\n%2  distro.iso\n").arg(QString(64, QLatin1Char('a')), sha256).toUtf8());
    const QString isoPath = writeFile(QStringLiteral("distro.iso"), data);

    window_->handleLaunchArgs({sumsPath});
    QCOMPARE(expected_->text(), QString(64, QLatin1Char('a')));

    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), sha256);
}

void MainWindowTests::enteredLineIsReducedToItsChecksum()
{
    // Text dropped into the field, or pasted with the middle mouse button,
    // arrives as an edit rather than through the paste shortcut.
    const QString sha256 = QString(64, QLatin1Char('c'));
    expected_->selectAll();
    expected_->insert(QStringLiteral("SHA256: %1").arg(sha256));
    QTRY_COMPARE(expected_->text(), sha256);
}

void MainWindowTests::diskImageOpenedWithTheAppIsAccepted()
{
    const QString imagePath = writeFile(QStringLiteral("raspios-arm64.img.xz"), sampleBytes(8));
    window_->handleLaunchArgs({imagePath});
    auto* file = widgetNamed<QLineEdit>(window_.get(), QStringLiteral("ISO file path"));
    QVERIFY(file);
    QCOMPARE(file->text(), imagePath);
}

void MainWindowTests::isoListedOnlyUnderUnsupportedAlgorithmIsReported()
{
    const QString sumsPath = writeFile(
        QStringLiteral("CHECKSUMS.txt"),
        QStringLiteral("SHA3-256 (distro.iso) = %1\nSHA256 (other.iso) = %2\n")
            .arg(QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')))
            .toUtf8());
    const QString isoPath = writeFile(QStringLiteral("distro.iso"), sampleBytes(9));

    // With no ISO yet, the only supported entry stands in.
    window_->handleLaunchArgs({sumsPath});
    QCOMPARE(expected_->text(), QString(64, QLatin1Char('b')));

    // That entry is another file's, and this ISO's own cannot be computed.
    window_->handleLaunchArgs({isoPath});
    QVERIFY(expected_->text().isEmpty());
    QVERIFY2(statusText().contains(QStringLiteral("no usable entry")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("SHA3-256")), qPrintable(detail_->text()));
}

void MainWindowTests::checksumFoundNextToTheIsoNamesItsSigner()
{
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS.gpg")).isEmpty());
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);

    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY2(statusText().contains(QStringLiteral("found next to it")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("SHA256SUMS")), qPrintable(detail_->text()));

    // Signed, but by a key the user has not said they trust.
    QVERIFY(signature_->isVisible());
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you have not added")), qPrintable(signature_->text()));
    QString shownText = signature_->text();
    shownText.replace(QChar(0x00A0), QLatin1Char(' '));
    QVERIFY2(shownText.contains(iso::pgp::formatFingerprint(RsaFingerprint)), qPrintable(shownText));
    QVERIFY(addKey_->isVisible());

    // Trusted before Verify, which checks the signature again.
    trustFixtureKey(QStringLiteral("rsa.asc"));
    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you trust")), qPrintable(signature_->text()));
    QVERIFY2(
        detail_->text().contains(QStringLiteral("SHA256SUMS carries a good signature from")),
        qPrintable(detail_->text()));
    QVERIFY(!addKey_->isVisible());

    // The signature vouches for the file's checksum, not for one typed over it.
    expected_->setText(QString(64, QLatin1Char('b')));
    QVERIFY(!signature_->isVisible());
}

void MainWindowTests::badSignatureStopsVerification()
{
    // One character of another entry changed after signing.
    QByteArray sums = readFixture(QStringLiteral("SHA256SUMS"));
    QVERIFY(sums.contains(OtherSha256Start.toLatin1()));
    sums.replace(OtherSha256Start.toLatin1(), QByteArrayLiteral("449626652bbf"));
    QVERIFY(!writeFile(QStringLiteral("SHA256SUMS"), sums).isEmpty());
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS.gpg")).isEmpty());
    trustFixtureKey(QStringLiteral("rsa.asc"));
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);

    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY2(signature_->text().contains(QStringLiteral("is not valid")), qPrintable(signature_->text()));

    // The ISO's own line is untouched, but nothing in the file can be relied on.
    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("signature is not valid")), qPrintable(statusText()));
    QVERIFY(computed_->text().isEmpty());
}

void MainWindowTests::clearsignedChecksumFileIsChecked()
{
    QVERIFY(!writeFile(QStringLiteral("Distro-CHECKSUM"), readFixture(QStringLiteral("CHECKSUM"))).isEmpty());
    trustFixtureKey(QStringLiteral("ed25519.asc"));
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);

    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you trust")), qPrintable(signature_->text()));

    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("good signature")), qPrintable(detail_->text()));
}

void MainWindowTests::foundChecksumIsDroppedForAnIsoItDoesNotList()
{
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    const QString examplePath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    const QString otherPath = writeFile(QStringLiteral("other.iso"), QByteArrayLiteral("other"));
    const QString unlistedPath = writeFile(QStringLiteral("unlisted.iso"), QByteArrayLiteral("unlisted"));
    QVERIFY(QDir(dir_->path()).mkdir(QStringLiteral("elsewhere")));
    const QString elsewherePath = writeFile(QStringLiteral("elsewhere/example.iso"), ExampleIso);

    window_->handleLaunchArgs({examplePath});
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY2(
        signature_->text().contains(QStringLiteral("No signature was found for SHA256SUMS")),
        qPrintable(signature_->text()));

    // Listed in the same file: its own entry is taken.
    window_->handleLaunchArgs({otherPath});
    QVERIFY2(expected_->text().startsWith(OtherSha256Start), qPrintable(expected_->text()));

    // Not listed: the checksum goes with the file it came from.
    window_->handleLaunchArgs({unlistedPath});
    QVERIFY(expected_->text().isEmpty());
    QVERIFY(!signature_->isVisible());

    // The same name in another folder is another download.
    window_->handleLaunchArgs({examplePath});
    QCOMPARE(expected_->text(), ExampleSha256);
    window_->handleLaunchArgs({elsewherePath});
    QVERIFY(expected_->text().isEmpty());
}

void MainWindowTests::findingChecksumFilesCanBeSwitchedOff()
{
    iso::AppSettings settings = iso::loadAppSettings();
    settings.findChecksumFiles = false;
    iso::saveAppSettings(settings);
    openWindow();

    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    window_->handleLaunchArgs({isoPath});
    QVERIFY(expected_->text().isEmpty());
    QVERIFY2(statusText().contains(QStringLiteral("Paste or import")), qPrintable(statusText()));
}

void MainWindowTests::openedKeyIsTrustedAfterConfirmation()
{
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS.gpg")).isEmpty());
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    window_->handleLaunchArgs({isoPath});
    QVERIFY(addKey_->isVisible());

    QString prompt;
    answerNextMessageBox(QStringLiteral("Trust this key"), &prompt);
    window_->handleLaunchArgs({fixture(QStringLiteral("rsa.asc"))});

    QVERIFY2(prompt.contains(iso::pgp::formatFingerprint(RsaFingerprint)), qPrintable(prompt));
    QVERIFY2(prompt.contains(QStringLiteral("This is the key that signed the checksum file")), qPrintable(prompt));
    QVERIFY(iso::TrustedKeyStore().contains(RsaFingerprint));
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you trust")), qPrintable(signature_->text()));
    QVERIFY(!addKey_->isVisible());
}

void MainWindowTests::openedSignatureImportsTheFileItSigns()
{
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    const QString signaturePath = copyFixture(QStringLiteral("SHA256SUMS.gpg"));
    trustFixtureKey(QStringLiteral("rsa.asc"));

    window_->handleLaunchArgs({signaturePath});
    // No ISO yet, so the listing's first entry stands in.
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you trust")), qPrintable(signature_->text()));
}

void MainWindowTests::isoSignatureNextToItIsChecked()
{
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    QVERIFY(
        !writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.sig"))).isEmpty());

    window_->handleLaunchArgs({isoPath});
    QVERIFY2(statusText().contains(QStringLiteral("signature found next to it")), qPrintable(statusText()));
    QVERIFY(imageSignature_->isVisible());
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("a key you have not added")),
        qPrintable(imageSignature_->text()));
    QString shownText = imageSignature_->text();
    shownText.replace(QChar(0x00A0), QLatin1Char(' '));
    QVERIFY2(shownText.contains(iso::pgp::formatFingerprint(ImageRsaFingerprint)), qPrintable(shownText));
    QVERIFY(addImageKey_->isVisible());
    QVERIFY(!signature_->isVisible());

    // Before Verify, it says which key it will be checked against.
    trustImageKey(QStringLiteral("image-rsa.asc"));
    window_->handleLaunchArgs({isoPath});
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("Calculate / Verify will check")),
        qPrintable(imageSignature_->text()));
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("Test Image Signer")), qPrintable(imageSignature_->text()));
    QVERIFY(!addImageKey_->isVisible());

    // With no checksum to compare, a good signature settles it.
    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("good signature")), qPrintable(detail_->text()));
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("good signature of this ISO from Test Image Signer")),
        qPrintable(imageSignature_->text()));
    QCOMPARE(computed_->text(), ExampleSha256);

    // A second Verify answers from the digests already made, signature included.
    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("without re-reading")), qPrintable(detail_->text()));
}

void MainWindowTests::isoSignatureIsCheckedWithItsChecksum()
{
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    QVERIFY(
        !writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.sig"))).isEmpty());
    trustImageKey(QStringLiteral("image-rsa.asc"));

    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), ExampleSha256);
    QVERIFY(imageSignature_->isVisible());

    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("Match:")), qPrintable(statusText()));
    QVERIFY2(
        detail_->text().contains(QStringLiteral("example.iso.sig is a good signature of it too")),
        qPrintable(detail_->text()));
}

void MainWindowTests::changedIsoFailsItsSignature()
{
    const QString isoPath =
        writeFile(QStringLiteral("example.iso"), QByteArrayLiteral("ISO Integrity Check test image!"));
    QVERIFY(
        !writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.sig"))).isEmpty());
    trustImageKey(QStringLiteral("image-rsa.asc"));

    window_->handleLaunchArgs({isoPath});
    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("signature is not valid")), qPrintable(statusText()));
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("not a valid signature of this ISO")),
        qPrintable(imageSignature_->text()));
}

void MainWindowTests::cosignKeyAddedAfterVerifyAnswersFromTheCache()
{
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    QVERIFY(!writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.cosign.sig")))
                 .isEmpty());

    window_->handleLaunchArgs({isoPath});
    // Bazzite's key is built in, so only reading the ISO tells whether it made
    // the signature.
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("against Bazzite cosign key EFAA")),
        qPrintable(imageSignature_->text()));
    QVERIFY(!addImageKey_->isVisible());

    // Unconfirmed, but the digest its check needs is made all the same.
    clickVerifyAndWait();
    QVERIFY2(!statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("does not confirm who published")), qPrintable(detail_->text()));
    QVERIFY(addImageKey_->isVisible());

    QString prompt;
    answerNextMessageBox(QStringLiteral("Trust this key"), &prompt);
    window_->handleLaunchArgs(
        {writeFile(QStringLiteral("cosign.pub"), readImageFixture(QStringLiteral("cosign.pub")))});
    QVERIFY2(prompt.contains(QStringLiteral("cosign key E309 FAAA")), qPrintable(prompt));
    QVERIFY2(prompt.contains(iso::cosign::formatFingerprint(CosignFingerprint.mid(32))), qPrintable(prompt));
    QVERIFY(iso::TrustedKeyStore().contains(CosignFingerprint));

    // The result on screen is given again without reading the ISO.
    QVERIFY2(statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
    QVERIFY2(detail_->text().contains(QStringLiteral("without re-reading")), qPrintable(detail_->text()));
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("good signature of this ISO from cosign key E309")),
        qPrintable(imageSignature_->text()));
    QVERIFY(!addImageKey_->isVisible());
}

void MainWindowTests::cosignSignatureByAnotherKeyIsNotConfirmed()
{
    const QString isoPath = writeFile(QStringLiteral("example.iso"), ExampleIso);
    QVERIFY(!writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.cosign.sig")))
                 .isEmpty());
    trustImageKey(QStringLiteral("other-cosign.pub"));

    window_->handleLaunchArgs({isoPath});
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("against the trusted cosign keys")),
        qPrintable(imageSignature_->text()));

    clickVerifyAndWait();
    QVERIFY2(!statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
    QVERIFY2(
        imageSignature_->text().contains(QStringLiteral("does not match any cosign key you trust")),
        qPrintable(imageSignature_->text()));
    QVERIFY(addImageKey_->isVisible());
}

void MainWindowTests::builtInKeyConfirmsARealChecksumFile()
{
    QVERIFY(!writeFile(QStringLiteral("SHA256SUMS"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS")))
                 .isEmpty());
    QVERIFY(
        !writeFile(
             QStringLiteral("SHA256SUMS.gpg"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS.gpg")))
             .isEmpty());
    // Not the real ISO, but the checksum file's entry for it is what is shown.
    const QString isoPath = writeFile(QStringLiteral("ubuntu-26.04.1-desktop-amd64.iso"), ExampleIso);

    // No key was added.
    window_->handleLaunchArgs({isoPath});
    QCOMPARE(expected_->text(), UbuntuDesktopSha256);
    QVERIFY2(
        signature_->text().contains(QStringLiteral("a key built into the app for Ubuntu, so this checksum is the "
                                                   "publisher's own")),
        qPrintable(signature_->text()));
    QVERIFY2(
        signature_->toolTip().contains(QStringLiteral("https://ubuntu.com/tutorials/how-to-verify-ubuntu")),
        qPrintable(signature_->toolTip()));
    QVERIFY(!addKey_->isVisible());
    QVERIFY(iso::TrustedKeyStore().keys().isEmpty());
}

void MainWindowTests::switchedOffBuiltInKeyCanBeSwitchedBackOn()
{
    QVERIFY(!writeFile(QStringLiteral("SHA256SUMS"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS")))
                 .isEmpty());
    QVERIFY(
        !writeFile(
             QStringLiteral("SHA256SUMS.gpg"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS.gpg")))
             .isEmpty());
    const QString isoPath = writeFile(QStringLiteral("ubuntu-26.04.1-desktop-amd64.iso"), ExampleIso);
    iso::TrustedKeyStore().setBuiltInKeyEnabled(UbuntuFingerprint, false);

    window_->handleLaunchArgs({isoPath});
    QVERIFY2(signature_->text().contains(QStringLiteral("a key you have not added")), qPrintable(signature_->text()));
    QVERIFY(addKey_->isVisible());

    // Opening the key, as the publisher offers it, turns it back on rather
    // than adding a copy.
    QFile builtInKey(QStringLiteral(":/publisher-keys/ubuntu-cdimage-2012.asc"));
    QVERIFY(builtInKey.open(QIODevice::ReadOnly));
    const QString keyPath = writeFile(QStringLiteral("ubuntu-archive-keyring.asc"), builtInKey.readAll());
    QString prompt;
    answerNextMessageBox(QStringLiteral("Switch on"), &prompt);
    window_->handleLaunchArgs({keyPath});
    QVERIFY2(prompt.contains(QStringLiteral("built into the app as Ubuntu's key")), qPrintable(prompt));
    QVERIFY(iso::TrustedKeyStore().builtInKeyEnabled(UbuntuFingerprint));
    QVERIFY(iso::TrustedKeyStore().keys().isEmpty());
    QVERIFY2(
        signature_->text().contains(QStringLiteral("a key built into the app for Ubuntu")),
        qPrintable(signature_->text()));
    QVERIFY(!addKey_->isVisible());
}

void MainWindowTests::trustedKeysDialogListsBuiltInKeys()
{
    trustFixtureKey(QStringLiteral("rsa.asc"));
    iso::TrustedKeyStore store;
    iso::TrustedKeysDialog dialog(store);
    auto* list = dialog.findChild<QListWidget*>();
    QVERIFY(list);
    QPushButton* remove = nullptr;
    for (QPushButton* button : dialog.findChildren<QPushButton*>()) {
        if (button->text() == QStringLiteral("Remove")) {
            remove = button;
        }
    }
    QVERIFY(remove);

    QListWidgetItem* own = nullptr;
    QListWidgetItem* ubuntu = nullptr;
    int builtIn = 0;
    for (int row = 0; row < list->count(); ++row) {
        QListWidgetItem* item = list->item(row);
        // Built-in keys are the rows with a checkbox.
        if (item->data(Qt::CheckStateRole).isValid()) {
            ++builtIn;
            QCOMPARE(item->checkState(), Qt::Checked);
        }
        if (item->text().contains(iso::pgp::formatFingerprint(RsaFingerprint))) {
            own = item;
        }
        if (item->text().startsWith(QStringLiteral("Ubuntu: "))) {
            ubuntu = item;
        }
    }
    QCOMPARE(builtIn, iso::builtInKeys().size());
    QVERIFY(own && ubuntu);
    QVERIFY(!own->data(Qt::CheckStateRole).isValid());

    // A key the user added can be removed; a built-in one is switched off.
    list->setCurrentItem(own);
    QVERIFY(remove->isEnabled());
    list->setCurrentItem(ubuntu);
    QVERIFY(!remove->isEnabled());

    ubuntu->setCheckState(Qt::Unchecked);
    QVERIFY(!store.builtInKeyEnabled(UbuntuFingerprint));
    QVERIFY(dialog.changed());
    ubuntu->setCheckState(Qt::Checked);
    QVERIFY(store.builtInKeyEnabled(UbuntuFingerprint));
    QCOMPARE(store.keys().size(), 1);
}

void MainWindowTests::settingsAndKeysAreKeptInTheDataFolder()
{
    // Opening the window reads settings and keys, and writes nothing.
    const QDir data(iso::dataDirectory());
    QVERIFY(!data.exists());

    // Choosing an ISO remembers its folder, in settings.ini and nowhere else.
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS")).isEmpty());
    QVERIFY(!copyFixture(QStringLiteral("SHA256SUMS.gpg")).isEmpty());
    window_->handleLaunchArgs({writeFile(QStringLiteral("example.iso"), ExampleIso)});
    QCOMPARE(
        data.entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden),
        QStringList{QStringLiteral("settings.ini")});
    QCOMPARE(iso::loadAppSettings().lastIsoDir, dir_->path());

    iso::AppSettings settings = iso::loadAppSettings();
    settings.unbufferedReads = true;
    iso::saveAppSettings(settings);
    QVERIFY(QFileInfo(data.filePath(QStringLiteral("settings.ini"))).isFile());
    QVERIFY(iso::loadAppSettings().unbufferedReads);

    trustFixtureKey(QStringLiteral("rsa.asc"));
    QVERIFY(
        QFileInfo(data.filePath(QStringLiteral("trusted-keys/") + RsaFingerprint + QStringLiteral(".pgp"))).isFile());
    iso::TrustedKeyStore().setBuiltInKeyEnabled(UbuntuFingerprint, false);
    QVERIFY(QFileInfo(data.filePath(QStringLiteral("trusted-keys/disabled-built-in-keys.txt"))).isFile());

#ifndef Q_OS_WIN
    // Qt's own settings, which its file dialog keeps, go there too. Not on
    // Windows, where they are in the registry and the app does not use Qt's
    // file dialog.
    QSettings(QSettings::UserScope, QStringLiteral("QtProject")).setValue(QStringLiteral("FileDialog/test"), 1);
    QVERIFY(QFileInfo(data.filePath(QStringLiteral("QtProject.conf"))).isFile());
#endif
}

void MainWindowTests::fileFiltersAreGivenToWindowsInItsForm()
{
    const QChar nul(0);
    QCOMPARE(
        iso::windowsFileFilter(QStringLiteral("Public keys (*.asc *.gpg);;All files (*)")),
        QStringLiteral("Public keys (*.asc *.gpg)") + nul + QStringLiteral("*.asc;*.gpg") + nul +
            QStringLiteral("All files (*)") + nul + QStringLiteral("*.*") + nul + nul);
    QCOMPARE(
        iso::windowsFileFilter(QStringLiteral("Checksum files (*SUMS *CHECKSUM*)")),
        QStringLiteral("Checksum files (*SUMS *CHECKSUM*)") + nul + QStringLiteral("*SUMS;*CHECKSUM*") + nul + nul);
    // A name with no patterns shows every file.
    QCOMPARE(
        iso::windowsFileFilter(QStringLiteral("Anything")),
        QStringLiteral("Anything") + nul + QStringLiteral("*.*") + nul + nul);
}

void MainWindowTests::droppedIsoSignatureIsUsedForARenamedDownload()
{
    const QString isoPath = writeFile(QStringLiteral("download.iso"), ExampleIso);
    const QString signaturePath =
        writeFile(QStringLiteral("example.iso.sig"), readImageFixture(QStringLiteral("example.iso.sig")));
    trustImageKey(QStringLiteral("image-rsa.asc"));

    window_->handleLaunchArgs({isoPath});
    QVERIFY(!imageSignature_->isVisible());

    // It names another file, which is not there: it is taken for the ISO chosen.
    window_->handleLaunchArgs({signaturePath});
    QVERIFY(imageSignature_->isVisible());
    QVERIFY2(statusText().contains(QStringLiteral("ISO signature added")), qPrintable(statusText()));

    clickVerifyAndWait();
    QVERIFY2(statusText().contains(QStringLiteral("signature is good")), qPrintable(statusText()));
}

// CI builds pull requests and main with a label ("PR 4 preview build 42"), and a
// release has none. Whichever this binary was built with, the title and About
// say so, so a preview's result is never taken for a release's.
void MainWindowTests::previewBuildIsNamedInTheTitleAndAbout()
{
    openWindow();
    const QString label = QStringLiteral(ISO_BUILD_LABEL);
    const QString version = QStringLiteral(ISO_APP_VERSION);
    QCOMPARE(
        window_->windowTitle(),
        label.isEmpty() ? QStringLiteral("ISO Integrity Check")
                        : QStringLiteral("ISO Integrity Check (%1)").arg(label));

    QPushButton* about = nullptr;
    for (QPushButton* button : window_->findChildren<QPushButton*>()) {
        if (button->text() == QStringLiteral("About")) {
            about = button;
        }
    }
    QVERIFY(about);
    QString shown;
    answerNextMessageBox(QStringLiteral("OK"), &shown);
    about->click();
    const QString heading = label.isEmpty() ? QStringLiteral("ISO Integrity Check %1").arg(version)
                                            : QStringLiteral("ISO Integrity Check %1 (%2)").arg(version, label);
    QVERIFY2(shown.startsWith(heading + QLatin1Char('\n')), qPrintable(shown));
    QCOMPARE(shown.contains(QStringLiteral("This is a preview build")), !label.isEmpty());
}

void MainWindowTests::rendersTheMainWindow_data()
{
    QTest::addColumn<bool>("dark");
    QTest::newRow("light") << false;
    QTest::newRow("dark") << true;
}

// Saves the README's screenshots, docs/images/app-light.png and app-dark.png,
// when ISO_GUI_SNAPSHOTS names a folder: Ubuntu's real SHA256SUMS found next
// to the ISO, confirmed by the built-in key, ready to verify. The ISO is a
// stand-in, so it is not verified.
void MainWindowTests::rendersTheMainWindow()
{
    QFETCH(bool, dark);
    const QString output = qEnvironmentVariable("ISO_GUI_SNAPSHOTS");

    // For the picture, a folder named like the one downloads go to, rather
    // than a temporary folder's random name.
    QDir downloads(dir_->path());
    if (!output.isEmpty()) {
        downloads.setPath(QDir::temp().filePath(QStringLiteral("Downloads")));
        QVERIFY2(!downloads.exists(), qPrintable(downloads.path() + QStringLiteral(" is in the way; move it")));
        QVERIFY(downloads.mkpath(QStringLiteral(".")));
    }
    const auto removeDownloads = qScopeGuard([&] {
        if (!output.isEmpty()) {
            downloads.removeRecursively();
        }
    });
    const auto put = [&downloads](const QString& name, const QByteArray& data) {
        QFile file(downloads.filePath(name));
        return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
    };
    QVERIFY(put(QStringLiteral("SHA256SUMS"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS"))));
    QVERIFY(
        put(QStringLiteral("SHA256SUMS.gpg"), readBuiltInKeyFixture(QStringLiteral("ubuntu-26.04.1-SHA256SUMS.gpg"))));
    const QString isoName = QStringLiteral("ubuntu-26.04.1-desktop-amd64.iso");
    QVERIFY(put(isoName, ExampleIso));

    const iso::Theme theme = dark ? iso::Theme::Dark : iso::Theme::Light;
    iso::applyTheme(*qApp, theme);
    const auto restoreTheme = qScopeGuard([] { iso::applyTheme(*qApp, iso::Theme::System); });
    window_.reset();
    openWindow(theme);
    window_->handleLaunchArgs({downloads.filePath(isoName)});
    QCOMPARE(expected_->text(), UbuntuDesktopSha256);
    QVERIFY2(
        signature_->text().contains(QStringLiteral("a key built into the app for Ubuntu")),
        qPrintable(signature_->text()));

    // Tall enough to show the whole window without scrolling.
    auto* scroll = window_->findChild<QScrollArea*>();
    QVERIFY(scroll);
    window_->resize(960, 600);
    for (int i = 0; i < 20 && scroll->verticalScrollBar()->maximum() > 0; ++i) {
        window_->resize(960, window_->height() + scroll->verticalScrollBar()->maximum());
        QTest::qWait(20);
    }
    QCOMPARE(scroll->verticalScrollBar()->maximum(), 0);
    QTest::qWait(80);

    if (!output.isEmpty()) {
        QVERIFY(QDir().mkpath(output));
        QVERIFY(window_->grab().save(
            QDir(output).filePath(QStringLiteral("app-%1.png").arg(QString::fromLatin1(QTest::currentDataTag())))));
    }
}

int main(int argc, char* argv[])
{
    // No display needed, unless one was asked for explicitly to watch the run.
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
        qputenv("QT_QPA_PLATFORM", "offscreen");
    }

    // The app's data folder, which would be next to the test program: its
    // settings and trusted keys, and Qt's own settings.
    QTemporaryDir dataParent;
    iso::setDataDirectory(dataParent.filePath(QStringLiteral("data")));

    QApplication app(argc, argv);
    iso::keepQtSettingsInDataDirectory();
    MainWindowTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "test_gui.moc"
