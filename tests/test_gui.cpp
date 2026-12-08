// Drives MainWindow on Qt's offscreen platform, through the same widgets a user
// touches, for the behaviour that lives in the window rather than in the core:
// what pasting does, when Verify answers from digests already computed, and how
// a checksum listing is matched to the selected ISO.

#include "gui/main_window.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCryptographicHash>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QTemporaryDir>
#include <QtTest>

#include <memory>

namespace {

constexpr int RunTimeoutMs = 20000;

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

  private:
    QString writeFile(const QString& name, const QByteArray& data);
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
};

void MainWindowTests::init()
{
    dir_ = std::make_unique<QTemporaryDir>();
    QVERIFY(dir_->isValid());

    window_ = std::make_unique<MainWindow>();
    window_->show();
    QVERIFY(QTest::qWaitForWindowExposed(window_.get()));

    expected_ = widgetNamed<QLineEdit>(window_.get(), QStringLiteral("Expected checksum"));
    computed_ = widgetNamed<QLineEdit>(window_.get(), QStringLiteral("Computed checksum"));
    status_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Verification status"));
    detail_ = widgetNamed<QLabel>(window_.get(), QStringLiteral("Verification details"));
    verify_ = widgetNamed<QPushButton>(window_.get(), QStringLiteral("Calculate or verify checksum"));
    hashType_ = widgetNamed<QComboBox>(window_.get(), QStringLiteral("Hash type"));
    QVERIFY(expected_ && computed_ && status_ && detail_ && verify_ && hashType_);
}

void MainWindowTests::cleanup()
{
    window_.reset();
    dir_.reset();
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

int main(int argc, char* argv[])
{
    // No display needed, unless one was asked for explicitly to watch the run.
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
        qputenv("QT_QPA_PLATFORM", "offscreen");
    }

    // Keep the window's settings (last folders, geometry) out of the user's own.
    QTemporaryDir settingsDir;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());

    QApplication app(argc, argv);
    MainWindowTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "test_gui.moc"
