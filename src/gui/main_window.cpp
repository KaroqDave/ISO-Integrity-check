#include "gui/main_window.h"

#include "core/builtin_keys.h"
#include "core/checksum.h"
#include "core/cosign.h"
#include "core/discovery.h"
#include "core/openpgp.h"
#include "gui/theme.h"
#include "gui/trusted_keys_dialog.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDragEnterEvent>
#include <QDragMoveEvent>
#include <QDropEvent>
#include <QElapsedTimer>
#include <QEvent>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QPoint>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QTextEdit>
#include <QTextDocument>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSize>
#include <QStyle>
#include <QStyleHints>
#include <QTimeZone>
#include <QUrl>
#include <QVBoxLayout>
#include <QEventLoop>

#include <exception>
#include <functional>
#include <utility>

#ifndef ISO_APP_VERSION
#define ISO_APP_VERSION "0.0.0-dev"
#endif
#ifndef ISO_BUILD_LABEL
#define ISO_BUILD_LABEL ""
#endif

namespace {

constexpr auto AppAuthor = "KaroqDave";
constexpr auto AppProfileUrl = "https://github.com/KaroqDave";

// Set for preview and nightly builds ("PR 4 preview build 42"), empty for a
// release. Shown with the version wherever it appears, so a result from a
// preview is never mistaken for one from a release.
QString buildLabel()
{
    return QString::fromLatin1(ISO_BUILD_LABEL);
}

QString withBuildLabel(const QString& text)
{
    return buildLabel().isEmpty() ? text : QStringLiteral("%1 (%2)").arg(text, buildLabel());
}

// Sentinel stored as the combo's item data for the "Auto" entry. It never
// reaches the core, which only knows real algorithm names — MainWindow resolves
// it to one before verifying.
const QString AutoAlgorithm = QStringLiteral("AUTO");
// What Auto stands for until an expected checksum gives its length away.
const QString AutoFallbackAlgorithm = QStringLiteral("SHA256");
// What Auto computes with no checksum to go on: the two types vendors publish
// most, so one pasted after the run usually verifies without a re-read.
const QStringList AutoHedgeAlgorithms = {QStringLiteral("SHA256"), QStringLiteral("SHA512")};

// What each section accepts, for the message shown when a drop is refused.
const QString ImageTypeDescription =
    QStringLiteral("an ISO or disk image (.iso, .img, .img.xz, .qcow2, .vmdk, .wim, .dmg, ...). To verify any other "
                   "kind of file, pick it with Browse... and choose \"All files\"");
const QString ChecksumTypeDescription =
    QStringLiteral("a checksum file (SHA256SUMS, CHECKSUM, .sha256, .sha512, .b2, .sha1, .md5, .txt, ...). To use "
                   "another file, pick it with Import checksum file... and choose \"All files\"");
const QString OpenPgpFileTypes =
    QStringLiteral("a publisher's public key, or the signature of a checksum file or of an image");

QGroupBox* card(const QString& title)
{
    auto* box = new QGroupBox(title);
    box->setObjectName(QStringLiteral("card"));

    auto* shadow = new QGraphicsDropShadowEffect(box);
    shadow->setBlurRadius(24);
    shadow->setXOffset(0);
    shadow->setYOffset(4);
    shadow->setColor(QColor(15, 23, 42, 40));
    box->setGraphicsEffect(shadow);

    return box;
}

QString themeButtonText(iso::Theme theme)
{
    switch (theme) {
    case iso::Theme::System:
        return QStringLiteral("Theme: Auto");
    case iso::Theme::Light:
        return QStringLiteral("Theme: Light");
    case iso::Theme::Dark:
        return QStringLiteral("Theme: Dark");
    }
    return QStringLiteral("Theme");
}

// What a cached digest of the file followed by `request`'s trailer is kept under.
QByteArray trailingDigestKey(const iso::TrailingDigestRequest& request)
{
    return QByteArray::number(static_cast<int>(request.algorithm)) + ':' + request.trailer;
}

QString signerName(const iso::pgp::SignatureVerdict& verdict)
{
    return verdict.signer ? verdict.signer->displayName() : verdict.issuer;
}

// The built-in key that made a good signature, unless the user added that key
// themselves: then it is theirs to vouch for.
const iso::BuiltInKey* builtInSigner(const iso::TrustedKeyStore& store, const iso::pgp::SignatureVerdict& verdict)
{
    const iso::BuiltInKey* key = iso::findBuiltInKey(verdict.signerFingerprint);
    return key && !store.contains(key->fingerprint) ? key : nullptr;
}

// Why the key that made a good signature is trusted, to follow its name.
QString trustedKeyNote(const iso::TrustedKeyStore& store, const iso::pgp::SignatureVerdict& verdict)
{
    if (const iso::BuiltInKey* key = builtInSigner(store, verdict)) {
        return QStringLiteral("a key built into the app for %1").arg(key->publisher);
    }
    return QStringLiteral("a key you trust");
}

// The tooltip lines on a good signature's key: its fingerprint, and for a
// built-in key where that fingerprint is published.
QString signingKeyToolTip(const iso::TrustedKeyStore& store, const iso::pgp::SignatureVerdict& verdict)
{
    QStringList lines;
    if (verdict.signer) {
        lines.append(QStringLiteral("Key fingerprint: %1").arg(iso::pgp::formatFingerprint(verdict.signerFingerprint)));
    } else if (!verdict.signerFingerprint.isEmpty()) {
        lines.append(QStringLiteral("Key fingerprint (SHA-256): %1")
                         .arg(iso::cosign::formatFingerprint(verdict.signerFingerprint)));
    }
    if (verdict.signedAt.isValid()) {
        lines.append(
            QStringLiteral("Signed on %1").arg(verdict.signedAt.toUTC().toString(QStringLiteral("yyyy-MM-dd"))));
    }
    if (const iso::BuiltInKey* key = builtInSigner(store, verdict)) {
        lines.append(QStringLiteral("Built into the app, as published at %1").arg(key->source));
    }
    return lines.join(QLatin1Char('\n'));
}

QLabel* fieldLabel(const QString& text)
{
    auto* label = new QLabel(text);
    label->setObjectName(QStringLiteral("fieldLabel"));
    return label;
}

QPushButton* styledButton(const QString& text, const char* variant)
{
    auto* button = new QPushButton(text);
    button->setProperty("variant", variant);
    button->setCursor(Qt::PointingHandCursor);
    return button;
}

void setupAlgorithmCombo(QComboBox* combo)
{
    combo->addItem(QStringLiteral("Auto (detect from checksum)"), AutoAlgorithm);
    const auto hashes = iso::supportedHashes();
    for (const QString& name : iso::supportedHashNames()) {
        const iso::HashDetails& details = hashes.value(name);
        const QString display = details.legacy ? QStringLiteral("%1 (legacy)").arg(name) : name;
        combo->addItem(display, name);
    }
    combo->setCursor(Qt::PointingHandCursor);
    auto* algorithmView = new QListView(combo);
    algorithmView->setFrameShape(QFrame::NoFrame);
    combo->setView(algorithmView);
    for (int i = 0; i < combo->count(); ++i) {
        combo->setItemData(i, QSize(0, 32), Qt::SizeHintRole);
    }
    if (QWidget* popup = algorithmView->parentWidget()) {
        popup->setObjectName(QStringLiteral("comboPopup"));
        popup->setWindowFlag(Qt::FramelessWindowHint, true);
        popup->setWindowFlag(Qt::NoDropShadowWindowHint, true);
        popup->setAttribute(Qt::WA_TranslucentBackground, true);
        popup->setStyleSheet(QStringLiteral("QWidget#comboPopup { background: transparent; }"));
    }
}

QString formatByteSize(qint64 bytes)
{
    static const char* suffixes[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int suffixIndex = 0;
    while (value >= 1024.0 && suffixIndex < 4) {
        value /= 1024.0;
        ++suffixIndex;
    }

    if (suffixIndex == 0) {
        return QStringLiteral("%1 B").arg(bytes);
    }
    return QStringLiteral("%1 %2").arg(
        QString::number(value, 'f', suffixIndex >= 3 ? 2 : 1), QString::fromLatin1(suffixes[suffixIndex]));
}

QString formatProgressDetail(qint64 bytesRead, qint64 totalBytes, double bytesPerSecond = -1.0)
{
    if (totalBytes <= 0) {
        return QStringLiteral("%1 read").arg(formatByteSize(bytesRead));
    }

    const int percent = static_cast<int>((bytesRead * 100) / totalBytes);
    QString detail =
        QStringLiteral("%1 / %2 (%3%)").arg(formatByteSize(bytesRead), formatByteSize(totalBytes)).arg(percent);

    if (bytesPerSecond > 0.0) {
        detail += QStringLiteral(" · %1/s").arg(formatByteSize(static_cast<qint64>(bytesPerSecond)));
        if (bytesRead < totalBytes) {
            const qint64 remaining = totalBytes - bytesRead;
            const int secondsLeft = static_cast<int>(remaining / bytesPerSecond);
            if (secondsLeft < 60) {
                detail += QStringLiteral(" · ~%1s left").arg(qMax(1, secondsLeft));
            } else {
                detail += QStringLiteral(" · ~%1m left").arg((secondsLeft + 59) / 60);
            }
        }
    }

    return detail;
}

class DropTargetEventFilter : public QObject {
  public:
    DropTargetEventFilter(MainWindow* window, QWidget* targetSection)
        : QObject(targetSection), window_(window), targetSection_(targetSection)
    {
    }

  protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        Q_UNUSED(watched);
        switch (event->type()) {
        case QEvent::DragEnter:
            window_->handleSectionDragEnter(static_cast<QDragEnterEvent*>(event), targetSection_);
            return true;
        case QEvent::DragMove:
            window_->handleSectionDragMove(static_cast<QDragMoveEvent*>(event), targetSection_);
            return true;
        case QEvent::Drop:
            window_->handleSectionDrop(static_cast<QDropEvent*>(event), targetSection_);
            return true;
        default:
            return QObject::eventFilter(watched, event);
        }
    }

  private:
    MainWindow* window_ = nullptr;
    QWidget* targetSection_ = nullptr;
};

constexpr int ProgressBarScale = 1000;

// Weight given to the newest throughput sample when updating the running average.
constexpr double ThroughputSmoothing = 0.25;

int progressBarValueForBytes(qint64 bytesRead, qint64 totalBytes)
{
    if (totalBytes <= 0) {
        return 0;
    }
    const qint64 scaled = (bytesRead * ProgressBarScale) / totalBytes;
    return static_cast<int>(qMin(scaled, static_cast<qint64>(ProgressBarScale)));
}

// `pasteHandler` replaces QLineEdit::paste for the menu's Paste entry.
void addLineEditContextMenu(QLineEdit* edit, bool readOnlyMenu = false, std::function<void()> pasteHandler = {})
{
    edit->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(
        edit, &QLineEdit::customContextMenuRequested, edit, [edit, readOnlyMenu, pasteHandler](const QPoint& position) {
            QMenu menu(edit);
            if (!readOnlyMenu) {
                menu.addAction(QStringLiteral("Cut"), edit, &QLineEdit::cut);
            }
            menu.addAction(QStringLiteral("Copy"), edit, &QLineEdit::copy);
            if (!readOnlyMenu) {
                if (pasteHandler) {
                    menu.addAction(QStringLiteral("Paste"), edit, pasteHandler);
                } else {
                    menu.addAction(QStringLiteral("Paste"), edit, &QLineEdit::paste);
                }
            }
            menu.addSeparator();
            menu.addAction(QStringLiteral("Select All"), edit, &QLineEdit::selectAll);
            menu.exec(edit->mapToGlobal(position));
        });
}

// Routes the platform's paste shortcut (Ctrl+V, Shift+Insert, Cmd+V) to a
// handler of our own, so pasted text can be cleaned up before it lands.
class PasteInterceptor : public QObject {
  public:
    PasteInterceptor(QObject* parent, std::function<void()> onPaste) : QObject(parent), onPaste_(std::move(onPaste)) {}

  protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->matches(QKeySequence::Paste)) {
            onPaste_();
            return true;
        }
        return QObject::eventFilter(watched, event);
    }

  private:
    std::function<void()> onPaste_;
};

QString readingsLabel(const iso::ParsedChecksum& checksum)
{
    return (QStringList{checksum.algorithm} + checksum.alternatives).join(QStringLiteral(" or "));
}

QString entryReference(const iso::ParsedChecksum& entry)
{
    return entry.filename.isEmpty() ? QStringLiteral("line %1").arg(entry.lineNumber)
                                    : QStringLiteral("line %1 (%2)").arg(entry.lineNumber).arg(entry.filename);
}

} // namespace

MainWindow::MainWindow(iso::Theme initialTheme, QWidget* parent) : QMainWindow(parent), currentTheme(initialTheme)
{
    setWindowTitle(withBuildLabel(QStringLiteral("ISO Integrity Check")));
    setMinimumSize(820, 600);
    setAcceptDrops(true);
    buildUi();
    setupShortcuts();
    setupContextMenus();
    setupDragAndDrop();
    loadSettings();
    applyCurrentTheme();

    connect(
        &verificationController,
        &VerificationController::progressUpdated,
        this,
        [this](quint64 jobToken, qint64 bytesRead) {
            if (jobToken != activeJobToken) {
                return;
            }
            updateProgress(bytesRead);
        });
    connect(
        &verificationController,
        &VerificationController::finished,
        this,
        [this](quint64 jobToken, const iso::VerificationResult& result) { finishVerification(result, jobToken); });

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    if (auto* hints = QApplication::styleHints()) {
        connect(hints, &QStyleHints::colorSchemeChanged, this, [this]() {
            if (currentTheme == iso::Theme::System) {
                applyCurrentTheme();
            }
        });
    }
#endif
}

void MainWindow::buildUi()
{
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* central = new QWidget;
    auto* mainLayout = new QVBoxLayout(central);
    mainLayout->setContentsMargins(28, 24, 28, 20);
    mainLayout->setSpacing(16);

    mainLayout->addLayout(buildHeaderLayout());
    mainLayout->addWidget(buildFileSection());
    mainLayout->addWidget(buildInputSection());
    mainLayout->addLayout(buildActionLayout());
    mainLayout->addWidget(buildResultSection());
    mainLayout->addWidget(buildComputedSection());
    mainLayout->addWidget(buildFooterWarning());
    mainLayout->addStretch();

    scroll->setWidget(central);
    setCentralWidget(scroll);
    refreshStatusBadge();
}

void MainWindow::setupShortcuts()
{
    auto* browseIsoShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+O")), this);
    connect(browseIsoShortcut, &QShortcut::activated, this, &MainWindow::browseIsoFile);

    auto* importChecksumShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+O")), this);
    connect(importChecksumShortcut, &QShortcut::activated, this, &MainWindow::browseChecksumFile);

    auto* verifyShortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_Return), this);
    connect(verifyShortcut, &QShortcut::activated, this, &MainWindow::onVerifyOrCancelClicked);

    auto* cancelShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), this);
    connect(cancelShortcut, &QShortcut::activated, this, [this]() {
        if (verificationRunning) {
            cancelVerification();
        }
    });
}

void MainWindow::setupContextMenus()
{
    addLineEditContextMenu(fileEdit, true);
    addLineEditContextMenu(expectedEdit, false, [this]() { pasteExpectedChecksum(); });
    expectedEdit->installEventFilter(new PasteInterceptor(expectedEdit, [this]() { pasteExpectedChecksum(); }));
    addLineEditContextMenu(computedEdit);
}

void MainWindow::setupDragAndDrop()
{
    if (fileSection) {
        fileSection->setAcceptDrops(true);
        fileSection->installEventFilter(new DropTargetEventFilter(this, fileSection));
    }
    if (inputSection) {
        inputSection->setAcceptDrops(true);
        inputSection->installEventFilter(new DropTargetEventFilter(this, inputSection));
    }
}

void MainWindow::loadSettings()
{
    appSettings = iso::loadAppSettings();
    if (!appSettings.geometry.isEmpty()) {
        restoreGeometry(appSettings.geometry);
    }
}

void MainWindow::saveSettings()
{
    appSettings.theme = currentTheme;
    appSettings.geometry = saveGeometry();
    iso::saveAppSettings(appSettings);
}

QLayout* MainWindow::buildHeaderLayout()
{
    auto* header = new QGridLayout();
    header->setHorizontalSpacing(12);

    auto* title = new QLabel(QStringLiteral("ISO Integrity Check"));
    title->setObjectName(QStringLiteral("title"));
    auto* subtitle =
        new QLabel(QStringLiteral("Verify ISO downloads with SHA256, SHA512, BLAKE2b, SHA1, or MD5 checksums."));
    subtitle->setObjectName(QStringLiteral("subtitle"));

    auto* headerButtons = new QHBoxLayout();
    headerButtons->setSpacing(6);
    themeButton = styledButton(themeButtonText(currentTheme), "text");
    connect(themeButton, &QPushButton::clicked, this, &MainWindow::toggleTheme);
    // Kept in a menu rather than on a card: it changes how the file is read, not
    // what is verified, and the cards are for the task itself.
    optionsButton = styledButton(QStringLiteral("Options"), "text");
    optionsButton->setAccessibleName(QStringLiteral("Options"));
    connect(optionsButton, &QPushButton::clicked, this, &MainWindow::showOptionsMenu);
    auto* aboutButton = styledButton(QStringLiteral("About"), "text");
    connect(aboutButton, &QPushButton::clicked, this, &MainWindow::showAbout);
    clearButton = styledButton(QStringLiteral("Clear"), "text");
    connect(clearButton, &QPushButton::clicked, this, &MainWindow::clearAll);
    headerButtons->addWidget(clearButton);
    headerButtons->addWidget(themeButton);
    headerButtons->addWidget(optionsButton);
    headerButtons->addWidget(aboutButton);

    header->addWidget(title, 0, 0);
    header->addLayout(headerButtons, 0, 1, Qt::AlignRight | Qt::AlignTop);
    header->addWidget(subtitle, 1, 0, 1, 2);
    header->setColumnStretch(0, 1);
    return header;
}

QWidget* MainWindow::buildFileSection()
{
    fileSection = card(QStringLiteral("ISO file"));
    auto* fileLayout = new QGridLayout(fileSection);
    fileLayout->setSpacing(10);
    fileEdit = new QLineEdit();
    fileEdit->setReadOnly(true);
    fileEdit->setPlaceholderText(QStringLiteral("Select an ISO or disk image to verify, or drag and drop one here"));
    fileEdit->setAccessibleName(QStringLiteral("ISO file path"));
    fileEdit->setAccessibleDescription(QStringLiteral("Path to the ISO file to verify"));
    browseIsoButton = styledButton(QStringLiteral("&Browse..."), "secondary");
    connect(browseIsoButton, &QPushButton::clicked, this, &MainWindow::browseIsoFile);
    // Says who signed the image, when a signature over it is next to it.
    // Plain text: a key's name is whatever its owner typed into it.
    imageSignatureLabel = new QLabel;
    imageSignatureLabel->setObjectName(QStringLiteral("footnote"));
    imageSignatureLabel->setTextFormat(Qt::PlainText);
    imageSignatureLabel->setWordWrap(true);
    imageSignatureLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    imageSignatureLabel->setAccessibleName(QStringLiteral("Image signature"));
    imageSignatureLabel->setVisible(false);
    imageSignatureKeyButton = styledButton(QStringLiteral("Add publisher key..."), "secondary");
    imageSignatureKeyButton->setAccessibleName(QStringLiteral("Add image signing key"));
    imageSignatureKeyButton->setToolTip(
        QStringLiteral("Choose the publisher's public key file, an OpenPGP key or a cosign.pub, to confirm the image "
                       "is theirs."));
    imageSignatureKeyButton->setVisible(false);
    connect(imageSignatureKeyButton, &QPushButton::clicked, this, &MainWindow::addImageSignatureKey);
    auto* signatureRow = new QHBoxLayout;
    signatureRow->setSpacing(12);
    signatureRow->addWidget(imageSignatureLabel, 1);
    signatureRow->addWidget(imageSignatureKeyButton, 0, Qt::AlignTop);
    fileLayout->addWidget(fileEdit, 0, 0);
    fileLayout->addWidget(browseIsoButton, 0, 1);
    fileLayout->addLayout(signatureRow, 1, 0, 1, 2);
    fileLayout->setColumnStretch(0, 1);
    return fileSection;
}

QWidget* MainWindow::buildInputSection()
{
    inputSection = card(QStringLiteral("Verification input"));
    auto* inputLayout = new QGridLayout(inputSection);
    inputLayout->setHorizontalSpacing(12);
    inputLayout->setVerticalSpacing(12);
    algorithmCombo = new QComboBox();
    setupAlgorithmCombo(algorithmCombo);
    algorithmCombo->setAccessibleName(QStringLiteral("Hash type"));
    algorithmCombo->setToolTip(
        QStringLiteral("Auto reads the expected checksum's length to pick the hash type for you, so\n"
                       "you do not need to know which one the vendor published — and computes only\n"
                       "that type, at the speed of picking it yourself.\n"
                       "SHA512 and BLAKE2b checksums are the same length, so for those it checks\n"
                       "both in the same read unless the checksum file says which it is.\n"
                       "With no checksum pasted it computes SHA256 and SHA512, so one pasted after\n"
                       "the run usually verifies without re-reading the file."));
    expectedEdit = new QLineEdit();
    expectedEdit->setPlaceholderText(QStringLiteral("Paste the expected checksum, or the whole line it is on"));
    expectedEdit->setAccessibleName(QStringLiteral("Expected checksum"));
    expectedEdit->setAccessibleDescription(QStringLiteral("Official checksum to compare against the computed hash"));
    connect(expectedEdit, &QLineEdit::textChanged, this, [this]() {
        updateExpectedValidation(true);
        // The signature speaks for the file's checksum, not for one typed over it.
        updateSignatureLabel();
        // Only Auto re-resolves as the text changes; a fixed hash type does not.
        if (isAutoAlgorithm()) {
            refreshComputedFromCache();
        }
    });
    connect(expectedEdit, &QLineEdit::textEdited, this, &MainWindow::onExpectedEdited);
    connect(algorithmCombo, &QComboBox::currentTextChanged, this, &MainWindow::onAlgorithmChanged);
    expectedHintLabel = new QLabel;
    expectedHintLabel->setObjectName(QStringLiteral("footnote"));
    expectedHintLabel->setWordWrap(true);
    importButton = styledButton(QStringLiteral("Import checksum file..."), "secondary");
    connect(importButton, &QPushButton::clicked, this, &MainWindow::browseChecksumFile);
    // Says who published the checksum, when the file it came from is signed.
    // Plain text: a key's name is whatever its owner typed into it.
    signatureLabel = new QLabel;
    signatureLabel->setObjectName(QStringLiteral("footnote"));
    signatureLabel->setTextFormat(Qt::PlainText);
    signatureLabel->setWordWrap(true);
    signatureLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    signatureLabel->setAccessibleName(QStringLiteral("Checksum file signature"));
    signatureLabel->setVisible(false);
    signatureKeyButton = styledButton(QStringLiteral("Add publisher key..."), "secondary");
    signatureKeyButton->setAccessibleName(QStringLiteral("Add publisher key"));
    signatureKeyButton->setToolTip(
        QStringLiteral("Choose the publisher's public key file, to confirm the checksum file is theirs."));
    signatureKeyButton->setVisible(false);
    connect(signatureKeyButton, &QPushButton::clicked, this, &MainWindow::addPublisherKey);
    inputLayout->addWidget(fieldLabel(QStringLiteral("Hash type")), 0, 0);
    inputLayout->addWidget(algorithmCombo, 0, 1);
    inputLayout->addWidget(importButton, 0, 2, Qt::AlignRight);
    inputLayout->addWidget(fieldLabel(QStringLiteral("Expected checksum")), 1, 0);
    inputLayout->addWidget(expectedEdit, 1, 1, 1, 2);
    inputLayout->addWidget(expectedHintLabel, 2, 1, 1, 2);
    // One row across both columns, so the text takes the button's room while
    // the button is hidden.
    auto* signatureRow = new QHBoxLayout;
    signatureRow->setSpacing(12);
    signatureRow->addWidget(signatureLabel, 1);
    signatureRow->addWidget(signatureKeyButton, 0, Qt::AlignTop);
    inputLayout->addLayout(signatureRow, 3, 1, 1, 2);
    inputLayout->setColumnStretch(1, 1);
    // Auto is the default because it needs no prior knowledge of which hash the
    // download's checksum is: it works that out from the checksum itself.
    setAlgorithm(AutoAlgorithm);
    return inputSection;
}

QLayout* MainWindow::buildActionLayout()
{
    auto* actionLayout = new QGridLayout();
    actionLayout->setHorizontalSpacing(14);
    progressBar = new QProgressBar();
    progressBar->setRange(0, 1);
    progressBar->setValue(0);
    progressBar->setTextVisible(true);
    progressBar->setMinimumHeight(28);
    progressBar->setAccessibleName(QStringLiteral("Verification progress"));
    verifyButton = styledButton(QStringLiteral("Calculate / Verify"), "primary");
    verifyButton->setMinimumHeight(40);
    verifyButton->setAccessibleName(QStringLiteral("Calculate or verify checksum"));
    connect(verifyButton, &QPushButton::clicked, this, &MainWindow::onVerifyOrCancelClicked);
    actionLayout->addWidget(progressBar, 0, 0);
    actionLayout->addWidget(verifyButton, 0, 1);
    actionLayout->setColumnStretch(0, 1);
    return actionLayout;
}

QWidget* MainWindow::buildResultSection()
{
    auto* resultBox = card(QStringLiteral("Result"));
    auto* resultLayout = new QVBoxLayout(resultBox);
    resultLayout->setSpacing(10);
    statusLabel = new QLabel(QStringLiteral("Select an ISO file, then paste or import a checksum."));
    statusLabel->setObjectName(QStringLiteral("statusBadge"));
    statusLabel->setTextFormat(Qt::PlainText);
    statusLabel->setWordWrap(true);
    statusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
    statusLabel->setAccessibleName(QStringLiteral("Verification status"));
    detailLabel = new QLabel(QStringLiteral("Ready"));
    detailLabel->setObjectName(QStringLiteral("footnote"));
    // File names and key names are shown here, and either could look like markup.
    detailLabel->setTextFormat(Qt::PlainText);
    detailLabel->setWordWrap(true);
    detailLabel->setAccessibleName(QStringLiteral("Verification details"));
    mismatchDetailView = new QTextEdit;
    mismatchDetailView->setObjectName(QStringLiteral("mismatchDetail"));
    mismatchDetailView->setReadOnly(true);
    mismatchDetailView->setFrameShape(QFrame::NoFrame);
    mismatchDetailView->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    mismatchDetailView->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    mismatchDetailView->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    mismatchDetailView->document()->setDocumentMargin(0);
    mismatchDetailView->setFixedHeight(0);
    mismatchDetailView->setVisible(false);
    resultLayout->addWidget(statusLabel, 0, Qt::AlignTop);
    resultLayout->addWidget(detailLabel, 0, Qt::AlignTop);
    resultLayout->addWidget(mismatchDetailView, 0, Qt::AlignTop);
    return resultBox;
}

QWidget* MainWindow::buildComputedSection()
{
    auto* computedBox = card(QStringLiteral("Computed checksum"));
    auto* computedLayout = new QVBoxLayout(computedBox);
    computedLayout->setSpacing(10);
    computedEdit = new QLineEdit();
    computedEdit->setReadOnly(true);
    computedEdit->setPlaceholderText(QStringLiteral("The computed checksum will appear here"));
    computedEdit->setAccessibleName(QStringLiteral("Computed checksum"));
    auto* copyButton = styledButton(QStringLiteral("Copy computed checksum"), "secondary");
    connect(copyButton, &QPushButton::clicked, this, &MainWindow::copyComputedHash);
    computedLayout->addWidget(computedEdit);
    computedLayout->addWidget(copyButton, 0, Qt::AlignRight);
    return computedBox;
}

QWidget* MainWindow::buildFooterWarning()
{
    auto* warning = new QLabel(QStringLiteral("Only trust checksums from the official operating system or vendor "
                                              "download page. SHA1 and MD5 are legacy options."));
    warning->setObjectName(QStringLiteral("footnote"));
    warning->setWordWrap(true);
    return warning;
}

void MainWindow::browseIsoFile()
{
    const QString selected = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("Choose ISO or disk image"),
        iso::browseStartDirectory(appSettings.lastIsoDir),
        QStringLiteral("ISO and disk images (%1);;All files (*)")
            .arg(iso::imageFileNameFilters().join(QLatin1Char(' '))));
    if (!selected.isEmpty()) {
        // Picked by hand, so whatever it is, it is what the user wants checked.
        trySetIsoFile(selected, true);
    }
}

void MainWindow::rejectWrongFileType(const QString& path, const QString& expectedDescription)
{
    QMessageBox::warning(
        this,
        QStringLiteral("Unsupported file type"),
        QStringLiteral("\"%1\" is not accepted for this field.\n\nExpected: %2.")
            .arg(QFileInfo(path).fileName(), expectedDescription));
}

bool MainWindow::trySetIsoFile(const QString& path, bool anyFileType)
{
    if (!anyFileType && !isImagePath(path)) {
        rejectWrongFileType(path, ImageTypeDescription);
        return false;
    }

    const QFileInfo info(path);
    if (!info.exists() || !info.isFile()) {
        QMessageBox::warning(
            this, QStringLiteral("ISO file"), QStringLiteral("The selected path is not an existing file."));
        return false;
    }

    setIsoFile(path);
    appSettings.lastIsoDir = QFileInfo(path).absolutePath();
    saveSettings();
    return true;
}

void MainWindow::setIsoFile(const QString& path)
{
    fileEdit->setText(path);
    fileEdit->setToolTip(path);
    // Any previously computed hash described a different file; leaving it on
    // screen under the new filename would misrepresent it.
    setComputedHash({});
    clearMismatchHighlight();
    findImageSignatureFor(path);

    // A checksum file found next to the previous ISO says nothing about one
    // in another folder, or one it does not list. One the user imported stays,
    // as before.
    if (importedListingDiscovered && currentImportedChecksum().has_value() && !importedListing.isEmpty()) {
        bool listsIso = false;
        if (QFileInfo(importedListingPath).absolutePath() == QFileInfo(path).absolutePath()) {
            try {
                listsIso = iso::selectChecksumEntry(importedListing, path, importedUnsupported).entryMatch ==
                           iso::EntryMatch::MatchesIso;
            } catch (const std::exception&) {
                // Listed only under an algorithm that cannot be computed.
            }
        }
        if (!listsIso) {
            forgetImportedChecksum();
        }
    }

    // A listing imported before the ISO was chosen had no name to match, so it
    // fell back to its first entry. Now there is one, pick the ISO's own.
    const auto imported = currentImportedChecksum();
    if (imported.has_value() && !importedListing.isEmpty()) {
        try {
            const iso::ParsedChecksum selected = iso::selectChecksumEntry(importedListing, path, importedUnsupported);
            applyChecksumSelection(selected, importedListing, importedListingName, importedUnsupported);
            QString detail = QStringLiteral("Using %1 of %2.").arg(entryReference(selected), importedListingName);
            if (selected.entryMatch == iso::EntryMatch::OtherFile && importedListing.size() > 1) {
                detail += QStringLiteral(" It has no entry named %1, so every entry is checked after verifying.")
                              .arg(QFileInfo(path).fileName());
            }
            setStatus(
                iso::VerificationStatus::Generated,
                selected.entryMatch == iso::EntryMatch::OtherFile
                    ? QStringLiteral("ISO selected, but the imported checksum file has no entry for it.")
                    : QStringLiteral("ISO selected. The imported checksum was matched to it."),
                detail);
        } catch (const std::exception& error) {
            // The value on screen was picked without this ISO's name, and the
            // file's only entry for it cannot be computed: it is not left in place.
            const QString source = importedListingName;
            forgetImportedChecksum();
            expectedEdit->clear();
            setStatus(
                iso::VerificationStatus::Error,
                QStringLiteral("The imported checksum file has no usable entry for this ISO."),
                QStringLiteral("%1: %2").arg(source, QString::fromUtf8(error.what())));
        }
    } else if (expectedEdit->text().trimmed().isEmpty() && appSettings.findChecksumFiles && discoverChecksumFor(path)) {
        // It reported what it found.
    } else if (imageSignature && !imageSignature->problem) {
        const iso::ImageSignaturePreview preview =
            iso::previewImageSignature(*imageSignature, iso::TrustedKeys::from(trustedKeys));
        const QString name = QFileInfo(imageSignature->path).fileName();
        setStatus(
            iso::VerificationStatus::Generated,
            QStringLiteral("ISO selected, and its signature found next to it."),
            !preview.settled ? QStringLiteral("Calculate / Verify checks %1 while reading the ISO, so no checksum is "
                                              "needed.")
                                   .arg(name)
            : preview.settled->status == iso::pgp::SignatureStatus::UnknownKey
                ? QStringLiteral("Add the publisher's key to check %1, or paste or import the matching checksum.")
                      .arg(name)
                : QStringLiteral("Paste or import the matching checksum."));
    } else {
        setStatus(
            iso::VerificationStatus::Generated, QStringLiteral("ISO selected. Paste or import the matching checksum."));
    }
    updateExpectedValidation();
}

void MainWindow::browseChecksumFile()
{
    const QString selected = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("Choose checksum file"),
        iso::browseStartDirectory(appSettings.lastChecksumDir),
        QStringLiteral("Checksum files (*.sha256 *.sha512 *.b2 *.sha1 *.md5 *.sha256sum *.sha512sum *.txt *SUMS *sums "
                       "*sum *CHECKSUM* *.DIGESTS *.asc);;All files (*)"));
    if (!selected.isEmpty()) {
        // The content decides from here: an unrelated file fails to parse with
        // a message saying so, and oversized ones are refused before reading.
        tryImportChecksumFile(selected, true);
    }
}

bool MainWindow::tryImportChecksumFile(const QString& path, bool anyFileType)
{
    if (!anyFileType && !isChecksumPath(path)) {
        rejectWrongFileType(path, ChecksumTypeDescription);
        return false;
    }

    const QFileInfo info(path);
    if (!info.exists() || !info.isFile()) {
        QMessageBox::warning(
            this, QStringLiteral("Checksum file"), QStringLiteral("The selected path is not an existing file."));
        return false;
    }

    importChecksumFile(path);
    appSettings.lastChecksumDir = QFileInfo(path).absolutePath();
    saveSettings();
    return true;
}

void MainWindow::importChecksumFile(const QString& path)
{
    try {
        const QString isoPath = fileEdit->text();
        const iso::ChecksumListing file = iso::readChecksumListing(path);
        const QList<iso::ParsedChecksum>& listing = file.entries;
        const iso::ParsedChecksum parsed = iso::selectChecksumEntry(listing, isoPath, file.unsupported);
        const QString source = QFileInfo(path).fileName();
        applyChecksumSelection(parsed, listing, source, file.unsupported);
        setListingFile(file, false);

        QString detail =
            QStringLiteral("Imported %1 from %2, %3.").arg(readingsLabel(parsed), source, entryReference(parsed));
        const bool otherFile = parsed.entryMatch == iso::EntryMatch::OtherFile;
        if (otherFile) {
            detail += listing.size() > 1
                          ? QStringLiteral(" It has no entry named %1, so every entry is checked after verifying.")
                                .arg(QFileInfo(isoPath).fileName())
                          : QStringLiteral(" If you renamed the download, check that this is the file the checksum "
                                           "is for.");
        }
        if (listingSignatureIsBad()) {
            setStatus(
                iso::VerificationStatus::Error,
                QStringLiteral("Checksum imported, but its signature is not valid."),
                QStringLiteral("%1 %2").arg(detail, listingSignature->verdict.message));
        } else {
            setStatus(
                iso::VerificationStatus::Generated,
                otherFile ? QStringLiteral("Checksum imported, but the file has no entry for this ISO.")
                          : QStringLiteral("Checksum imported."),
                detail);
        }
        updateExpectedValidation();
    } catch (const std::exception& error) {
        QMessageBox::critical(this, QStringLiteral("Checksum file"), QString::fromUtf8(error.what()));
        setStatus(
            iso::VerificationStatus::Error,
            QStringLiteral("Checksum file could not be imported."),
            QString::fromUtf8(error.what()));
    }
}

// Text copied from a download page is often more than the checksum: the whole
// `sha256sum` line, a BSD-style line, a few lines of a SUMS file, or the
// checksum broken into groups. Pasting any of those keeps just the checksum
// (for this ISO, when there are several). A bare checksum, or text with no
// checksum in it, pastes exactly as QLineEdit always has.
void MainWindow::pasteExpectedChecksum()
{
    const QString text = QApplication::clipboard()->text();
    std::optional<iso::ParsedChecksum> extracted;
    try {
        extracted = iso::extractChecksum(text, fileEdit->text());
    } catch (const std::exception&) {
        // An algorithm that cannot be computed: pasted as it is, and
        // updateExpectedValidation() names it under the field.
    }
    if (!extracted.has_value() || extracted->checksum == text.trimmed().toLower()) {
        expectedEdit->paste();
        return;
    }

    clearListingFile();
    applyChecksumSelection(*extracted, iso::parseChecksumEntries(text), QStringLiteral("the pasted text"));
    QString detail = extracted->filename.isEmpty()
                         ? QStringLiteral("Kept the %1 checksum from the pasted text.").arg(readingsLabel(*extracted))
                         : QStringLiteral("Kept the %1 checksum for %2 from the pasted text.")
                               .arg(readingsLabel(*extracted), extracted->filename);
    setStatus(iso::VerificationStatus::Generated, QStringLiteral("Checksum pasted."), detail);
}

// A checksum that arrived some other way than a paste the window intercepted,
// such as text dragged into the field or typed: a whole "<hash>  <file>" line,
// "SHA256: <hash>", or a digest split into groups. Reduced to the checksum so it
// validates, as a paste would be.
void MainWindow::onExpectedEdited(const QString& text)
{
    static const QRegularExpression bareHex(QStringLiteral("^[0-9a-fA-F]*$"));
    if (bareHex.match(text.trimmed()).hasMatch()) {
        return;
    }

    std::optional<iso::ParsedChecksum> extracted;
    try {
        extracted = iso::extractChecksum(text, fileEdit->text());
    } catch (const std::exception&) {
        // An unsupported algorithm: updateExpectedValidation() says which.
        return;
    }
    if (!extracted.has_value()) {
        return;
    }

    // Deferred, because replacing the text from inside textEdited leaves
    // QLineEdit finishing the edit with the string it started from.
    const iso::ParsedChecksum parsed = *extracted;
    QMetaObject::invokeMethod(
        this,
        [this, parsed, original = text]() {
            if (!expectedEdit || expectedEdit->text() != original) {
                return;
            }
            // A line typed over the imported one is not what the file's
            // signature vouches for.
            clearListingFile();
            applyChecksumSelection(parsed, iso::parseChecksumEntries(original), QStringLiteral("the entered text"));
            if (parsed.entryMatch == iso::EntryMatch::OtherFile) {
                detailLabel->setText(
                    QStringLiteral("The entered line is for %1, not %2. Check that it is the right checksum.")
                        .arg(parsed.filename, QFileInfo(fileEdit->text()).fileName()));
            }
        },
        Qt::QueuedConnection);
}

// Puts a checksum from a listing (a file, or pasted text) in the expected field
// and remembers where it came from.
void MainWindow::applyChecksumSelection(
    const iso::ParsedChecksum& selected,
    const QList<iso::ParsedChecksum>& listing,
    const QString& sourceName,
    const QList<iso::ParsedChecksum>& unsupported)
{
    // Set before the text, so the validation it triggers already knows which
    // algorithm the checksum is.
    importedChecksum = selected;
    importedListing = listing;
    importedUnsupported = unsupported;
    importedListingName = sourceName;

    // Auto already resolves to whatever the import turned up, so an import
    // must not quietly drag the user off their Auto selection.
    if (!isAutoAlgorithm()) {
        setAlgorithm(selected.algorithm);
    }
    if (iso::normalizeChecksum(expectedEdit->text()) != selected.checksum) {
        // Through the edit's undo stack, unlike setText(), so Ctrl+Z restores
        // what was there before.
        expectedEdit->selectAll();
        expectedEdit->insert(selected.checksum);
    }
}

std::optional<iso::ParsedChecksum> MainWindow::currentImportedChecksum() const
{
    if (!importedChecksum.has_value() || !expectedEdit ||
        iso::normalizeChecksum(expectedEdit->text()) != importedChecksum->checksum) {
        return std::nullopt;
    }
    return importedChecksum;
}

void MainWindow::setListingFile(const iso::ChecksumListing& listing, bool discovered)
{
    importedListingPath = listing.path;
    importedListingData = listing.data;
    importedListingDiscovered = discovered;
    importedSignaturePath.clear();
    recheckListingSignature();
}

void MainWindow::clearListingFile()
{
    importedListingPath.clear();
    importedListingData.clear();
    importedListingDiscovered = false;
    importedSignaturePath.clear();
    listingSignature.reset();
    updateSignatureLabel();
}

// Drops a checksum that came from a file, and the file with it.
void MainWindow::forgetImportedChecksum()
{
    const bool showing = currentImportedChecksum().has_value();
    importedChecksum.reset();
    importedListing.clear();
    importedUnsupported.clear();
    importedListingName.clear();
    clearListingFile();
    if (showing) {
        expectedEdit->clear();
    }
}

// Fills in the ISO's checksum from a checksum file downloaded next to it, and
// says so. False when there is none.
bool MainWindow::discoverChecksumFor(const QString& isoPath)
{
    const std::optional<iso::DiscoveredChecksum> found = iso::findChecksumFileFor(isoPath);
    if (!found.has_value()) {
        return false;
    }

    const QString source = QFileInfo(found->listing.path).fileName();
    applyChecksumSelection(found->entry, found->listing.entries, source, found->listing.unsupported);
    setListingFile(found->listing, true);
    setStatus(
        iso::VerificationStatus::Generated,
        QStringLiteral("ISO selected, and its checksum found next to it."),
        QStringLiteral("Took the %1 checksum from %2 of %3, which is in the same folder.")
            .arg(readingsLabel(found->entry), entryReference(found->entry), source));
    return true;
}

// Checks the listing's signature again: against the keys trusted now, and the
// signature file as it is now. The listing's own bytes are the ones read when
// it was imported, since those are what its checksums came from.
void MainWindow::recheckListingSignature()
{
    if (importedListingPath.isEmpty()) {
        listingSignature.reset();
    } else {
        listingSignature = iso::checkListingSignature(
            importedListingPath,
            importedListingData,
            iso::TrustedKeys::from(trustedKeys).openPgp,
            importedSignaturePath);
    }
    updateSignatureLabel();
}

// Whether the expected checksum is the one read from the signed (or unsigned)
// file, so that what its signature says applies to it.
bool MainWindow::listingSignatureApplies() const
{
    return listingSignature.has_value() && !importedListingPath.isEmpty() && currentImportedChecksum().has_value();
}

// Whether the checksum in use comes from a file whose signature does not match
// it: someone changed the file, so none of its checksums can be relied on.
bool MainWindow::listingSignatureIsBad() const
{
    return listingSignatureApplies() && listingSignature->found &&
           listingSignature->verdict.status == iso::pgp::SignatureStatus::Invalid;
}

void MainWindow::updateSignatureLabel()
{
    if (!signatureLabel || !signatureKeyButton) {
        return;
    }

    if (!listingSignatureApplies()) {
        signatureLabel->clear();
        signatureLabel->setToolTip({});
        signatureLabel->setVisible(false);
        signatureKeyButton->setVisible(false);
        return;
    }

    const iso::Palette& palette = iso::paletteFor(iso::resolveColorScheme(currentTheme));
    const iso::ListingSignature& signature = *listingSignature;
    const iso::pgp::SignatureVerdict& verdict = signature.verdict;
    const QString name = QFileInfo(importedListingPath).fileName();
    QString text;
    QString toolTip;
    QColor color = palette.mutedText;
    bool offerKey = false;

    if (!signature.found) {
        text =
            QStringLiteral("No signature was found for %1, so its checksum shows the download is intact, but not who "
                           "published it.")
                .arg(name);
    } else {
        switch (verdict.status) {
        case iso::pgp::SignatureStatus::Valid:
            text = QStringLiteral("Signed by %1, %2, so this checksum is the publisher's own.")
                       .arg(signerName(verdict), trustedKeyNote(trustedKeys, verdict));
            toolTip = signingKeyToolTip(trustedKeys, verdict);
            color = palette.statusMatch;
            break;
        case iso::pgp::SignatureStatus::Invalid:
            text = QStringLiteral("The signature on %1 is not valid, so its checksums cannot be trusted. %2")
                       .arg(name, verdict.message);
            color = palette.statusError;
            break;
        case iso::pgp::SignatureStatus::UnknownKey: {
            // Kept on one line, to be read against the one the publisher lists.
            QString issuer = verdict.issuer;
            issuer.replace(QLatin1Char(' '), QChar(0x00A0));
            text =
                QStringLiteral("%1 is signed, but by a key you have not added (%2). If the publisher's website lists "
                               "this fingerprint, add their public key to confirm the checksum is genuine.")
                    .arg(name, issuer.isEmpty() ? QStringLiteral("it does not say which") : issuer);
            color = palette.statusInfo;
            offerKey = true;
            break;
        }
        case iso::pgp::SignatureStatus::Unsupported:
        case iso::pgp::SignatureStatus::Malformed:
            text = QStringLiteral("The signature on %1 cannot be checked. %2").arg(name, verdict.message);
            break;
        }
        if (!signature.clearsigned && !signature.signaturePath.isEmpty()) {
            const QString from = QStringLiteral("Signature: %1").arg(QDir::toNativeSeparators(signature.signaturePath));
            toolTip = toolTip.isEmpty() ? from : QStringLiteral("%1\n%2").arg(toolTip, from);
        }
    }

    signatureLabel->setText(text);
    signatureLabel->setToolTip(toolTip);
    signatureLabel->setStyleSheet(QStringLiteral("color: %1;").arg(color.name(QColor::HexRgb)));
    signatureLabel->setVisible(true);
    signatureKeyButton->setVisible(offerKey);
}

// A sentence for a matching result on what the checksum file's signature
// adds to it: whether the checksum the download matched is the publisher's.
QString MainWindow::signatureResultNote(const iso::VerificationResult& result) const
{
    if (result.status != iso::VerificationStatus::Match || !listingSignatureApplies() || !listingSignature->found) {
        return {};
    }

    const QString name = QFileInfo(importedListingPath).fileName();
    const iso::pgp::SignatureVerdict& verdict = listingSignature->verdict;
    switch (verdict.status) {
    case iso::pgp::SignatureStatus::Valid:
        return QStringLiteral("%1 carries a good signature from %2, %3.")
            .arg(name, signerName(verdict), trustedKeyNote(trustedKeys, verdict));
    case iso::pgp::SignatureStatus::UnknownKey:
        return QStringLiteral("%1 is signed by a key you have not added, so who published it is not yet confirmed.")
            .arg(name);
    case iso::pgp::SignatureStatus::Unsupported:
    case iso::pgp::SignatureStatus::Malformed:
        return QStringLiteral("%1's signature could not be checked, so who published it is not confirmed.").arg(name);
    case iso::pgp::SignatureStatus::Invalid:
        // presentResult() reports this itself.
        break;
    }
    return {};
}

void MainWindow::addPublisherKey()
{
    const QString startDirectory = importedListingPath.isEmpty()
                                       ? iso::browseStartDirectory(appSettings.lastChecksumDir)
                                       : QFileInfo(importedListingPath).absolutePath();
    const QString path = iso::chooseKeyFile(this, startDirectory);
    if (path.isEmpty()) {
        return;
    }
    const QString issuer = listingSignature ? listingSignature->verdict.issuer : QString{};
    if (iso::promptToTrustKeys(this, trustedKeys, path, issuer) > 0) {
        refreshAfterKeysChanged();
    }
}

void MainWindow::showTrustedKeys()
{
    iso::TrustedKeysDialog dialog(trustedKeys, this);
    dialog.exec();
    if (dialog.changed()) {
        refreshAfterKeysChanged();
    }
}

void MainWindow::refreshAfterKeysChanged()
{
    recheckListingSignature();
    updateImageSignatureLabel();
    // A result on screen is given again, when the file needs no re-reading:
    // the digests the image's signature is checked from are cached with it.
    if (!verificationRunning && computedEdit && !computedEdit->text().isEmpty()) {
        QStringList accepted;
        QStringList extras;
        currentRunPlan(accepted, extras);
        activeExpectedChecksum = expectedEdit->text();
        presentCachedAnswer(accepted, extras, false);
    }
}

void MainWindow::findImageSignatureFor(const QString& isoPath)
{
    imageSignature.reset();
    if (appSettings.findChecksumFiles) {
        if (const QString path = iso::findImageSignatureFile(isoPath); !path.isEmpty()) {
            imageSignature = iso::readImageSignature(path);
        }
    }
    updateImageSignatureLabel();
}

// A signature the user gave for an image: it signs the file it is named after,
// or, when that is not there, the ISO already chosen (a renamed download).
void MainWindow::useImageSignatureFile(const QString& signaturePath, const QString& signedPath)
{
    const QString current = fileEdit->text();
    const bool signsCurrent =
        !current.isEmpty() && QFileInfo(current).absoluteFilePath() == QFileInfo(signedPath).absoluteFilePath();
    if (!signsCurrent && QFileInfo(signedPath).isFile()) {
        if (!trySetIsoFile(signedPath, true)) {
            return;
        }
    } else if (current.isEmpty()) {
        QMessageBox::information(
            this,
            QStringLiteral("Signature"),
            QStringLiteral("Choose the image that \"%1\" signs first, then add the signature.")
                .arg(QFileInfo(signaturePath).fileName()));
        return;
    }

    imageSignature = iso::readImageSignature(signaturePath);
    updateImageSignatureLabel();
    const iso::ImageSignaturePreview preview =
        iso::previewImageSignature(*imageSignature, iso::TrustedKeys::from(trustedKeys));
    setStatus(
        iso::VerificationStatus::Generated,
        QStringLiteral("ISO signature added."),
        preview.settled ? preview.settled->message
                        : QStringLiteral("Calculate / Verify checks %1 while reading the ISO.")
                              .arg(QFileInfo(signaturePath).fileName()));
}

void MainWindow::clearImageSignature()
{
    imageSignature.reset();
    updateImageSignatureLabel();
}

bool MainWindow::imageSignatureDigestsCached(QList<QByteArray>* trailing) const
{
    if (!imageSignature) {
        return true;
    }
    const QStringList hashes = imageSignature->hashesNeeded();
    const QList<iso::TrailingDigestRequest> requests = imageSignature->trailingDigestsNeeded();
    if (hashes.isEmpty() && requests.isEmpty()) {
        return true;
    }
    const QString identity = currentFileIdentity();
    if (identity.isEmpty() || identity != cachedFileIdentity) {
        return false;
    }
    for (const QString& algorithm : hashes) {
        if (!cachedHashes.contains(algorithm)) {
            return false;
        }
    }
    for (const iso::TrailingDigestRequest& request : requests) {
        const auto found = cachedTrailingDigests.constFind(trailingDigestKey(request));
        if (found == cachedTrailingDigests.constEnd()) {
            return false;
        }
        if (trailing) {
            trailing->append(found.value());
        }
    }
    return true;
}

std::optional<iso::pgp::SignatureVerdict> MainWindow::imageSignatureVerdict() const
{
    if (!imageSignature) {
        return std::nullopt;
    }
    const iso::TrustedKeys keys = iso::TrustedKeys::from(trustedKeys);
    iso::ImageSignaturePreview preview = iso::previewImageSignature(*imageSignature, keys);
    if (preview.settled) {
        return preview.settled;
    }
    QList<QByteArray> trailing;
    if (!imageSignatureDigestsCached(&trailing)) {
        return std::nullopt;
    }
    return iso::checkImageSignature(*imageSignature, cachedHashes, trailing, keys);
}

void MainWindow::updateImageSignatureLabel()
{
    if (!imageSignatureLabel || !imageSignatureKeyButton) {
        return;
    }
    if (!imageSignature) {
        imageSignatureLabel->clear();
        imageSignatureLabel->setToolTip({});
        imageSignatureLabel->setVisible(false);
        imageSignatureKeyButton->setVisible(false);
        return;
    }

    const iso::Palette& palette = iso::paletteFor(iso::resolveColorScheme(currentTheme));
    const QString name = QFileInfo(imageSignature->path).fileName();
    QString text;
    QString toolTip = QStringLiteral("Signature: %1").arg(QDir::toNativeSeparators(imageSignature->path));
    QColor color = palette.mutedText;
    bool offerKey = false;

    if (const std::optional<iso::pgp::SignatureVerdict> verdict = imageSignatureVerdict(); !verdict) {
        const iso::ImageSignaturePreview preview =
            iso::previewImageSignature(*imageSignature, iso::TrustedKeys::from(trustedKeys));
        text = QStringLiteral("Calculate / Verify will check the signature in %1 against %2 while reading the ISO.")
                   .arg(name, preview.expectedSigner);
    } else {
        switch (verdict->status) {
        case iso::pgp::SignatureStatus::Valid:
            text = QStringLiteral("%1 is a good signature of this ISO from %2, %3, so the ISO is the publisher's own.")
                       .arg(name, signerName(*verdict), trustedKeyNote(trustedKeys, *verdict));
            toolTip = QStringLiteral("%1\n%2").arg(signingKeyToolTip(trustedKeys, *verdict), toolTip);
            color = palette.statusMatch;
            break;
        case iso::pgp::SignatureStatus::Invalid:
            text = QStringLiteral("%1 is not a valid signature of this ISO. %2").arg(name, verdict->message);
            color = palette.statusError;
            break;
        case iso::pgp::SignatureStatus::UnknownKey:
            if (imageSignature->format == iso::ImageSignatureFormat::OpenPgp) {
                // Kept on one line, to be read against the one the publisher lists.
                QString issuer = verdict->issuer;
                issuer.replace(QLatin1Char(' '), QChar(0x00A0));
                text = QStringLiteral("%1 signs this ISO, but with a key you have not added (%2). If the publisher's "
                                      "website lists this fingerprint, add their public key to check the ISO.")
                           .arg(name, issuer.isEmpty() ? QStringLiteral("it does not say which") : issuer);
            } else {
                text = QStringLiteral("%1: %2 If the publisher offers a cosign.pub key, add it to check the ISO.")
                           .arg(name, verdict->message);
            }
            color = palette.statusInfo;
            offerKey = true;
            break;
        case iso::pgp::SignatureStatus::Unsupported:
        case iso::pgp::SignatureStatus::Malformed:
            text = QStringLiteral("%1 cannot be checked. %2").arg(name, verdict->message);
            break;
        }
    }

    imageSignatureLabel->setText(text);
    imageSignatureLabel->setToolTip(toolTip);
    imageSignatureLabel->setStyleSheet(QStringLiteral("color: %1;").arg(color.name(QColor::HexRgb)));
    imageSignatureLabel->setVisible(true);
    imageSignatureKeyButton->setVisible(offerKey);
}

void MainWindow::addImageSignatureKey()
{
    if (!imageSignature) {
        return;
    }
    const QString path = iso::chooseKeyFile(this, QFileInfo(imageSignature->path).absolutePath());
    if (path.isEmpty()) {
        return;
    }
    const std::optional<iso::pgp::SignatureVerdict> verdict = imageSignatureVerdict();
    const QString issuer = verdict ? verdict->issuer : QString{};
    if (iso::promptToTrustKeys(this, trustedKeys, path, issuer, QStringLiteral("the ISO")) > 0) {
        refreshAfterKeysChanged();
    }
}

void MainWindow::onVerifyOrCancelClicked()
{
    if (verificationRunning) {
        cancelVerification();
        return;
    }
    startVerification();
}

void MainWindow::startVerification()
{
    const QString filePath = fileEdit->text();
    const QString expectedChecksum = expectedEdit->text();

    if (filePath.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("ISO file"), QStringLiteral("Choose an ISO file first."));
        return;
    }

    // The file type was settled when the file was chosen: a drop had to look
    // like an image, and a file picked by hand is whatever the user wants.
    const QFileInfo fileInfo(filePath);
    if (!fileInfo.exists() || !fileInfo.isFile()) {
        QMessageBox::warning(
            this, QStringLiteral("ISO file"), QStringLiteral("The selected path is not an existing file."));
        return;
    }

    if (listingSignatureApplies()) {
        // A key may have been added or removed, or the signature replaced.
        recheckListingSignature();
        if (listingSignatureIsBad()) {
            const QString name = QFileInfo(importedListingPath).fileName();
            setStatus(
                iso::VerificationStatus::Mismatch,
                QStringLiteral("The checksum file's signature is not valid."),
                QStringLiteral("%1 The ISO was not checked against %2, because its checksums cannot be trusted.")
                    .arg(listingSignature->verdict.message, name));
            return;
        }
    }

    QStringList accepted;
    QStringList extras;
    currentRunPlan(accepted, extras);
    const QString algorithm = accepted.first();

    // The image's signature is read again too, in case it was replaced. Its
    // digests are made even when no trusted key can have made it, so adding
    // the key afterwards needs no second read.
    QList<iso::TrailingDigestRequest> trailingRequests;
    if (imageSignature) {
        imageSignature = iso::readImageSignature(imageSignature->path);
        updateImageSignatureLabel();
        for (const QString& hash : imageSignature->hashesNeeded()) {
            if (!accepted.contains(hash) && !extras.contains(hash)) {
                extras.append(hash);
            }
        }
        trailingRequests = imageSignature->trailingDigestsNeeded();
    }

    activeExpectedChecksum = expectedChecksum;
    if (presentCachedAnswer(accepted, extras, true)) {
        return;
    }

    verificationFileSize = fileInfo.size();
    const bool checksSignature = imageSignature && !imageSignature->problem;
    activeVerificationSummary = QStringLiteral("Verifying: %1 (%2)%3...")
                                    .arg(
                                        fileInfo.fileName(),
                                        (accepted + extras).join(QStringLiteral(" + ")),
                                        checksSignature ? QStringLiteral(" and its signature") : QString{});

    const quint64 jobToken = nextJobToken();
    activeJobToken = jobToken;
    activeAlgorithm = algorithm;
    activeFileIdentity = currentFileIdentity();
    activeTrailingRequests = trailingRequests;

    setRunning(true);
    setStatus(iso::VerificationStatus::Generated, activeVerificationSummary, QString());
    setComputedHash({});
    clearMismatchHighlight();

    lastProgressBytes = 0;
    smoothedBytesPerSecond = -1.0;
    progressElapsedTimer.restart();

    if (verificationFileSize > 0) {
        // QProgressBar uses int for its range; scale to 0–1000 so files larger
        // than ~2 GB still show an accurate percentage via the custom format text.
        progressBar->setRange(0, ProgressBarScale);
        progressBar->setValue(0);
        progressBar->setFormat(formatProgressDetail(0, verificationFileSize));
    } else {
        progressBar->setRange(0, 0);
        progressBar->setFormat(QStringLiteral("Calculating..."));
    }

    verificationController.start(
        filePath,
        expectedChecksum,
        algorithm,
        verificationFileSize,
        jobToken,
        extras,
        appSettings.unbufferedReads ? iso::IoPolicy::Unbuffered : iso::IoPolicy::Buffered,
        accepted.mid(1),
        trailingRequests);
}

// Answers from digests an earlier run computed for this exact file (same path,
// size and modification time) when they settle the question, so a checksum
// pasted after a run is checked without re-reading a multi-gigabyte ISO. A
// match against any accepted algorithm settles it; a mismatch needs all of them.
// With requireExtras, the digests a run would compute alongside must be cached
// too, so answering from the cache never skips Auto's hedge or the image's
// signature.
bool MainWindow::presentCachedAnswer(const QStringList& accepted, const QStringList& extras, bool requireExtras)
{
    const QString identity = currentFileIdentity();
    if (accepted.isEmpty() || identity.isEmpty() || identity != cachedFileIdentity) {
        return false;
    }

    // Verify checks the image's signature as well, which needs its digests.
    if (requireExtras && !imageSignatureDigestsCached()) {
        return false;
    }

    const QString expected = iso::normalizeChecksum(expectedEdit->text());
    // A malformed checksum is for a run to report: it fails validation before
    // reading anything, so that costs nothing.
    if (!expected.isEmpty() && iso::validateExpectedChecksum(expected, accepted.first()).has_value()) {
        return false;
    }

    bool matched = false;
    for (const QString& algorithm : accepted) {
        if (!expected.isEmpty() && cachedHashes.value(algorithm) == expected) {
            matched = true;
            break;
        }
    }
    if (!matched) {
        QStringList needed = accepted;
        if (requireExtras && expected.isEmpty()) {
            needed += extras;
        }
        for (const QString& algorithm : needed) {
            if (!cachedHashes.contains(algorithm)) {
                return false;
            }
        }
    }

    activeExpectedChecksum = expectedEdit->text();
    presentResult(iso::compareChecksum(expected, accepted, cachedHashes), true);
    return true;
}

void MainWindow::cancelVerification()
{
    if (!verificationRunning) {
        return;
    }

    verificationController.cancel();
    setStatus(
        iso::VerificationStatus::Cancelled,
        QStringLiteral("Cancelling verification..."),
        QStringLiteral("Waiting for the current read to finish."));
}

void MainWindow::finishVerification(const iso::VerificationResult& result, quint64 jobToken)
{
    if (jobToken != activeJobToken) {
        return;
    }

    setRunning(false);
    cacheComputedHashes(result.computedHashes, activeFileIdentity, activeTrailingRequests, result.trailingDigests);
    presentResult(result, false);

    // A large ISO takes long enough that the user has often switched away.
    if (!isActiveWindow()) {
        QApplication::alert(this);
    }
}

void MainWindow::presentResult(const iso::VerificationResult& result, bool fromCache)
{
    // A hash cached from an earlier run can match a checksum whose file has a
    // bad signature, when the hash type is switched after importing it.
    if (result.status == iso::VerificationStatus::Match && listingSignatureIsBad()) {
        clearMismatchHighlight();
        setStatus(
            iso::VerificationStatus::Mismatch,
            QStringLiteral("The checksum file's signature is not valid."),
            QStringLiteral("The ISO matches the checksum in %1, but %1 was changed after it was signed, so that "
                           "checksum cannot be trusted. %2")
                .arg(QFileInfo(importedListingPath).fileName(), listingSignature->verdict.message));
        setComputedHash(result.computedHash);
        return;
    }

    iso::VerificationResult shown = result;

    // A checksum listing can still recognise a file it has no entry for by name.
    QString listingNote;
    iso::ParsedChecksum renamedEntry;
    if (const auto imported = currentImportedChecksum()) {
        listingNote = iso::reconcileWithListing(shown, *imported, importedListing, importedListingName, &renamedEntry);
        if (shown.status == iso::VerificationStatus::Match && result.status == iso::VerificationStatus::Mismatch) {
            // Show the entry it matched, so the two fields agree with the verdict.
            const QSignalBlocker blocker(expectedEdit);
            importedChecksum = renamedEntry;
            expectedEdit->setText(renamedEntry.checksum);
            activeExpectedChecksum = renamedEntry.checksum;
            updateExpectedValidation(false);
        }
    }

    if (!shown.algorithm.isEmpty()) {
        activeAlgorithm = shown.algorithm;
    }

    QString detail = resultDetail(shown);
    if (shown.status == iso::VerificationStatus::Mismatch) {
        applyMismatchHighlight(activeExpectedChecksum, shown.computedHash);
        const QString mismatchSummary = iso::formatChecksumMismatchSummary(
            iso::checksumMismatchPositions(activeExpectedChecksum, shown.computedHash));
        if (!mismatchSummary.isEmpty()) {
            detail = QStringLiteral("%1 %2").arg(detail, mismatchSummary);
        }
        if (!listingNote.isEmpty()) {
            detail = QStringLiteral("%1 %2").arg(detail, listingNote);
        }
    } else {
        clearMismatchHighlight();
    }

    if (const QString note = signatureResultNote(shown); !note.isEmpty()) {
        detail = QStringLiteral("%1 %2").arg(detail, note).trimmed();
    }

    // The ISO's own signature, checked from the digests just made.
    iso::VerificationStatus status = shown.status;
    QString message = shown.message;
    updateImageSignatureLabel();
    const std::optional<iso::pgp::SignatureVerdict> imageVerdict = imageSignatureVerdict();
    const bool checksumAnswered = status == iso::VerificationStatus::Match ||
                                  status == iso::VerificationStatus::Mismatch ||
                                  status == iso::VerificationStatus::Generated;
    if (imageVerdict && checksumAnswered) {
        const QString name = QFileInfo(imageSignature->path).fileName();
        switch (imageVerdict->status) {
        case iso::pgp::SignatureStatus::Valid:
            if (status == iso::VerificationStatus::Generated) {
                // A good signature from a trusted key says more than a
                // checksum would: there is nothing left to compare.
                status = iso::VerificationStatus::Match;
                message = QStringLiteral("The ISO's signature is good, so it is the publisher's own.");
                detail = QStringLiteral("%1 is a good signature of it from %2, %3.")
                             .arg(name, signerName(*imageVerdict), trustedKeyNote(trustedKeys, *imageVerdict));
            } else if (status == iso::VerificationStatus::Match) {
                detail = QStringLiteral("%1 %2 is a good signature of it too, from %3, %4.")
                             .arg(detail, name, signerName(*imageVerdict), trustedKeyNote(trustedKeys, *imageVerdict));
            } else {
                detail = QStringLiteral("%1 Yet %2 is a good signature of the ISO from %3, %4, so the expected "
                                        "checksum is likely for another file.")
                             .arg(detail, name, signerName(*imageVerdict), trustedKeyNote(trustedKeys, *imageVerdict));
            }
            break;
        case iso::pgp::SignatureStatus::Invalid: {
            QString checksumNote;
            if (status == iso::VerificationStatus::Match) {
                checksumNote = QStringLiteral("The ISO does match the expected checksum, so the checksum and the "
                                              "signature disagree: trust neither until you know why.");
            } else if (status == iso::VerificationStatus::Mismatch) {
                checksumNote = detail;
            }
            status = iso::VerificationStatus::Mismatch;
            message = QStringLiteral("The ISO's signature is not valid.");
            detail = QStringLiteral("%1: %2 %3").arg(name, imageVerdict->message, checksumNote);
            break;
        }
        case iso::pgp::SignatureStatus::UnknownKey:
            detail = QStringLiteral("%1 %2 does not match a key you trust, so it does not confirm who published the "
                                    "ISO.")
                         .arg(detail, name);
            break;
        case iso::pgp::SignatureStatus::Unsupported:
        case iso::pgp::SignatureStatus::Malformed:
            detail = QStringLiteral("%1 %2 could not be checked, so it does not confirm who published the ISO.")
                         .arg(detail, name);
            break;
        }
        detail = detail.trimmed();
    }

    if (fromCache) {
        detail = QStringLiteral("%1 Answered from the earlier run on this unchanged file, without re-reading it.")
                     .arg(detail)
                     .trimmed();
    } else if (shown.computedHashes.size() > 1) {
        detail =
            QStringLiteral("%1 %2 hash types computed in one read pass — switching the hash type above is instant.")
                .arg(detail)
                .arg(shown.computedHashes.size())
                .trimmed();
    }

    setStatus(status, message, detail);
    if (!shown.computedHash.isEmpty()) {
        setComputedHash(shown.computedHash);
    }
}

void MainWindow::setRunning(bool running)
{
    verificationRunning = running;
    verifyButton->setText(running ? QStringLiteral("Cancel") : QStringLiteral("Calculate / Verify"));
    verifyButton->setProperty("variant", running ? "secondary" : "primary");
    verifyButton->style()->unpolish(verifyButton);
    verifyButton->style()->polish(verifyButton);

    fileEdit->setEnabled(!running);
    expectedEdit->setEnabled(!running);
    computedEdit->setEnabled(!running);
    algorithmCombo->setEnabled(!running);
    browseIsoButton->setEnabled(!running);
    importButton->setEnabled(!running);
    clearButton->setEnabled(!running);
    signatureKeyButton->setEnabled(!running);

    if (!running) {
        progressBar->setRange(0, 1);
        progressBar->setValue(0);
        progressBar->setFormat(QString());
        verificationFileSize = 0;
    }
}

void MainWindow::updateProgress(qint64 bytesRead)
{
    if (!verificationRunning) {
        return;
    }

    if (bytesRead < lastProgressBytes) {
        // The hashing backend fell back and restarted from byte 0; drop the rate
        // history so the estimate rebuilds from the new attempt.
        lastProgressBytes = bytesRead;
        smoothedBytesPerSecond = -1.0;
        progressElapsedTimer.restart();
        return;
    }

    const qint64 elapsedMs = progressElapsedTimer.elapsed();
    if (elapsedMs > 0 && bytesRead > lastProgressBytes) {
        const double instantBytesPerSecond =
            (static_cast<double>(bytesRead - lastProgressBytes) * 1000.0) / static_cast<double>(elapsedMs);
        // Exponential moving average: a single 100 ms sample swings wildly on
        // spinning disks and network shares, which made the "time left" estimate
        // jump around. Weighting the running average keeps it readable.
        smoothedBytesPerSecond = smoothedBytesPerSecond < 0.0
                                     ? instantBytesPerSecond
                                     : (ThroughputSmoothing * instantBytesPerSecond) +
                                           ((1.0 - ThroughputSmoothing) * smoothedBytesPerSecond);
    }
    lastProgressBytes = bytesRead;
    progressElapsedTimer.restart();

    if (verificationFileSize > 0) {
        const QString detail = formatProgressDetail(bytesRead, verificationFileSize, smoothedBytesPerSecond);
        progressBar->setValue(progressBarValueForBytes(bytesRead, verificationFileSize));
        progressBar->setFormat(detail);
        progressBar->setAccessibleDescription(detail);
    }
}

void MainWindow::setStatus(iso::VerificationStatus status, const QString& message, const QString& detail)
{
    currentStatus = status;
    const QString prefixed = iso::statusBadgePrefix(status) + iso::formatStatusMessage(status, message);
    statusLabel->setText(prefixed);
    detailLabel->setText(detail);
    refreshStatusBadge();
}

void MainWindow::setComputedHash(const QString& value)
{
    computedEdit->setText(value);
}

void MainWindow::copyComputedHash()
{
    const QString value = computedEdit->text();
    if (value.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("No checksum"), QStringLiteral("Calculate a checksum first."));
        return;
    }

    QApplication::clipboard()->setText(value);
    detailLabel->setText(QStringLiteral("Computed checksum copied to the clipboard."));
}

void MainWindow::awaitActiveWorker(int timeoutMs)
{
    if (verificationController.isRunning()) {
        verificationController.cancel();
        QElapsedTimer timer;
        timer.start();
        while (verificationController.isRunning() && timer.elapsed() < timeoutMs) {
            QApplication::processEvents(QEventLoop::ExcludeUserInputEvents, 50);
        }
    }
}

void MainWindow::clearAll()
{
    if (verificationRunning) {
        cancelVerification();
        awaitActiveWorker();
    }

    clearHashCache();
    importedChecksum.reset();
    importedListing.clear();
    importedUnsupported.clear();
    importedListingName.clear();
    clearListingFile();
    clearImageSignature();
    fileEdit->clear();
    fileEdit->setToolTip({});
    expectedEdit->clear();
    computedEdit->clear();
    setAlgorithm(AutoAlgorithm);
    clearMismatchHighlight();
    updateExpectedValidation();
    setStatus(
        iso::VerificationStatus::Generated,
        QStringLiteral("Select an ISO file, then paste or import a checksum."),
        QStringLiteral("Ready"));
}

void MainWindow::showAbout()
{
    QMessageBox aboutBox(this);
    aboutBox.setWindowTitle(QStringLiteral("About ISO Integrity Check"));
    aboutBox.setText(
        withBuildLabel(QStringLiteral("ISO Integrity Check %1").arg(QString::fromLatin1(ISO_APP_VERSION))));
    const QString previewNote =
        buildLabel().isEmpty()
            ? QString()
            : QStringLiteral("This is a preview build, not a release. Use it for testing, and check a download that "
                             "matters with a released version as well.\n\n");
    aboutBox.setInformativeText(
        previewNote +
        QStringLiteral(
            "Created by %1\n\nVerify ISO downloads with SHA256, SHA512, BLAKE2b, SHA1, and MD5 checksums.\n\nSHA1 "
            "and MD5 are legacy options. Prefer SHA256 or SHA512 from an official source.")
            .arg(QString::fromLatin1(AppAuthor)));
    aboutBox.setStandardButtons(QMessageBox::Ok);
    QPushButton* githubButton = aboutBox.addButton(QStringLiteral("Open GitHub"), QMessageBox::ActionRole);
    aboutBox.exec();
    if (aboutBox.clickedButton() == githubButton) {
        QDesktopServices::openUrl(QUrl(QString::fromLatin1(AppProfileUrl)));
    }
}

void MainWindow::showOptionsMenu()
{
    QMenu menu(this);
    // Off by default in QMenu, and this entry is the kind that needs explaining.
    menu.setToolTipsVisible(true);

    QAction* unbufferedAction = menu.addAction(QStringLiteral("Bypass the system file cache"));
    unbufferedAction->setCheckable(true);
    unbufferedAction->setChecked(appSettings.unbufferedReads);
    // Changing this mid-run would not affect the job already reading, so the
    // choice is frozen while one is in flight rather than appearing to apply.
    unbufferedAction->setEnabled(!verificationRunning);
    unbufferedAction->setToolTip(QStringLiteral("Reads the ISO without filling the system's file cache with it.\n"
                                                "Slightly slower for a file that is still cached, which is the\n"
                                                "usual case just after a download, but it leaves the rest of the\n"
                                                "system's cached data in place. Ignored where the file cannot be\n"
                                                "read this way."));
    connect(unbufferedAction, &QAction::toggled, this, [this](bool checked) {
        appSettings.unbufferedReads = checked;
        // The digest is identical either way, so the cached hashes stay valid.
        iso::saveAppSettings(appSettings);
    });

    QAction* findAction = menu.addAction(QStringLiteral("Look for checksum files and signatures next to the ISO"));
    findAction->setCheckable(true);
    findAction->setChecked(appSettings.findChecksumFiles);
    findAction->setToolTip(QStringLiteral("When you choose an ISO, fills in its checksum from a checksum file in the\n"
                                          "same folder that lists it, such as SHA256SUMS, and checks that file's\n"
                                          "signature. Only files that name the ISO are used. A signature of the\n"
                                          "ISO itself (name.iso.sig) is checked too, when you verify it."));
    connect(findAction, &QAction::toggled, this, [this](bool checked) {
        appSettings.findChecksumFiles = checked;
        iso::saveAppSettings(appSettings);
    });

    menu.addSeparator();
    QAction* keysAction = menu.addAction(QStringLiteral("Trusted signing keys..."));
    keysAction->setToolTip(QStringLiteral("The publishers' keys that signatures are checked against."));

    if (menu.exec(optionsButton->mapToGlobal(QPoint(0, optionsButton->height()))) == keysAction) {
        showTrustedKeys();
    }
}

void MainWindow::toggleTheme()
{
    switch (currentTheme) {
    case iso::Theme::System:
        currentTheme = iso::Theme::Light;
        break;
    case iso::Theme::Light:
        currentTheme = iso::Theme::Dark;
        break;
    case iso::Theme::Dark:
        currentTheme = iso::Theme::System;
        break;
    }
    applyCurrentTheme();
    saveSettings();
}

void MainWindow::applyCurrentTheme()
{
    iso::applyTheme(*qApp, currentTheme);
    if (themeButton) {
        themeButton->setText(themeButtonText(currentTheme));
    }
    refreshStatusBadge();
    updateExpectedValidation();
    updateSignatureLabel();
    updateImageSignatureLabel();
    if (currentStatus == iso::VerificationStatus::Mismatch && !activeExpectedChecksum.isEmpty() && computedEdit &&
        !computedEdit->text().isEmpty()) {
        applyMismatchHighlight(activeExpectedChecksum, computedEdit->text());
    }
}

void MainWindow::refreshStatusBadge()
{
    const iso::ColorScheme scheme = iso::resolveColorScheme(currentTheme);
    const iso::Palette& palette = iso::paletteFor(scheme);

    const QColor bg = iso::statusBadgeBackground(currentStatus, palette);
    const QColor fg = iso::statusBadgeText(currentStatus, palette);

    statusLabel->setStyleSheet(QStringLiteral("QLabel#statusBadge { background: rgba(%1, %2, %3, %4); color: %5; "
                                              "border-radius: 8px; padding: 8px 12px; font-weight: 700; }")
                                   .arg(bg.red())
                                   .arg(bg.green())
                                   .arg(bg.blue())
                                   .arg(bg.alpha())
                                   .arg(fg.name(QColor::HexRgb)));
}

void MainWindow::updateExpectedValidation(bool autoDetectAlgorithm)
{
    if (!expectedHintLabel) {
        return;
    }

    const QString value = expectedEdit ? expectedEdit->text().trimmed() : QString{};
    if (value.isEmpty()) {
        expectedHintLabel->clear();
        expectedHintLabel->setStyleSheet({});
        return;
    }

    // Auto already adapts to whatever was pasted, so switching the combo away
    // from it would silently undo the user's choice. A fixed type is switched
    // only when it cannot be the one meant: its checksums are another length,
    // or the checksum file named a different type. SHA512 and BLAKE2b share a
    // length, so the user's pick between them is left alone — and when the
    // checksum could be either, the switch is to Auto, which checks both,
    // rather than to a guess that would call an intact BLAKE2b download corrupt.
    if (autoDetectAlgorithm && !isAutoAlgorithm() && algorithmCombo) {
        const auto imported = currentImportedChecksum();
        const QStringList readings = expectedReadings();
        const bool wrongLength = iso::supportedHashes().value(currentAlgorithm()).hexLength != value.size();
        const bool namedOtherwise =
            imported.has_value() && imported->alternatives.isEmpty() && imported->algorithm != currentAlgorithm();
        if ((wrongLength || namedOtherwise) && !readings.isEmpty() && !readings.contains(currentAlgorithm())) {
            QSignalBlocker blocker(algorithmCombo);
            setAlgorithm(readings.size() > 1 ? AutoAlgorithm : readings.first());
        } else if (namedOtherwise) {
            QSignalBlocker blocker(algorithmCombo);
            setAlgorithm(imported->algorithm);
        }
    }

    const QString algorithm = resolvedAlgorithm();
    const iso::ColorScheme scheme = iso::resolveColorScheme(currentTheme);
    const iso::Palette& palette = iso::paletteFor(scheme);

    if (const auto error = iso::validateExpectedChecksum(value, algorithm)) {
        // In Auto mode a wrong length means no hash type fits at all, which is
        // more useful than naming the one Auto happened to fall back to. Any
        // other complaint (non-hex characters) is reported as-is.
        const bool lengthFitsSomeAlgorithm = iso::algorithmFromChecksumLength(value.size()).has_value();
        QString message = isAutoAlgorithm() && !lengthFitsSomeAlgorithm
                              ? QStringLiteral("No supported hash type has %1 characters. Expected 32, 40, 64, or 128.")
                                    .arg(value.size())
                              : *error;
        // A pasted "SHA3-256 (file) = ..." is refused for a reason worth
        // naming, rather than for its length.
        try {
            iso::extractChecksum(value);
        } catch (const std::exception& unsupported) {
            message = QString::fromUtf8(unsupported.what());
        }
        expectedHintLabel->setText(message);
        expectedHintLabel->setStyleSheet(QStringLiteral("color: %1;").arg(palette.statusError.name(QColor::HexRgb)));
        return;
    }

    QString hint;
    if (!isAutoAlgorithm()) {
        hint = QStringLiteral("Checksum format looks valid for %1.").arg(algorithm);
    } else {
        const QStringList readings = expectedReadings();
        const auto imported = currentImportedChecksum();
        if (readings.size() > 1) {
            hint = QStringLiteral("%1 checksums are both this long, so both are checked in the same read.")
                       .arg(readings.join(QStringLiteral(" and ")));
        } else if (imported.has_value() && iso::algorithmsForChecksumLength(value.size()).size() > 1) {
            hint = QStringLiteral("Detected %1 from %2.").arg(algorithm, importedListingName);
        } else {
            hint = QStringLiteral("Detected %1 from the checksum length.").arg(algorithm);
        }
    }
    expectedHintLabel->setText(hint);
    expectedHintLabel->setStyleSheet(QStringLiteral("color: %1;").arg(palette.statusMatch.name(QColor::HexRgb)));
}

void MainWindow::applyMismatchHighlight(const QString& expected, const QString& computed)
{
    const iso::ColorScheme scheme = iso::resolveColorScheme(currentTheme);
    const iso::Palette& palette = iso::paletteFor(scheme);
    const QString borderStyle =
        QStringLiteral("QLineEdit { border: 1px solid %1; }").arg(palette.statusMismatch.name(QColor::HexRgb));
    if (expectedEdit) {
        expectedEdit->setStyleSheet(borderStyle);
    }
    if (computedEdit) {
        computedEdit->setStyleSheet(borderStyle);
    }

    if (!mismatchDetailView) {
        return;
    }

    const QString normalizedExpected = iso::normalizeChecksum(expected);
    const QString normalizedComputed = iso::normalizeChecksum(computed);
    const QList<qsizetype> mismatchPositions = iso::checksumMismatchPositions(expected, computed);
    const QString mismatchColor = palette.statusMismatch.name(QColor::HexRgb);

    auto highlightMismatches = [&](const QString& value) -> QString {
        QString html;
        qsizetype mismatchIndex = 0;
        for (qsizetype i = 0; i < value.size(); ++i) {
            while (mismatchIndex < mismatchPositions.size() && mismatchPositions.at(mismatchIndex) < i) {
                ++mismatchIndex;
            }

            const QString character = QString(value.at(i)).toHtmlEscaped();
            if (mismatchIndex < mismatchPositions.size() && mismatchPositions.at(mismatchIndex) == i) {
                html +=
                    QStringLiteral("<span style=\"color:%1;font-weight:700;\">%2</span>").arg(mismatchColor, character);
            } else {
                html += character;
            }
        }
        return html;
    };

    const QString expectedHtml =
        mismatchPositions.isEmpty() ? normalizedExpected.toHtmlEscaped() : highlightMismatches(normalizedExpected);
    const QString computedHtml =
        mismatchPositions.isEmpty() ? normalizedComputed.toHtmlEscaped() : highlightMismatches(normalizedComputed);
    mismatchDetailView->setHtml(QStringLiteral("<div style=\"word-wrap:break-word; word-break:break-all;\">"
                                               "<p style=\"margin:0;\"><b>Expected:</b> %1</p>"
                                               "<p style=\"margin:6px 0 0 0;\"><b>Computed:</b> %2</p>"
                                               "</div>")
                                    .arg(expectedHtml, computedHtml));

    const qreal docHeight = mismatchDetailView->document()->size().height();
    mismatchDetailView->setFixedHeight(static_cast<int>(qCeil(docHeight)) + 4);
    mismatchDetailView->setVisible(true);
}

void MainWindow::clearMismatchHighlight()
{
    if (expectedEdit) {
        expectedEdit->setStyleSheet({});
    }
    if (computedEdit) {
        computedEdit->setStyleSheet({});
    }
    if (mismatchDetailView) {
        mismatchDetailView->clear();
        mismatchDetailView->setFixedHeight(0);
        mismatchDetailView->setVisible(false);
    }
}

QString MainWindow::currentAlgorithm() const
{
    if (!algorithmCombo) {
        return {};
    }
    const QString data = algorithmCombo->currentData().toString();
    return data.isEmpty() ? algorithmCombo->currentText() : data;
}

void MainWindow::setAlgorithm(const QString& algorithm)
{
    if (!algorithmCombo) {
        return;
    }
    for (int i = 0; i < algorithmCombo->count(); ++i) {
        if (algorithmCombo->itemData(i).toString() == algorithm) {
            algorithmCombo->setCurrentIndex(i);
            return;
        }
    }
}

bool MainWindow::isAutoAlgorithm() const
{
    return currentAlgorithm() == AutoAlgorithm;
}

// The algorithms the expected checksum can belong to: the one its checksum file
// or line named, or else every type with its length. Usually exactly one —
// every type but SHA512 and BLAKE2b has a length of its own. Empty when the
// field is empty or no type has its length.
QStringList MainWindow::expectedReadings() const
{
    const QString expected = iso::normalizeChecksum(expectedEdit ? expectedEdit->text() : QString{});
    if (expected.isEmpty()) {
        return {};
    }
    if (const auto imported = currentImportedChecksum()) {
        return QStringList{imported->algorithm} + imported->alternatives;
    }
    return iso::algorithmsForChecksumLength(expected.size());
}

// The single algorithm an Auto selection currently stands for: the expected
// checksum's reading, or SHA256 when there is nothing to infer from. Where a
// length is shared, the reading a cached digest already matched wins, so the
// Computed field keeps showing the digest that actually matched.
QString MainWindow::resolvedAlgorithm() const
{
    const QString selected = currentAlgorithm();
    if (selected != AutoAlgorithm) {
        return selected;
    }

    const QStringList readings = expectedReadings();
    if (readings.isEmpty()) {
        return AutoFallbackAlgorithm;
    }
    if (readings.size() > 1 && currentFileIdentity() == cachedFileIdentity) {
        const QString expected = iso::normalizeChecksum(expectedEdit->text());
        for (const QString& reading : readings) {
            if (cachedHashes.value(reading) == expected) {
                return reading;
            }
        }
    }
    return readings.first();
}

// The algorithms an Auto run computes in its single read pass. Auto spares the
// user from knowing which algorithm the vendor published; it does not have to
// spend a digest on the ones already ruled out. A pasted checksum names its
// algorithm outright, or narrows it to the two that share its length.
// resolvedAlgorithm() is a member of the set either way.
QStringList MainWindow::autoHashSet() const
{
    const QStringList readings = expectedReadings();
    if (!readings.isEmpty()) {
        return readings;
    }

    // Nothing pasted to infer from. The pair is the hedge: it costs a second
    // digest now so that a checksum pasted after the run usually verifies
    // against the cache instead of re-reading a multi-gigabyte file.
    return AutoHedgeAlgorithms;
}

void MainWindow::currentRunPlan(QStringList& accepted, QStringList& extras) const
{
    extras.clear();
    if (!isAutoAlgorithm()) {
        accepted = {currentAlgorithm()};
        return;
    }

    const QStringList readings = expectedReadings();
    if (!readings.isEmpty()) {
        accepted = readings;
        return;
    }

    // Nothing to infer from: what a run reports is the fallback, and the rest
    // of the hedge comes along for a checksum pasted later.
    accepted = {AutoFallbackAlgorithm};
    for (const QString& algorithm : autoHashSet()) {
        if (!accepted.contains(algorithm)) {
            extras.append(algorithm);
        }
    }
}

QString MainWindow::currentFileIdentity() const
{
    const QString path = fileEdit ? fileEdit->text() : QString{};
    if (path.isEmpty()) {
        return {};
    }

    const QFileInfo info(path);
    if (!info.exists() || !info.isFile()) {
        return {};
    }
    return QStringLiteral("%1|%2|%3")
        .arg(info.absoluteFilePath())
        .arg(info.size())
        .arg(info.lastModified().toMSecsSinceEpoch());
}

// `identity` is the file's as the run that computed the hashes found it. If the
// file has changed since, the hashes describe something no longer on disk.
void MainWindow::cacheComputedHashes(
    const QHash<QString, QString>& hashes,
    const QString& identity,
    const QList<iso::TrailingDigestRequest>& trailingRequests,
    const QList<QByteArray>& trailingDigests)
{
    if (identity.isEmpty() || hashes.isEmpty() || identity != currentFileIdentity()) {
        return;
    }

    if (cachedFileIdentity != identity) {
        cachedFileIdentity = identity;
        cachedHashes.clear();
        cachedTrailingDigests.clear();
    }
    for (auto it = hashes.constBegin(); it != hashes.constEnd(); ++it) {
        cachedHashes.insert(it.key(), it.value());
    }
    if (trailingDigests.size() == trailingRequests.size()) {
        for (qsizetype i = 0; i < trailingRequests.size(); ++i) {
            cachedTrailingDigests.insert(trailingDigestKey(trailingRequests.at(i)), trailingDigests.at(i));
        }
    }
}

void MainWindow::clearHashCache()
{
    cachedFileIdentity.clear();
    cachedHashes.clear();
    cachedTrailingDigests.clear();
}

QString MainWindow::cachedHashForSelection() const
{
    const QString identity = currentFileIdentity();
    if (identity.isEmpty() || identity != cachedFileIdentity) {
        return {};
    }
    return cachedHashes.value(resolvedAlgorithm());
}

// Keeps the Computed field pointing at whatever the current selection resolves
// to. Under Auto that changes as the expected checksum is edited, so this runs
// on each keystroke — it deliberately does not re-render a match verdict, which
// would flicker while a checksum is being typed.
void MainWindow::refreshComputedFromCache()
{
    if (verificationRunning || !computedEdit) {
        return;
    }

    const QString cached = cachedHashForSelection();
    if (cached == computedEdit->text()) {
        return;
    }
    setComputedHash(cached);
    clearMismatchHighlight();
}

void MainWindow::onAlgorithmChanged()
{
    updateExpectedValidation(false);

    if (verificationRunning) {
        return;
    }

    // The computed field belongs to whichever algorithm produced it. Showing a
    // SHA256 digest under a SHA512 label would be actively misleading, so either
    // answer from a digest cached for the newly selected algorithm or blank it.
    QStringList accepted;
    QStringList extras;
    currentRunPlan(accepted, extras);
    activeExpectedChecksum = expectedEdit ? expectedEdit->text() : QString{};
    if (presentCachedAnswer(accepted, extras, false)) {
        return;
    }

    if (computedEdit && !computedEdit->text().isEmpty()) {
        setComputedHash({});
        clearMismatchHighlight();
        setStatus(
            iso::VerificationStatus::Generated,
            QStringLiteral("Hash type changed to %1.").arg(resolvedAlgorithm()),
            QStringLiteral("Select Calculate / Verify to compute it."));
    }
}

QString MainWindow::resultDetail(const iso::VerificationResult& result) const
{
    // The algorithm the finished run actually used, which under an Auto selection
    // is not what currentAlgorithm() reports.
    const QString algorithm = activeAlgorithm.isEmpty() ? resolvedAlgorithm() : activeAlgorithm;
    switch (result.status) {
    case iso::VerificationStatus::Generated:
        return QStringLiteral("Computed %1. Import or paste an official checksum to compare.").arg(algorithm);
    case iso::VerificationStatus::Match:
        return QStringLiteral("Computed %1 equals the expected checksum.").arg(algorithm);
    case iso::VerificationStatus::Mismatch:
        return QStringLiteral("Computed %1 differs from the expected checksum.").arg(algorithm);
    case iso::VerificationStatus::Cancelled:
        return QStringLiteral("Verification was stopped before completion.");
    case iso::VerificationStatus::Error:
        return result.computedHash.isEmpty() ? QStringLiteral("The checksum could not be calculated.") : QString{};
    }
    return {};
}

quint64 MainWindow::nextJobToken()
{
    return ++jobTokenCounter;
}

bool MainWindow::isImagePath(const QString& path) const
{
    return iso::isImageFileName(path);
}

bool MainWindow::isChecksumPath(const QString& path) const
{
    return iso::isChecksumFileName(path);
}

bool MainWindow::isOpenPgpPath(const QString& path) const
{
    static const QStringList extensions = {
        QStringLiteral(".asc"),
        QStringLiteral(".gpg"),
        QStringLiteral(".sig"),
        QStringLiteral(".sign"),
        QStringLiteral(".key"),
        QStringLiteral(".pub"),
        QStringLiteral(".pgp"),
        QStringLiteral(".pem")};
    for (const QString& extension : extensions) {
        if (path.endsWith(extension, Qt::CaseInsensitive)) {
            return true;
        }
    }
    return false;
}

// A key or signature file, dropped or opened with the app: what it holds,
// not its name, decides what is done with it.
void MainWindow::handleOpenPgpFile(const QString& path)
{
    const QFileInfo info(path);
    QFile file(path);
    if (!info.isFile() || info.size() > iso::MaxKeyFileSize || !file.open(QIODevice::ReadOnly)) {
        rejectWrongFileType(path, OpenPgpFileTypes);
        return;
    }
    const QByteArray data = file.readAll();
    // A detached signature is published as the name of the file it signs plus
    // an extension: SHA256SUMS.gpg signs SHA256SUMS, name.iso.sig the image.
    const QString signedPath = info.absolutePath() + QLatin1Char('/') + info.completeBaseName();
    const QString current = fileEdit->text();
    const bool signsImage =
        isImagePath(signedPath) ||
        (!current.isEmpty() && QFileInfo(current).absoluteFilePath() == QFileInfo(signedPath).absoluteFilePath());

    if (iso::cosign::looksLikePrivateKey(data)) {
        QMessageBox::warning(
            this,
            QStringLiteral("Private key"),
            QStringLiteral("\"%1\" holds a private key. Only the publisher's public key is needed to check a "
                           "signature, and a private key is best kept to yourself.")
                .arg(info.fileName()));
        return;
    }
    if (iso::cosign::looksLikePublicKey(data)) {
        if (iso::promptToTrustKeys(this, trustedKeys, path) > 0) {
            refreshAfterKeysChanged();
        }
        return;
    }

    switch (iso::pgp::identify(data)) {
    case iso::pgp::Contents::PublicKeys: {
        // Named by whichever signature on screen is waiting for a key.
        QString issuer;
        QString signedItem = QStringLiteral("the checksum file");
        if (listingSignatureApplies() && listingSignature->found &&
            listingSignature->verdict.status == iso::pgp::SignatureStatus::UnknownKey) {
            issuer = listingSignature->verdict.issuer;
        } else if (const auto verdict = imageSignatureVerdict();
                   verdict && verdict->status == iso::pgp::SignatureStatus::UnknownKey && !verdict->issuer.isEmpty()) {
            issuer = verdict->issuer;
            signedItem = QStringLiteral("the ISO");
        } else if (listingSignature) {
            issuer = listingSignature->verdict.issuer;
        }
        if (iso::promptToTrustKeys(this, trustedKeys, path, issuer, signedItem) > 0) {
            refreshAfterKeysChanged();
        }
        return;
    }
    case iso::pgp::Contents::ClearsignedText:
        importChecksumFile(path);
        appSettings.lastChecksumDir = info.absolutePath();
        saveSettings();
        return;
    case iso::pgp::Contents::Signatures:
        break;
    case iso::pgp::Contents::PrivateKey:
        QMessageBox::warning(
            this,
            QStringLiteral("Private key"),
            QStringLiteral("\"%1\" holds a private key. Only the publisher's public key is needed to check a "
                           "signature, and a private key is best kept to yourself.")
                .arg(info.fileName()));
        return;
    case iso::pgp::Contents::Other:
        // cosign signs images only, as far as this app is concerned.
        if (iso::cosign::parseSignature(data).has_value() && !isChecksumPath(signedPath)) {
            useImageSignatureFile(path, signedPath);
            return;
        }
        rejectWrongFileType(path, OpenPgpFileTypes);
        return;
    }

    if (signsImage) {
        useImageSignatureFile(path, signedPath);
        return;
    }

    const bool signsListing = !importedListingPath.isEmpty() && QFileInfo(signedPath).absoluteFilePath() ==
                                                                    QFileInfo(importedListingPath).absoluteFilePath();
    if (!signsListing && QFileInfo(signedPath).isFile()) {
        // The checksum file it signs is right there: import it, then check it.
        importChecksumFile(signedPath);
        if (QFileInfo(importedListingPath).absoluteFilePath() != QFileInfo(signedPath).absoluteFilePath()) {
            return;
        }
    } else if (importedListingPath.isEmpty() || !currentImportedChecksum().has_value()) {
        QMessageBox::information(
            this,
            QStringLiteral("Signature"),
            QStringLiteral("Import the checksum file that \"%1\" signs first, then add the signature.")
                .arg(info.fileName()));
        return;
    }

    importedSignaturePath = path;
    recheckListingSignature();
    setStatus(
        listingSignatureIsBad() ? iso::VerificationStatus::Error : iso::VerificationStatus::Generated,
        QStringLiteral("Signature checked."),
        listingSignature->verdict.message);
}

bool MainWindow::acceptDragUrls(const QMimeData* mimeData, QWidget* targetWidget) const
{
    if (!mimeData || !mimeData->hasUrls()) {
        return false;
    }

    for (const QUrl& url : mimeData->urls()) {
        if (!url.isLocalFile()) {
            continue;
        }
        const QString path = url.toLocalFile();

        if (targetWidget == fileSection) {
            if (isImagePath(path) || isOpenPgpPath(path)) {
                return true;
            }
            continue;
        }

        if (targetWidget == inputSection) {
            if (isChecksumPath(path) || isOpenPgpPath(path)) {
                return true;
            }
            continue;
        }

        if (isImagePath(path) || isChecksumPath(path) || isOpenPgpPath(path)) {
            return true;
        }
    }

    return false;
}

void MainWindow::processDroppedUrls(const QList<QUrl>& urls, QWidget* targetWidget)
{
    QString isoPath;
    QString checksumPath;
    QStringList openPgpPaths;
    QString firstUnsupported;

    for (const QUrl& url : urls) {
        if (!url.isLocalFile()) {
            continue;
        }
        const QString path = url.toLocalFile();
        if (isImagePath(path) && isoPath.isEmpty()) {
            isoPath = path;
        } else if (isChecksumPath(path) && checksumPath.isEmpty()) {
            checksumPath = path;
        } else if (isOpenPgpPath(path)) {
            openPgpPaths.append(path);
        } else if (firstUnsupported.isEmpty()) {
            firstUnsupported = path;
        }
    }

    // Keys and signatures come with a checksum file or an ISO, or after one: they are
    // checked once whatever else was dropped with them is in place.
    const auto handleOpenPgp = [this, &openPgpPaths]() {
        for (const QString& path : std::as_const(openPgpPaths)) {
            handleOpenPgpFile(path);
        }
    };

    if (!isoPath.isEmpty() && !checksumPath.isEmpty()) {
        trySetIsoFile(isoPath);
        tryImportChecksumFile(checksumPath);
        handleOpenPgp();
        return;
    }

    if (targetWidget == fileSection) {
        if (!isoPath.isEmpty()) {
            trySetIsoFile(isoPath);
        }
        // The ISO's signature, or the key it is checked with.
        handleOpenPgp();
        if (isoPath.isEmpty() && openPgpPaths.isEmpty() && !firstUnsupported.isEmpty()) {
            rejectWrongFileType(firstUnsupported, ImageTypeDescription);
        }
        return;
    }

    if (targetWidget == inputSection) {
        if (!checksumPath.isEmpty()) {
            tryImportChecksumFile(checksumPath);
        }
        handleOpenPgp();
        if (checksumPath.isEmpty() && openPgpPaths.isEmpty() && !firstUnsupported.isEmpty()) {
            rejectWrongFileType(firstUnsupported, ChecksumTypeDescription);
        }
        return;
    }

    if (!isoPath.isEmpty()) {
        trySetIsoFile(isoPath);
        handleOpenPgp();
        return;
    }
    if (!checksumPath.isEmpty()) {
        tryImportChecksumFile(checksumPath);
        handleOpenPgp();
        return;
    }
    if (!openPgpPaths.isEmpty()) {
        handleOpenPgp();
        return;
    }
    if (!firstUnsupported.isEmpty()) {
        rejectWrongFileType(
            firstUnsupported, QStringLiteral("%1; or %2").arg(ImageTypeDescription, ChecksumTypeDescription));
    }
}

void MainWindow::handleSectionDragEnter(QDragEnterEvent* event, QWidget* targetSection)
{
    if (acceptDragUrls(event->mimeData(), targetSection)) {
        event->acceptProposedAction();
    }
}

void MainWindow::handleSectionDragMove(QDragMoveEvent* event, QWidget* targetSection)
{
    if (acceptDragUrls(event->mimeData(), targetSection)) {
        event->acceptProposedAction();
    }
}

void MainWindow::handleSectionDrop(QDropEvent* event, QWidget* targetSection)
{
    if (!event->mimeData()->hasUrls()) {
        return;
    }

    processDroppedUrls(event->mimeData()->urls(), targetSection);
    event->acceptProposedAction();
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event)
{
    QWidget* targetWidget = childAt(event->position().toPoint());
    while (targetWidget && targetWidget != fileSection && targetWidget != inputSection) {
        targetWidget = targetWidget->parentWidget();
    }

    if (acceptDragUrls(event->mimeData(), targetWidget)) {
        event->acceptProposedAction();
    }
}

void MainWindow::dragMoveEvent(QDragMoveEvent* event)
{
    QWidget* targetWidget = childAt(event->position().toPoint());
    while (targetWidget && targetWidget != fileSection && targetWidget != inputSection) {
        targetWidget = targetWidget->parentWidget();
    }

    if (acceptDragUrls(event->mimeData(), targetWidget)) {
        event->acceptProposedAction();
    }
}

void MainWindow::dropEvent(QDropEvent* event)
{
    if (!event->mimeData()->hasUrls()) {
        return;
    }

    QWidget* targetWidget = childAt(event->position().toPoint());
    while (targetWidget && targetWidget != fileSection && targetWidget != inputSection) {
        targetWidget = targetWidget->parentWidget();
    }

    processDroppedUrls(event->mimeData()->urls(), targetWidget);
    event->acceptProposedAction();
}

void MainWindow::handleLaunchArgs(const QStringList& paths, bool autoVerify)
{
    QString isoPath;
    QString checksumPath;
    QStringList openPgpPaths;

    // Files passed on the command line, or by "Open with", were chosen on
    // purpose, so anything that is not a checksum list is taken as the file to
    // verify.
    for (const QString& path : paths) {
        if (isImagePath(path)) {
            if (isoPath.isEmpty()) {
                isoPath = path;
            }
        } else if (isChecksumPath(path)) {
            if (checksumPath.isEmpty()) {
                checksumPath = path;
            }
        } else if (isOpenPgpPath(path)) {
            openPgpPaths.append(path);
        } else if (isoPath.isEmpty()) {
            isoPath = path;
        }
    }

    if (!isoPath.isEmpty()) {
        trySetIsoFile(isoPath, true);
    }
    if (!checksumPath.isEmpty()) {
        tryImportChecksumFile(checksumPath);
    }
    for (const QString& path : std::as_const(openPgpPaths)) {
        handleOpenPgpFile(path);
    }

    if (autoVerify && !fileEdit->text().isEmpty()) {
        startVerification();
    }
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    if (verificationRunning) {
        const auto answer = QMessageBox::question(
            this,
            QStringLiteral("Verification in progress"),
            QStringLiteral("A verification is still running. Cancel it and close?"),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (answer != QMessageBox::Yes) {
            event->ignore();
            return;
        }

        cancelVerification();
        awaitActiveWorker();
    }

    saveSettings();
    event->accept();
}
