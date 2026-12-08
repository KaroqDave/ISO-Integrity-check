#pragma once

#include "core/checksum.h"
#include "core/image_signature.h"
#include "core/signatures.h"
#include "core/verifier.h"
#include "gui/app_settings.h"
#include "gui/theme.h"
#include "gui/verification_controller.h"

#include <QElapsedTimer>
#include <QList>
#include <QMainWindow>
#include <QString>
#include <QStringList>
#include <QUrl>

#include <optional>

class QCloseEvent;
class QComboBox;
class QDragEnterEvent;
class QDragMoveEvent;
class QDropEvent;
class QMimeData;
class QGroupBox;
class QLayout;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QLabel;
class QTextEdit;
class QWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

  public:
    explicit MainWindow(iso::Theme initialTheme = iso::Theme::System, QWidget* parent = nullptr);

    void handleLaunchArgs(const QStringList& paths, bool autoVerify = false);

    void handleSectionDragEnter(QDragEnterEvent* event, QWidget* targetSection);
    void handleSectionDragMove(QDragMoveEvent* event, QWidget* targetSection);
    void handleSectionDrop(QDropEvent* event, QWidget* targetSection);

  protected:
    void closeEvent(QCloseEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragMoveEvent(QDragMoveEvent* event) override;
    void dropEvent(QDropEvent* event) override;

  private:
    void buildUi();
    void setupShortcuts();
    void setupContextMenus();
    void setupDragAndDrop();
    void loadSettings();
    void saveSettings();
    QLayout* buildHeaderLayout();
    QWidget* buildFileSection();
    QWidget* buildInputSection();
    QLayout* buildActionLayout();
    QWidget* buildResultSection();
    QWidget* buildComputedSection();
    QWidget* buildFooterWarning();
    void browseIsoFile();
    void importChecksumFile(const QString& path);
    void browseChecksumFile();
    void pasteExpectedChecksum();
    void onExpectedEdited(const QString& text);
    void applyChecksumSelection(
        const iso::ParsedChecksum& selected,
        const QList<iso::ParsedChecksum>& listing,
        const QString& sourceName,
        const QList<iso::ParsedChecksum>& unsupported = {});
    std::optional<iso::ParsedChecksum> currentImportedChecksum() const;
    // Remembers the file the imported listing was read from, and checks its
    // signature. `discovered` marks one found next to the ISO rather than
    // chosen, which a later ISO it does not list replaces.
    void setListingFile(const iso::ChecksumListing& listing, bool discovered);
    void clearListingFile();
    void forgetImportedChecksum();
    bool discoverChecksumFor(const QString& isoPath);
    void recheckListingSignature();
    bool listingSignatureApplies() const;
    bool listingSignatureIsBad() const;
    void updateSignatureLabel();
    QString signatureResultNote(const iso::VerificationResult& result) const;
    void addPublisherKey();
    void showTrustedKeys();
    // Checks both signatures again, and the result on screen, after the
    // trusted keys changed.
    void refreshAfterKeysChanged();
    // The signature over the ISO itself: found next to it, or given by the user.
    void findImageSignatureFor(const QString& isoPath);
    void useImageSignatureFile(const QString& signaturePath, const QString& signedPath);
    void clearImageSignature();
    // Whether the digests the image's signature is checked from are cached for
    // the file as it is now, and the OpenPGP ones in `trailing` if so.
    bool imageSignatureDigestsCached(QList<QByteArray>* trailing = nullptr) const;
    // What can be said of the image's signature now: settled before reading,
    // or from the digests cached for the file. nullopt while a run is needed.
    std::optional<iso::pgp::SignatureVerdict> imageSignatureVerdict() const;
    void updateImageSignatureLabel();
    void addImageSignatureKey();
    bool isOpenPgpPath(const QString& path) const;
    void handleOpenPgpFile(const QString& path);
    void setIsoFile(const QString& path);
    // anyFileType skips the extension check, for a file the user picked
    // explicitly (the file dialog's "All files", or "Open with").
    bool trySetIsoFile(const QString& path, bool anyFileType = false);
    bool tryImportChecksumFile(const QString& path, bool anyFileType = false);
    void rejectWrongFileType(const QString& path, const QString& expectedDescription);
    void onVerifyOrCancelClicked();
    void startVerification();
    void cancelVerification();
    void finishVerification(const iso::VerificationResult& result, quint64 jobToken);
    void presentResult(const iso::VerificationResult& result, bool fromCache);
    bool presentCachedAnswer(const QStringList& accepted, const QStringList& extras, bool requireExtras);
    void setRunning(bool running);
    void updateProgress(qint64 bytesRead);
    void setStatus(iso::VerificationStatus status, const QString& message, const QString& detail = {});
    void setComputedHash(const QString& value);
    void copyComputedHash();
    void clearAll();
    void showAbout();
    void showOptionsMenu();
    void toggleTheme();
    void applyCurrentTheme();
    void refreshStatusBadge();
    void updateExpectedValidation(bool autoDetectAlgorithm = true);
    void applyMismatchHighlight(const QString& expected, const QString& computed);
    void clearMismatchHighlight();
    QString resultDetail(const iso::VerificationResult& result) const;
    QString currentAlgorithm() const;
    void setAlgorithm(const QString& algorithm);
    void onAlgorithmChanged();
    bool isAutoAlgorithm() const;
    QStringList expectedReadings() const;
    QString resolvedAlgorithm() const;
    QStringList autoHashSet() const;
    // The algorithms a run under the current selection verifies against, and
    // those it computes alongside without comparing (Auto's hedge).
    void currentRunPlan(QStringList& accepted, QStringList& extras) const;
    QString currentFileIdentity() const;
    QString cachedHashForSelection() const;
    void refreshComputedFromCache();
    void cacheComputedHashes(
        const QHash<QString, QString>& hashes,
        const QString& identity,
        const QList<iso::TrailingDigestRequest>& trailingRequests = {},
        const QList<QByteArray>& trailingDigests = {});
    void clearHashCache();
    quint64 nextJobToken();
    bool isImagePath(const QString& path) const;
    bool isChecksumPath(const QString& path) const;
    bool acceptDragUrls(const QMimeData* mimeData, QWidget* targetWidget) const;
    void processDroppedUrls(const QList<QUrl>& urls, QWidget* targetWidget);
    void awaitActiveWorker(int timeoutMs = 30000);

    QLineEdit* fileEdit = nullptr;
    QLineEdit* expectedEdit = nullptr;
    QLineEdit* computedEdit = nullptr;
    QComboBox* algorithmCombo = nullptr;
    QProgressBar* progressBar = nullptr;
    QPushButton* verifyButton = nullptr;
    QPushButton* browseIsoButton = nullptr;
    QPushButton* importButton = nullptr;
    QPushButton* clearButton = nullptr;
    QPushButton* themeButton = nullptr;
    QPushButton* optionsButton = nullptr;
    QLabel* statusLabel = nullptr;
    QLabel* detailLabel = nullptr;
    QLabel* expectedHintLabel = nullptr;
    QLabel* signatureLabel = nullptr;
    QPushButton* signatureKeyButton = nullptr;
    QLabel* imageSignatureLabel = nullptr;
    QPushButton* imageSignatureKeyButton = nullptr;
    QTextEdit* mismatchDetailView = nullptr;
    QGroupBox* fileSection = nullptr;
    QGroupBox* inputSection = nullptr;

    // Hashes already computed for the file currently in fileEdit, so switching the
    // algorithm after a run does not re-read the ISO. Keyed by algorithm name and
    // guarded by a path+size+mtime identity so an edited file invalidates it.
    QString cachedFileIdentity;
    QHash<QString, QString> cachedHashes;
    // Digests of the file followed by an OpenPGP signature's trailer, for the
    // image's signature, under the same identity.
    QHash<QByteArray, QByteArray> cachedTrailingDigests;

    // The checksum last imported or extracted from pasted text, and the listing
    // it came from. It stands for the expected field only while the field still
    // holds its checksum (see currentImportedChecksum()); the listing lets a
    // renamed download be matched to the entry it was published as, and lets a
    // later ISO selection pick its own entry.
    std::optional<iso::ParsedChecksum> importedChecksum;
    QList<iso::ParsedChecksum> importedListing;
    QString importedListingName;
    // The listing's entries for algorithms that cannot be computed, so an ISO
    // listed only under one of them is reported rather than given another
    // file's checksum.
    QList<iso::ParsedChecksum> importedUnsupported;
    // The file the listing was read from and its exact bytes, which are what
    // its signature is checked against. Empty for pasted text.
    QString importedListingPath;
    QByteArray importedListingData;
    bool importedListingDiscovered = false;
    // A detached signature the user dropped for the listing, used instead of
    // looking for one next to it.
    QString importedSignaturePath;
    std::optional<iso::ListingSignature> listingSignature;
    // The signature over the ISO itself (name.iso.sig), when there is one.
    std::optional<iso::ImageSignature> imageSignature;
    iso::TrustedKeyStore trustedKeys;

    VerificationController verificationController;
    iso::AppSettings appSettings;
    iso::Theme currentTheme = iso::Theme::System;
    iso::VerificationStatus currentStatus = iso::VerificationStatus::Generated;

    bool verificationRunning = false;
    quint64 activeJobToken = 0;
    quint64 jobTokenCounter = 0;
    qint64 verificationFileSize = 0;
    QString activeVerificationSummary;
    QString activeExpectedChecksum;
    // The file's identity when the running job started, so its digests are only
    // cached if the file is still the one that was read.
    QString activeFileIdentity;
    // What the running job digests for the image's signature.
    QList<iso::TrailingDigestRequest> activeTrailingRequests;
    // The algorithm the running or last-finished job used. Under an Auto
    // selection this is the resolved name, not the combo's "AUTO" sentinel.
    QString activeAlgorithm;

    QElapsedTimer progressElapsedTimer;
    qint64 lastProgressBytes = 0;
    double smoothedBytesPerSecond = -1.0;
};
