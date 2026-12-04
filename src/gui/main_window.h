#pragma once

#include "core/checksum.h"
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
    void applyImportedChecksum(const iso::ParsedChecksum& parsed, const QString& checksumPath);
    bool reresolveImportedChecksum();
    QString importDetail(const iso::ParsedChecksum& parsed, const QString& checksumPath) const;
    void browseChecksumFile();
    void setIsoFile(const QString& path);
    // anyFileType skips the extension check, for a file the user picked
    // explicitly (the file dialog's "All files", or "Open with").
    bool trySetIsoFile(const QString& path, bool anyFileType = false);
    bool tryImportChecksumFile(const QString& path, bool anyFileType = false);
    void rejectWrongFileType(const QString& path, const QString& expectedDescription);
    void onExpectedEdited(const QString& text);
    QString mismatchHint(const QString& algorithm, const QString& expectedChecksum) const;
    void onVerifyOrCancelClicked();
    void startVerification();
    void cancelVerification();
    void finishVerification(const iso::VerificationResult& result, quint64 jobToken);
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
    std::optional<QString> inferredAlgorithm() const;
    QString resolvedAlgorithm() const;
    QStringList autoHashSet() const;
    QString currentFileIdentity() const;
    QString cachedHashForSelection() const;
    void refreshComputedFromCache();
    void cacheComputedHashes(const QHash<QString, QString>& hashes);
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
    QTextEdit* mismatchDetailView = nullptr;
    QGroupBox* fileSection = nullptr;
    QGroupBox* inputSection = nullptr;

    // Hashes already computed for the file currently in fileEdit, so switching the
    // algorithm after a run does not re-read the ISO. Keyed by algorithm name and
    // guarded by a path+size+mtime identity so an edited file invalidates it.
    QString cachedFileIdentity;
    QHash<QString, QString> cachedHashes;

    // The checksum file the expected field was last filled from, and the value
    // it put there. A file imported before the ISO was chosen had no file name
    // to match, so when the ISO changes while the field still holds that value
    // the file is read again for the new ISO's own entry.
    QString importedChecksumPath;
    QString importedChecksum;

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
    // The algorithm the running or last-finished job used. Under an Auto
    // selection this is the resolved name, not the combo's "AUTO" sentinel.
    QString activeAlgorithm;

    QElapsedTimer progressElapsedTimer;
    qint64 lastProgressBytes = 0;
    double smoothedBytesPerSecond = -1.0;
};
