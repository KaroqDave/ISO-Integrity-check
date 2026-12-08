#include "gui/trusted_keys_dialog.h"

#include "core/builtin_keys.h"
#include "core/cosign.h"

#include <QDateTime>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimeZone>
#include <QVBoxLayout>

#include <exception>

namespace iso {
namespace {

// What each row of the dialog's list holds: the key's fingerprint, and whether
// it is built into the app. Headings and placeholders hold neither.
constexpr int FingerprintRole = Qt::UserRole;
constexpr int BuiltInRole = Qt::UserRole + 1;

// A key's name is whatever its owner typed, so it is never read as markup.
void showPlainMessage(QWidget* parent, QMessageBox::Icon icon, const QString& text)
{
    QMessageBox box(icon, QStringLiteral("Public key"), text, QMessageBox::Ok, parent);
    box.setTextFormat(Qt::PlainText);
    box.exec();
}

QString describeKey(const pgp::PublicKey& key)
{
    QString line =
        QStringLiteral("%1 · %2").arg(pgp::formatFingerprint(key.fingerprint()), pgp::keyAlgorithmName(key.primary));
    if (key.primary.revokedAt) {
        line += QStringLiteral(" · revoked");
    } else if (key.primary.expiresAt && *key.primary.expiresAt < QDateTime::currentSecsSinceEpoch()) {
        line += QStringLiteral(" · expired %1")
                    .arg(QDateTime::fromSecsSinceEpoch(*key.primary.expiresAt, QTimeZone::utc())
                             .toString(QStringLiteral("yyyy-MM-dd")));
    }
    return QStringLiteral("%1\n%2").arg(key.displayName(), line);
}

QString describeKey(const cosign::PublicKey& key)
{
    return QStringLiteral("%1\nSHA-256 %2 · ECDSA P-256, for cosign signatures")
        .arg(key.displayName(), cosign::formatFingerprint(key.fingerprint()));
}

QString describeKey(const BuiltInKey& key)
{
    const QString description = key.openPgp ? describeKey(*key.openPgp) : describeKey(*key.cosign);
    return QStringLiteral("%1: %2\nPublished at %3").arg(key.publisher, description, key.source);
}

// What to do about a key that is built into the app: nothing when it is
// trusted already, or switching it back on when the user switched it off.
// Returns whether it was built in, and counts a key switched back on in `added`.
bool handleBuiltInKey(
    QWidget* parent, TrustedKeyStore& store, const QString& fingerprint, const QString& name, int& added)
{
    const BuiltInKey* builtIn = findBuiltInKey(fingerprint);
    if (!builtIn || store.contains(fingerprint)) {
        return false;
    }
    if (store.builtInKeyEnabled(fingerprint)) {
        showPlainMessage(
            parent,
            QMessageBox::Information,
            QStringLiteral("%1 is built into the app as %2's key, so it is trusted already.")
                .arg(name, builtIn->publisher));
        return true;
    }

    QMessageBox box(
        QMessageBox::Question,
        QStringLiteral("Public key"),
        QStringLiteral("%1 is built into the app as %2's key, but you switched it off. Switch it back on?")
            .arg(name, builtIn->publisher),
        QMessageBox::NoButton,
        parent);
    box.setTextFormat(Qt::PlainText);
    QPushButton* onButton = box.addButton(QStringLiteral("Switch on"), QMessageBox::AcceptRole);
    QPushButton* cancelButton = box.addButton(QMessageBox::Cancel);
    box.setDefaultButton(cancelButton);
    box.exec();
    if (box.clickedButton() == onButton) {
        try {
            store.setBuiltInKeyEnabled(fingerprint, true);
            ++added;
        } catch (const std::exception& error) {
            showPlainMessage(parent, QMessageBox::Warning, QString::fromUtf8(error.what()));
        }
    }
    return true;
}

// A cosign key has no name, and publishers link to the file rather than list a
// fingerprint, so it is shown in full, over two lines.
int promptToTrustCosignKey(QWidget* parent, TrustedKeyStore& store, const QByteArray& data)
{
    cosign::PublicKey key;
    try {
        key = cosign::readPublicKey(data);
    } catch (const std::exception& error) {
        showPlainMessage(parent, QMessageBox::Warning, QString::fromUtf8(error.what()));
        return 0;
    }
    int switchedOn = 0;
    if (handleBuiltInKey(parent, store, key.fingerprint(), key.displayName(), switchedOn)) {
        return switchedOn;
    }
    if (store.contains(key.fingerprint())) {
        showPlainMessage(
            parent, QMessageBox::Information, QStringLiteral("You already trust %1.").arg(key.displayName()));
        return 0;
    }

    const QString fingerprint = key.fingerprint();
    QMessageBox box(parent);
    box.setIcon(QMessageBox::Question);
    box.setWindowTitle(QStringLiteral("Trust this cosign key?"));
    box.setTextFormat(Qt::RichText);
    box.setText(QStringLiteral("<b>%1</b>").arg(key.displayName().toHtmlEscaped()));
    box.setInformativeText(
        QStringLiteral("<p>SHA-256 fingerprint:<br><code style='font-size:large'>%1<br>%2</code></p>"
                       "<p>Trust it only if this file is the cosign.pub the publisher links to from its own website "
                       "or source repository. A key that came with the download proves nothing by itself: whoever "
                       "could replace the image could replace the key too.</p>")
            .arg(cosign::formatFingerprint(fingerprint.left(32)), cosign::formatFingerprint(fingerprint.mid(32))));
    QPushButton* trustButton = box.addButton(QStringLiteral("Trust this key"), QMessageBox::AcceptRole);
    QPushButton* cancelButton = box.addButton(QMessageBox::Cancel);
    box.setDefaultButton(cancelButton);
    box.exec();
    if (box.clickedButton() != trustButton) {
        return 0;
    }

    try {
        store.add(key);
        return 1;
    } catch (const std::exception& error) {
        showPlainMessage(parent, QMessageBox::Warning, QString::fromUtf8(error.what()));
    }
    return 0;
}

} // namespace

QString chooseKeyFile(QWidget* parent, const QString& startDirectory)
{
    return QFileDialog::getOpenFileName(
        parent,
        QStringLiteral("Choose the publisher's public key"),
        startDirectory,
        QStringLiteral("Public keys (*.asc *.gpg *.key *.pub *.pgp *.pem *.txt);;All files (*)"));
}

bool keyMatchesIssuer(const pgp::PublicKey& key, const QString& issuer)
{
    QString hex = issuer;
    hex.remove(QStringLiteral("key ID"));
    hex.remove(QLatin1Char(' '));
    hex = hex.toUpper();
    if (hex.isEmpty()) {
        return false;
    }
    QList<QByteArray> fingerprints{key.primary.fingerprint};
    for (const pgp::KeyMaterial& subkey : key.subkeys) {
        fingerprints.append(subkey.fingerprint);
    }
    for (const QByteArray& fingerprint : fingerprints) {
        // A key ID is the end of the fingerprint.
        if (QString::fromLatin1(fingerprint.toHex().toUpper()).endsWith(hex)) {
            return true;
        }
    }
    return false;
}

int promptToTrustKeys(
    QWidget* parent,
    TrustedKeyStore& store,
    const QString& keyFilePath,
    const QString& signer,
    const QString& signedItem)
{
    QList<pgp::PublicKey> keys;
    try {
        const QByteArray data = readSmallFile(keyFilePath, MaxKeyFileSize, QStringLiteral("key file"));
        if (cosign::looksLikePrivateKey(data)) {
            showPlainMessage(
                parent,
                QMessageBox::Warning,
                QStringLiteral("This file holds a private key. Only the publisher's public key is needed to check a "
                               "signature, and a private key is best kept to yourself."));
            return 0;
        }
        if (cosign::looksLikePublicKey(data)) {
            return promptToTrustCosignKey(parent, store, data);
        }
        keys = pgp::readPublicKeys(data);
    } catch (const std::exception& error) {
        showPlainMessage(parent, QMessageBox::Warning, QString::fromUtf8(error.what()));
        return 0;
    }

    int added = 0;
    for (const pgp::PublicKey& key : keys) {
        if (handleBuiltInKey(parent, store, key.fingerprint(), key.displayName(), added)) {
            continue;
        }
        if (store.contains(key.fingerprint())) {
            showPlainMessage(
                parent, QMessageBox::Information, QStringLiteral("You already trust %1.").arg(key.displayName()));
            continue;
        }

        QString signerNote;
        if (!signer.isEmpty()) {
            signerNote = keyMatchesIssuer(key, signer)
                             ? QStringLiteral("<p>This is the key that signed %1.</p>").arg(signedItem.toHtmlEscaped())
                             : QStringLiteral("<p><b>This is not the key that signed %1</b>, which names %2.</p>")
                                   .arg(signedItem.toHtmlEscaped(), signer.toHtmlEscaped());
        }

        QMessageBox box(parent);
        box.setIcon(QMessageBox::Question);
        box.setWindowTitle(QStringLiteral("Trust this signing key?"));
        box.setTextFormat(Qt::RichText);
        box.setText(QStringLiteral("<b>%1</b>").arg(key.displayName().toHtmlEscaped()));
        box.setInformativeText(
            QStringLiteral("<p>Fingerprint:<br><code style='font-size:large'>%1</code></p>%2"
                           "<p>Trust it only if this fingerprint matches the one the publisher lists on its own "
                           "website. A key that came with the download proves nothing by itself: whoever could "
                           "replace the ISO could replace the key too.</p>")
                .arg(pgp::formatFingerprint(key.fingerprint()).toHtmlEscaped(), signerNote));
        QPushButton* trustButton = box.addButton(QStringLiteral("Trust this key"), QMessageBox::AcceptRole);
        QPushButton* cancelButton = box.addButton(QMessageBox::Cancel);
        box.setDefaultButton(cancelButton);
        box.exec();
        if (box.clickedButton() != trustButton) {
            continue;
        }

        try {
            store.add(key);
            ++added;
        } catch (const std::exception& error) {
            showPlainMessage(parent, QMessageBox::Warning, QString::fromUtf8(error.what()));
        }
    }
    return added;
}

TrustedKeysDialog::TrustedKeysDialog(TrustedKeyStore& store, QWidget* parent) : QDialog(parent), store_(store)
{
    setWindowTitle(QStringLiteral("Trusted signing keys"));
    resize(620, 380);

    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel(QStringLiteral(
        "Checksum files and images signed by these keys are shown as genuine. The app comes with the release keys "
        "of the distributions below, each checked against the publisher's own website; untick one to stop trusting "
        "it. Add another publisher's key only after checking it against the one on its own website: its "
        "fingerprint for an OpenPGP key, or the cosign.pub file it links to for a cosign key."));
    intro->setWordWrap(true);
    layout->addWidget(intro);

    list_ = new QListWidget;
    list_->setAccessibleName(QStringLiteral("Trusted keys"));
    list_->setSelectionMode(QAbstractItemView::SingleSelection);
    list_->setWordWrap(true);
    layout->addWidget(list_, 1);

    auto* buttons = new QHBoxLayout;
    auto* addButton = new QPushButton(QStringLiteral("Add key file..."));
    removeButton_ = new QPushButton(QStringLiteral("Remove"));
    auto* closeButtons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->addWidget(addButton);
    buttons->addWidget(removeButton_);
    buttons->addStretch();
    buttons->addWidget(closeButtons);
    layout->addLayout(buttons);

    connect(addButton, &QPushButton::clicked, this, &TrustedKeysDialog::addKey);
    connect(removeButton_, &QPushButton::clicked, this, &TrustedKeysDialog::removeSelected);
    connect(closeButtons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(list_, &QListWidget::currentItemChanged, this, &TrustedKeysDialog::updateRemoveButton);
    connect(list_, &QListWidget::itemChanged, this, &TrustedKeysDialog::builtInKeyToggled);
    reload();
}

void TrustedKeysDialog::reload()
{
    const QSignalBlocker blocker(list_);
    list_->clear();
    const auto addHeading = [this](const QString& text) {
        auto* heading = new QListWidgetItem(text);
        QFont font = heading->font();
        font.setBold(true);
        heading->setFont(font);
        heading->setFlags(Qt::ItemIsEnabled);
        list_->addItem(heading);
    };
    const auto addKeyRow = [this](const QString& description, const QString& fingerprint) {
        auto* item = new QListWidgetItem(description);
        item->setData(FingerprintRole, fingerprint);
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        list_->addItem(item);
        return item;
    };

    addHeading(QStringLiteral("Added by you"));
    const QList<pgp::PublicKey> openPgpKeys = store_.keys();
    const QList<cosign::PublicKey> cosignKeys = TrustedKeys::from(store_, false).cosign;
    for (const pgp::PublicKey& key : openPgpKeys) {
        addKeyRow(describeKey(key), key.fingerprint());
    }
    for (const cosign::PublicKey& key : cosignKeys) {
        addKeyRow(describeKey(key), key.fingerprint());
    }
    if (openPgpKeys.isEmpty() && cosignKeys.isEmpty()) {
        auto* placeholder = new QListWidgetItem(QStringLiteral("No keys yet."));
        placeholder->setFlags(Qt::NoItemFlags);
        list_->addItem(placeholder);
    }

    addHeading(QStringLiteral("Built into the app"));
    const QStringList disabled = store_.disabledBuiltInKeys();
    for (const BuiltInKey& key : builtInKeys()) {
        QListWidgetItem* item = addKeyRow(describeKey(key), key.fingerprint);
        item->setData(BuiltInRole, true);
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        item->setCheckState(disabled.contains(key.fingerprint) ? Qt::Unchecked : Qt::Checked);
        item->setToolTip(
            QStringLiteral("Untick to stop trusting this key. The fingerprint is the one %1 publishes at %2.")
                .arg(key.publisher, key.source));
    }
    updateRemoveButton();
}

void TrustedKeysDialog::updateRemoveButton()
{
    const QListWidgetItem* item = list_->currentItem();
    // A built-in key is switched off rather than removed.
    removeButton_->setEnabled(
        item && !item->data(FingerprintRole).toString().isEmpty() && !item->data(BuiltInRole).toBool());
}

void TrustedKeysDialog::builtInKeyToggled(QListWidgetItem* item)
{
    if (!item || !item->data(BuiltInRole).toBool()) {
        return;
    }
    const QString fingerprint = item->data(FingerprintRole).toString();
    const bool enabled = item->checkState() == Qt::Checked;
    if (store_.builtInKeyEnabled(fingerprint) == enabled) {
        return;
    }
    try {
        store_.setBuiltInKeyEnabled(fingerprint, enabled);
        changed_ = true;
    } catch (const std::exception& error) {
        const QSignalBlocker blocker(list_);
        item->setCheckState(enabled ? Qt::Unchecked : Qt::Checked);
        showPlainMessage(this, QMessageBox::Warning, QString::fromUtf8(error.what()));
    }
}

void TrustedKeysDialog::addKey()
{
    const QString path = chooseKeyFile(this, {});
    if (path.isEmpty()) {
        return;
    }
    if (promptToTrustKeys(this, store_, path) > 0) {
        changed_ = true;
        reload();
    }
}

void TrustedKeysDialog::removeSelected()
{
    const QListWidgetItem* item = list_->currentItem();
    if (!item || item->data(BuiltInRole).toBool()) {
        return;
    }
    const QString fingerprint = item->data(FingerprintRole).toString();
    if (!fingerprint.isEmpty() && store_.remove(fingerprint)) {
        changed_ = true;
    }
    reload();
}

} // namespace iso
