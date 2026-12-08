#include "gui/trusted_keys_dialog.h"

#include "core/cosign.h"

#include <QDateTime>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QTimeZone>
#include <QVBoxLayout>

#include <exception>

namespace iso {
namespace {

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
        "Checksum files and images signed by these keys are shown as genuine. Add a publisher's key only after "
        "checking it against the one on the publisher's own website: its fingerprint for an OpenPGP key, or the "
        "cosign.pub file it links to for a cosign key."));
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
    connect(list_, &QListWidget::currentRowChanged, this, [this](int row) { removeButton_->setEnabled(row >= 0); });
    reload();
}

void TrustedKeysDialog::reload()
{
    fingerprints_.clear();
    list_->clear();
    for (const pgp::PublicKey& key : store_.keys()) {
        fingerprints_.append(key.fingerprint());
        list_->addItem(describeKey(key));
    }
    for (const cosign::PublicKey& key : store_.cosignKeys()) {
        fingerprints_.append(key.fingerprint());
        list_->addItem(describeKey(key));
    }
    if (fingerprints_.isEmpty()) {
        auto* placeholder = new QListWidgetItem(QStringLiteral("No keys yet."));
        placeholder->setFlags(Qt::NoItemFlags);
        list_->addItem(placeholder);
    }
    removeButton_->setEnabled(false);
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
    const int row = list_->currentRow();
    if (row < 0 || row >= fingerprints_.size()) {
        return;
    }
    if (store_.remove(fingerprints_.at(row))) {
        changed_ = true;
    }
    reload();
}

} // namespace iso
