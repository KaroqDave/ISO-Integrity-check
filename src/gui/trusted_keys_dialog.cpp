#include "gui/trusted_keys_dialog.h"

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

} // namespace

QString chooseKeyFile(QWidget* parent, const QString& startDirectory)
{
    return QFileDialog::getOpenFileName(
        parent,
        QStringLiteral("Choose the publisher's public key"),
        startDirectory,
        QStringLiteral("OpenPGP public keys (*.asc *.gpg *.key *.pub *.pgp *.txt);;All files (*)"));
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

int promptToTrustKeys(QWidget* parent, TrustedKeyStore& store, const QString& keyFilePath, const QString& signer)
{
    QList<pgp::PublicKey> keys;
    try {
        keys = readKeyFile(keyFilePath);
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
                             ? QStringLiteral("<p>This is the key that signed the checksum file.</p>")
                             : QStringLiteral("<p><b>This is not the key that signed the checksum file</b>, which "
                                              "names %1.</p>")
                                   .arg(signer.toHtmlEscaped());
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
        "Checksum files signed by these keys are shown as genuine. Add a publisher's key only after checking its "
        "fingerprint against the one on the publisher's own website."));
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
    keys_ = store_.keys();
    list_->clear();
    for (const pgp::PublicKey& key : keys_) {
        list_->addItem(describeKey(key));
    }
    if (keys_.isEmpty()) {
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
    if (row < 0 || row >= keys_.size()) {
        return;
    }
    if (store_.remove(keys_.at(row).fingerprint())) {
        changed_ = true;
    }
    reload();
}

} // namespace iso
