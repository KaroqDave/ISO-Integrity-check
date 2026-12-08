#pragma once

#include "core/signatures.h"

#include <QDialog>
#include <QList>
#include <QString>
#include <QStringList>

class QListWidget;
class QPushButton;
class QWidget;

namespace iso {

// Lets the user pick a public key file. Empty when they cancel.
QString chooseKeyFile(QWidget* parent, const QString& startDirectory);

// Asks, key by key, whether to trust the keys in `keyFilePath`, showing each
// fingerprint to compare with the one on the publisher's website. The file may
// hold OpenPGP keys or a cosign public key (cosign.pub). `signer` is what the
// signature on screen names (a formatted fingerprint or key ID), so the
// question can say whether this is the key that made `signedItem`. Returns how
// many keys were added.
int promptToTrustKeys(
    QWidget* parent,
    TrustedKeyStore& store,
    const QString& keyFilePath,
    const QString& signer = {},
    const QString& signedItem = QStringLiteral("the checksum file"));

// Whether `key`, or one of its subkeys, is the key `issuer` names.
bool keyMatchesIssuer(const pgp::PublicKey& key, const QString& issuer);

// The keys the user trusts, to add to and remove from.
class TrustedKeysDialog : public QDialog {
    Q_OBJECT

  public:
    explicit TrustedKeysDialog(TrustedKeyStore& store, QWidget* parent = nullptr);

    // Whether a key was added or removed while it was open.
    bool changed() const { return changed_; }

  private:
    void reload();
    void addKey();
    void removeSelected();

    TrustedKeyStore& store_;
    // The fingerprint of the key on each row, of either kind.
    QStringList fingerprints_;
    QListWidget* list_ = nullptr;
    QPushButton* removeButton_ = nullptr;
    bool changed_ = false;
};

} // namespace iso
