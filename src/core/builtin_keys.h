#pragma once

#include "core/cosign.h"
#include "core/openpgp.h"

#include <QList>
#include <QString>

#include <optional>

// The release keys of well-known distributions, built into the app so their
// signatures check with nothing to set up: finding a publisher's key, and
// knowing it is the right one, is the hard part of checking a signature.
//
// They live in resources/publisher-keys, listed in publishers.json with the
// publisher's own page each fingerprint was checked against. The user can
// switch any of them off (TrustedKeyStore::setBuiltInKeyEnabled). A key the
// publisher revokes stays trusted until an update of the app drops it.
namespace iso {

struct BuiltInKey {
    // Whose releases it signs: "Ubuntu".
    QString publisher;
    // Upper-case hexadecimal: the OpenPGP fingerprint, or the SHA-256 of a
    // cosign key.
    QString fingerprint;
    // The publisher's page that lists the fingerprint or links the key.
    QString source;
    // Exactly one is set.
    std::optional<pgp::PublicKey> openPgp;
    std::optional<cosign::PublicKey> cosign;

    // The key's own name: its user ID, or "Bazzite cosign key 1A2B ..." for
    // a cosign key.
    QString displayName() const;
};

// Every built-in key, read once. A key whose fingerprint is not the one its
// entry in publishers.json gives is left out.
const QList<BuiltInKey>& builtInKeys();
// The built-in key with this fingerprint, or nullptr.
const BuiltInKey* findBuiltInKey(const QString& fingerprint);

} // namespace iso
