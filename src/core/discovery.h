#pragma once

#include "core/checksum.h"

#include <QString>

#include <optional>

namespace iso {

struct DiscoveredChecksum {
    ChecksumListing listing;
    // The listing's entry for the ISO.
    ParsedChecksum entry;
    // Whether the listing carries a signature (clearsigned, or a detached
    // signature next to it), which is worth more than a stronger hash.
    bool signatureAvailable = false;
};

// Looks in the ISO's own folder for the checksum file that was downloaded with
// it (SHA256SUMS, sha256sum.txt, Fedora's CHECKSUM, <name>.iso.sha256 and the
// like) and returns the one with an entry for the ISO. When several have one,
// a signed listing beats an unsigned one and a stronger hash a weaker one.
// Files that merely sit in the same folder are never used: the listing must
// name the ISO, or be named after it and name nothing else.
std::optional<DiscoveredChecksum> findChecksumFileFor(const QString& isoPath);

} // namespace iso
