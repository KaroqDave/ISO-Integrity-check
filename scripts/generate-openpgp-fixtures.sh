#!/usr/bin/env bash
# Regenerates the OpenPGP test fixtures in tests/data/openpgp with GnuPG.
#
# The keys are throwaway test keys created in a temporary GnuPG home that is
# deleted afterwards; only their public halves are kept. Dates are pinned with
# --faked-system-time so the tests can assert on them. Every run creates new
# keys, so the fixtures change completely each time this is run.
set -euo pipefail

out="$(cd "$(dirname "$0")/.." && pwd)/tests/data/openpgp"
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

created=20240101T000000  # every key
signed=20250101T000000   # every signature, unless noted
revoked=20250601T000000  # after the signatures

g() { gpg --batch --quiet --no-tty --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
fpr() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr/ { print $10; exit }'; }
newkey() { g --faked-system-time "$created" --quick-gen-key "$1" "$2" "$3" "${4:-never}"; }
sign() { g --faked-system-time "$signed" "$@"; }

# GnuPG's menu numbers, not the reason codes they write: 1 is "compromised"
# (code 2, which withdraws every signature), 2 is "superseded" (code 1, which
# leaves earlier signatures standing).
revoke() {
    local certificate="$GNUPGHOME/revocation-$2.asc"
    printf 'y\n%s\n%s\n\ny\n' "$2" "$3" |
        gpg --no-tty --pinentry-mode loopback --passphrase '' --faked-system-time "$revoked" \
            --command-fd 0 --armor --output "$certificate" --gen-revoke "$1" >/dev/null 2>&1
    g --import "$certificate"
    gpg --batch --with-colons --list-keys "$1" | grep -q '^pub:r:' || { echo "Revoking $1 failed" >&2; exit 1; }
}

newkey 'Test RSA Signer <rsa@example.invalid>' rsa3072 sign
newkey 'Test Ed25519 Signer <ed25519@example.invalid>' ed25519 cert
g --faked-system-time "$created" --quick-add-key "$(fpr '<ed25519@example.invalid>')" ed25519 sign
newkey 'Test Subkey Signer <subkey@example.invalid>' rsa3072 cert
g --faked-system-time "$created" --quick-add-key "$(fpr '<subkey@example.invalid>')" rsa3072 sign
newkey 'Test Unknown Signer <unknown@example.invalid>' rsa3072 sign
newkey 'Test Weak Signer <weak@example.invalid>' rsa1024 sign
newkey 'Test DSA Signer <dsa@example.invalid>' dsa2048 sign
newkey 'Test Expiring Signer <expiring@example.invalid>' rsa3072 sign 2024-12-31
newkey 'Test Compromised Signer <compromised@example.invalid>' rsa3072 sign
newkey 'Test Superseded Signer <superseded@example.invalid>' rsa3072 sign

rm -rf "$out"
mkdir -p "$out"
cd "$out"

# The test writes example.iso with exactly this content.
iso_sum="$(printf 'ISO Integrity Check test image\n' | sha256sum | cut -d' ' -f1)"
other_sum="$(printf 'another image\n' | sha256sum | cut -d' ' -f1)"
printf '%s  example.iso\n%s  other.iso\n' "$iso_sum" "$other_sum" >SHA256SUMS

sign -u '<rsa@example.invalid>' --detach-sign -o SHA256SUMS.gpg SHA256SUMS
sign -u '<ed25519@example.invalid>' --armor --detach-sign -o SHA256SUMS.ed25519.asc SHA256SUMS
sign -u '<subkey@example.invalid>' --detach-sign -o SHA256SUMS.subkey.sig SHA256SUMS
sign -u '<rsa@example.invalid>' --textmode --detach-sign -o SHA256SUMS.text.sig SHA256SUMS
sign -u '<unknown@example.invalid>' -u '<rsa@example.invalid>' --detach-sign -o SHA256SUMS.two.sig SHA256SUMS
sign -u '<rsa@example.invalid>' --digest-algo SHA1 --detach-sign -o SHA256SUMS.sha1.sig SHA256SUMS
sign -u '<unknown@example.invalid>' --detach-sign -o SHA256SUMS.unknown.sig SHA256SUMS
sign -u '<weak@example.invalid>' --detach-sign -o SHA256SUMS.weak.sig SHA256SUMS
sign -u '<compromised@example.invalid>' --detach-sign -o SHA256SUMS.compromised.sig SHA256SUMS
sign -u '<superseded@example.invalid>' --detach-sign -o SHA256SUMS.superseded.sig SHA256SUMS
# Before the key expired at the end of 2024.
g --faked-system-time 20240601T000000 -u '<expiring@example.invalid>' --detach-sign -o SHA256SUMS.expiring.sig SHA256SUMS

revoke '<compromised@example.invalid>' 1 'Key material leaked'
revoke '<superseded@example.invalid>' 2 'Replaced by a new key'

# A Fedora-style listing, clearsigned. Its third line starts with a dash, so
# GnuPG dash-escapes it, and its fourth has trailing whitespace, which the
# signature ignores.
{
    printf '# example.iso: 31 bytes\n'
    printf 'SHA256 (example.iso) = %s\n' "$iso_sum"
    printf -- '--- end of listing\n'
    printf 'notes   \n'
} >"$GNUPGHOME/CHECKSUM"
sign -u '<ed25519@example.invalid>' --clearsign -o CHECKSUM "$GNUPGHOME/CHECKSUM"
sed 's/$/\r/' CHECKSUM >CHECKSUM.crlf
sign -u '<rsa@example.invalid>' --clearsign -o CHECKSUM.rsa "$GNUPGHOME/CHECKSUM"

for name in rsa ed25519 unknown weak dsa expiring compromised superseded; do
    g --armor --export "<$name@example.invalid>" >"$name.asc"
done
# Binary, as keyservers and `gpg --export` without --armor give it.
g --export '<subkey@example.invalid>' >subkey.gpg

# Every signature above must verify with GnuPG itself, or the fixtures are wrong.
for sig in SHA256SUMS.gpg SHA256SUMS.ed25519.asc SHA256SUMS.subkey.sig SHA256SUMS.text.sig SHA256SUMS.two.sig; do
    gpg --batch --verify "$sig" SHA256SUMS >/dev/null 2>&1 || { echo "GnuPG rejects $sig" >&2; exit 1; }
done
for doc in CHECKSUM CHECKSUM.crlf CHECKSUM.rsa; do
    gpg --batch --verify "$doc" >/dev/null 2>&1 || { echo "GnuPG rejects $doc" >&2; exit 1; }
done

{
    echo "# Fingerprints of the fixture keys, for the tests to compare against."
    for name in rsa ed25519 subkey unknown weak dsa expiring compromised superseded; do
        printf '%s %s\n' "$name" "$(fpr "<$name@example.invalid>")"
    done
} >fingerprints.txt
echo "Fixtures written to $out"
