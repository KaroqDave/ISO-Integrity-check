#!/usr/bin/env bash
# Regenerates the fixtures in tests/data/image-signatures: signatures over a
# disk image itself (name.iso.sig), the way Arch Linux and CachyOS sign theirs
# with OpenPGP and Bazzite with cosign.
#
# The keys are throwaway test keys made in a temporary directory that is
# deleted afterwards; only their public halves are kept. GnuPG's clock is
# pinned with --faked-system-time so the tests can assert on dates.
#
# cosign's `sign-blob --key` writes a base64 ECDSA P-256 signature (ASN.1 DER)
# over the file's SHA-256, and its cosign.pub is a PEM public key. OpenSSL
# makes exactly that, so cosign itself is not needed.
set -euo pipefail

out="$(cd "$(dirname "$0")/.." && pwd)/tests/data/image-signatures"
work="$(mktemp -d)"
GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

created=20240101T000000
signed=20250101T000000

g() { gpg --batch --quiet --no-tty --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
fpr() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr/ { print $10; exit }'; }
sign() { g --faked-system-time "$signed" "$@"; }

g --faked-system-time "$created" --quick-gen-key 'Test Image Signer <image@example.invalid>' rsa3072 sign never
g --faked-system-time "$created" --quick-gen-key 'Test Ed25519 Image Signer <image-ed25519@example.invalid>' \
    ed25519 sign never

rm -rf "$out"
mkdir -p "$out"
cd "$out"

# The tests write example.iso with exactly this content.
image="$work/example.iso"
printf 'ISO Integrity Check test image\n' >"$image"

# OpenPGP, as CachyOS and Arch Linux publish it: binary and detached.
sign -u '<image@example.invalid>' --digest-algo SHA256 --detach-sign -o example.iso.sig "$image"
sign -u '<image-ed25519@example.invalid>' --digest-algo SHA512 --armor --detach-sign -o example.iso.ed25519.asc \
    "$image"
# A text signature, which hashes the file with its line endings changed.
sign -u '<image@example.invalid>' --textmode --detach-sign -o example.iso.text.sig "$image"
g --armor --export '<image@example.invalid>' >image-rsa.asc
g --armor --export '<image-ed25519@example.invalid>' >image-ed25519.asc
for sig in example.iso.sig example.iso.ed25519.asc example.iso.text.sig; do
    gpg --batch --verify "$sig" "$image" >/dev/null 2>&1 || { echo "GnuPG rejects $sig" >&2; exit 1; }
done

# cosign, as Bazzite publishes it.
openssl ecparam -name prime256v1 -genkey -noout -out "$work/cosign.key"
openssl ec -in "$work/cosign.key" -pubout -out cosign.pub 2>/dev/null
openssl dgst -sha256 -sign "$work/cosign.key" "$image" | base64 -w0 >example.iso.cosign.sig
openssl ecparam -name prime256v1 -genkey -noout -out "$work/other.key"
openssl ec -in "$work/other.key" -pubout -out other-cosign.pub 2>/dev/null
openssl dgst -sha256 -verify cosign.pub -signature <(base64 -d example.iso.cosign.sig) "$image" >/dev/null ||
    { echo "OpenSSL rejects example.iso.cosign.sig" >&2; exit 1; }

{
    echo "# Fingerprints of the fixture keys, for the tests to compare against."
    printf 'image-rsa %s\n' "$(fpr '<image@example.invalid>')"
    printf 'image-ed25519 %s\n' "$(fpr '<image-ed25519@example.invalid>')"
    # cosign keys go by the SHA-256 of their DER encoding.
    for name in cosign other-cosign; do
        printf '%s %s\n' "$name" \
            "$(openssl pkey -pubin -in "$name.pub" -outform DER | sha256sum | cut -d' ' -f1 | tr a-f A-F)"
    done
} >fingerprints.txt
echo "Fixtures written to $out"
