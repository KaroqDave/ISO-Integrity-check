#!/usr/bin/env bash
# Fetches a publisher's OpenPGP key by its full fingerprint and writes it to
# resources/publisher-keys/<name>.asc, for the keys built into the app.
#
#   scripts/fetch-publisher-key.sh 882DCFE48E2051D48E2562ABF3B607488DB35A47 cachyos
#
# Only the fingerprint matters: take it from the publisher's own website, never
# from the key or a keyserver. A keyserver serves whatever key carries the
# fingerprint asked for, so the key it returns is the right one exactly when
# the fingerprint is. The key is cut down to itself, its user IDs and its own
# signatures (gpg's export-minimal), so certifications by other people do not
# end up in the app, and it is refused unless its fingerprint is the one given.
#
# The script does not touch publishers.json. Add the entry by hand, with the
# page the fingerprint was checked against as its source.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 FINGERPRINT NAME" >&2
    exit 2
fi
fingerprint="$(echo "$1" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
name="$2"
if [[ ! "$fingerprint" =~ ^[0-9A-F]{40}$ ]]; then
    echo "A full 40-character fingerprint is needed, not a key ID." >&2
    exit 2
fi
if [[ ! "$name" =~ ^[a-z0-9-]+$ ]]; then
    echo "The name may hold only lower-case letters, digits and hyphens." >&2
    exit 2
fi

out="$(cd "$(dirname "$0")/.." && pwd)/resources/publisher-keys/$name.asc"
work="$(mktemp -d)"
GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

curl -fsS --max-time 60 -o "$work/key.asc" \
    "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$fingerprint"
gpg --batch --quiet --import "$work/key.asc" 2>/dev/null

found="$(gpg --batch --with-colons --list-keys "$fingerprint" 2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')"
if [[ "$found" != "$fingerprint" ]]; then
    echo "The keyserver has no key with fingerprint $fingerprint." >&2
    exit 1
fi

gpg --batch --armor --export-options export-minimal,export-clean --export "$fingerprint" >"$work/minimal.asc"
# Exactly one primary key, and the one asked for.
primaries="$(gpg --batch --with-colons --show-keys "$work/minimal.asc" 2>/dev/null | awk -F: '/^pub/' | wc -l)"
first="$(gpg --batch --with-colons --show-keys "$work/minimal.asc" 2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')"
if [[ "$primaries" -ne 1 || "$first" != "$fingerprint" ]]; then
    echo "The exported key is not the one asked for." >&2
    exit 1
fi

mkdir -p "$(dirname "$out")"
cp "$work/minimal.asc" "$out"
gpg --batch --show-keys --with-fingerprint "$out"
echo "Written to $out. Now add it to resources/publisher-keys/publishers.json, with the page its fingerprint was checked against."
