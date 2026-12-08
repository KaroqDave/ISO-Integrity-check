# ISO Integrity Check

[![Build](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml/badge.svg)](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml)
[![Latest release](https://img.shields.io/github/v/release/KaroqDave/ISO-Integrity-check?label=release)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![Nightly build](https://img.shields.io/badge/nightly-download-6b7280)](https://github.com/KaroqDave/ISO-Integrity-check/releases/tag/nightly)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-blue)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A cross-platform desktop app for checking ISO file integrity with trusted checksums.

Pick your ISO, paste the checksum from the vendor's download page, and the app tells you whether the download arrived intact — with a per-character diff when it did not. The hash type defaults to **Auto**, so you do not even need to know which algorithm the vendor used.

If you downloaded the checksum file too, there is nothing to paste: the app finds it next to the ISO. When that file is signed, as Ubuntu's, Debian's and Fedora's are, it checks the signature against the publisher's key. A match then shows the ISO is exactly what the publisher released, not just what the checksum file says. When the ISO itself is signed, as CachyOS's and Bazzite's are with a `.iso.sig` beside it, that signature is checked too, in the same read. The release keys of Ubuntu, Debian, Fedora, Linux Mint, Arch Linux, CachyOS and Bazzite come built in, so for those there is no key to find or add.

Built with C++ and Qt 6, with a matching headless CLI for scripting.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/app-dark.png">
  <img src="docs/images/app-light.png" alt="ISO Integrity Check with an Ubuntu ISO chosen, its checksum taken from the SHA256SUMS next to it, and that file's signature confirmed by Ubuntu's key, built into the app." width="960">
</picture>

An Ubuntu download, its checksum found in the `SHA256SUMS` beside it, and that file's signature confirmed by the key built into the app, ready to verify.

## What's New in 1.5.0

- **Signed checksum files are checked.** Ubuntu's `SHA256SUMS.gpg`, Debian's `SHA256SUMS.sign` and Fedora's clearsigned `CHECKSUM` are checked against the publisher's key, so a match shows the ISO is what the publisher released, not just what the checksum file beside it says. OpenPGP signatures with RSA and Ed25519 keys are checked by the app's own code; GnuPG is not needed. See [Signed Checksum Files](#signed-checksum-files).
- **Signatures over the ISO itself are checked.** The `<name>.iso.sig` that Arch Linux, CachyOS and Tails publish with OpenPGP, and that Bazzite publishes with cosign, is found next to the ISO and checked in the same read as its checksum, so it costs no second pass. A good signature from a key you trust settles it, with or without a checksum. See [Signed ISOs](#signed-isos).
- **Publisher keys are built in.** The release keys of Ubuntu, Debian, Fedora, Linux Mint, Arch Linux, CachyOS and Bazzite come with the app, each checked against the publisher's own website, so their signatures are checked with nothing to look up or add. Each can be switched off. See [Built-in publisher keys](#built-in-publisher-keys).
- **The checksum file is found for you.** Choose an ISO, and the `SHA256SUMS`, `CHECKSUM` or `<name>.iso.sha256` downloaded next to it fills in its checksum. See [Checksum files found next to the ISO](#checksum-files-found-next-to-the-iso).
- **BLAKE2b is supported, and SHA3 is no longer mistaken for SHA256.** BLAKE2b shares its length with SHA512, and SHA3-256 with SHA256, so 1.4.0 checked Arch Linux's `b2sums.txt` as SHA512 and reported a mismatch for a perfectly good download. BLAKE2b is now computed, and labels, section headers and the checksum file's name say which algorithm a checksum is. A checksum of a type the app still cannot compute, such as SHA3-256, is reported by name, with a pointer to the SHA256 or SHA512 one instead.
- **More checksum files import.** The `CHECKSUM` files of Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD, Gentoo's `.DIGESTS`, and `openssl dgst` output, alongside `SHA256SUMS` and the rest. Where a file lists several checksums for the ISO, SHA256 or SHA512 is used ahead of SHA1 and MD5.
- **Renamed downloads are recognised.** A checksum file imported before the ISO is chosen is matched again once it is. When the file has no line for the ISO — a download saved as `ubuntu (1).iso`, say — the app and the CLI tell you which line they used, and after verifying compare the download with every other line too, so it is matched to the name it was published under.
- **Paste the whole line.** `<hash>  file.iso`, `SHA256: <hash>`, several lines of a SUMS file and digests written in groups are taken as they appear on download pages, in the app and in the CLI's `--expected`.
- **No re-reads for answers already known.** Verifying an unchanged file again, or against a checksum pasted after the run, is answered from the digests already computed.
- **A download still being written is not called corrupt.** A file that changes while it is read is reported as such, not as a mismatch.
- **Disk images other than ISOs** — `.img`, `.img.xz`, `.qcow2`, `.vmdk`, `.wim`, `.dmg` and more — can be dropped in, and **Browse...** can pick any file.
- **Nothing is saved outside the app's folder.** Settings, which 1.4.0 kept in the registry on Windows and in `~/.config` on Linux, are now kept with the keys you trust in an `ISO Integrity Check data` folder next to the program, or next to the `.AppImage`. Deleting the app's folder removes every trace of it. Settings from 1.4.0 are not carried over. See [Where the app keeps its data](#where-the-app-keeps-its-data).
- **Verifiable downloads.** Each release now comes with a `SHA256SUMS` file and build provenance for the Windows zip and the AppImage. See [Verifying your download](#verifying-your-download).
- **Nightly and preview builds.** The current `main` and each open pull request can be downloaded as pre-releases to try before a release, and name themselves beside the version. See [Download](#download-ready-to-run).

Hash values, and how fast each type is computed, are unchanged.

See the [full release notes](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest) for everything else.

### Previously, in 1.4.0

- **Several hash types cost about as much as the slowest one.** Each digest runs on its own core, so a run is bounded by the slowest algorithm rather than the sum of them all. On a 4 GiB ISO, SHA256 + SHA512 is about 1.3x quicker than 1.3.1 and all four types about 2.7x. Auto with no checksum pasted computes SHA256 and SHA512 for roughly the price of SHA512 alone.
- **A quicker read path.** Read buffers are reused instead of reallocated for every chunk, and more of the file is kept in flight ahead of the digests. Worth a few percent on a single hash type, on top of the above.
- **New option: bypass the system file cache.** Under **Options** in the app, or `--unbuffered` on the CLI. Verifying a large ISO normally fills the operating system's cache with several gigabytes that will never be read again, pushing out whatever else was in it. This reads past that cache instead. It is slightly slower for a file that is still cached — the usual case right after a download — so it is off by default. See [Performance](#performance).
- **New `iso-hash-bench` tool** for anyone building from source, reporting whether hashing on a given machine and drive is limited by the disk or by the digest.

Hash values are unchanged, and so is everything about how verification behaves. This release is about how long it takes.

## Features

- **Auto hash type**, selected by default, that identifies the algorithm from the length of the checksum you pasted and computes just that one — as fast as picking the type by hand, without needing to know which the vendor used. SHA512 and BLAKE2b share a length, so for those it checks both in the same read, at the cost of one. With no checksum pasted it computes SHA256 and SHA512 in one read, so one pasted afterwards verifies without a second pass.
- **Cancellable verification** that runs off the UI thread, with live progress, throughput, and an estimated time remaining for large ISO files.
- **Smart checksum input**: pasted checksums are validated as you type, the algorithm is auto-detected from the checksum length, and mismatches highlight all differing characters in a side-by-side comparison panel below the result. Paste a whole line straight from a download page (`<hash>  file.iso`, `SHA256: <hash>`, several lines of a SUMS file, a digest split into groups) and the checksum is taken out of it, for your ISO.
- **Import checksum files** in plain, GNU, BSD, and `openssl dgst` styles: `SHA256SUMS`, `*.sha256`, `*.sha512`, `*.sha1`, `*.md5`, `*.b2`, `*.txt`, the `CHECKSUM` files of Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD, and `.DIGESTS` files. The line for the selected ISO is picked automatically, even if you import before choosing the ISO. When the file has no line for it you are warned, and a download your browser saved as `name (1).iso` is still recognised by its contents.
- **Finds the checksum file for you**: choose an ISO, and the `SHA256SUMS`, `CHECKSUM` or `<name>.iso.sha256` downloaded next to it fills in its checksum. Only a file that lists the ISO is used. See [Checksum files found next to the ISO](#checksum-files-found-next-to-the-iso).
- **Checks the publisher's signature** on the checksum file (`SHA256SUMS.gpg`, `SHA256SUMS.sign`, a clearsigned `CHECKSUM`), so a match shows the checksum came from the publisher. It handles OpenPGP signatures with RSA and Ed25519 keys, and has its own code to check them, so GnuPG is not needed. See [Signed Checksum Files](#signed-checksum-files).
- **Checks the signature over the ISO itself** (`<name>.iso.sig`), made with OpenPGP like Arch Linux's, CachyOS's and Tails', or with cosign like Bazzite's, in the same read as the checksum. See [Signed ISOs](#signed-isos).
- **Comes with the publishers' keys**: the release keys of Ubuntu, Debian, Fedora, Linux Mint, Arch Linux, CachyOS and Bazzite are built in, so their signatures need no setup. See [Built-in publisher keys](#built-in-publisher-keys).
- **No re-reads for answers already known**: digests computed for a file are kept for as long as it is unchanged, so verifying it again, or against a checksum pasted after the run, is instant.
- **Guards against misleading results**: a file that changes while it is being read (a download still being written) is reported as such rather than as a mismatch, and a checksum labelled with an algorithm the app cannot compute, such as SHA3-256 with the length of SHA256, is reported by name rather than failing as a bogus mismatch.
- **ISO and other disk images**: `.iso`, `.img`, `.img.xz`, `.qcow2`, `.vmdk`, `.wim`, `.dmg` and other image and archive formats can be dropped in, and any file at all can be picked with **Browse...**.
- **Drag and drop** an image or checksum file straight onto the matching section. A signature, of a checksum file or of the ISO, or a publisher's public key can be dropped too.
- **SHA256, SHA512, BLAKE2b, SHA1, and MD5**, with native hashing via Windows CNG (BCrypt), OpenSSL when available on Linux/Unix, and Qt's `QCryptographicHash` as a fallback (and for BLAKE2b on Windows, which CNG lacks). Asking for more than one reads the file once and computes the digests side by side, so the cost is the slowest algorithm rather than the total.
- **Light, dark, and system themes**, and it remembers your window, theme, last-used folders, and cache preference between runs.
- **Headless CLI** (`iso-integrity-check-cli`) that shares the same core for scripting and automation.
- **Leaves nothing behind**: settings and trusted keys are kept in a folder next to the program, never in the registry or your user profile, so deleting the app's folder removes it completely. See [Where the app keeps its data](#where-the-app-keeps-its-data).
- **Cross-platform**: native Windows build and a portable Linux AppImage.

## Download (Ready To Run)

| Build | What it is | Download |
| --- | --- | --- |
| **Stable** | The latest release. Use this one. | [Latest release](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest) |
| **Nightly** | The current state of `main`, rebuilt after every change to it. | [Nightly build](https://github.com/KaroqDave/ISO-Integrity-check/releases/tag/nightly) |
| **Preview** | One per open pull request, to try a change before it is merged. | [Releases](https://github.com/KaroqDave/ISO-Integrity-check/releases), titled "Preview of pull request #N" |

Nightly and preview builds are marked as pre-releases, and the app names them beside its version (for example "nightly build 57") in the title bar, in About and in `iso-integrity-check-cli --version`. They are for testing: check an ISO that matters with a released version as well. Every build is installed the same way:

### Windows

1. Download `ISO-Integrity-Check-<version>.zip`.
2. Extract it to a folder you can write to, such as your Documents folder. The app keeps its settings in a folder beside the executable, so a folder like `C:\Program Files`, which needs administrator rights to write to, means they are not saved. See [Where the app keeps its data](#where-the-app-keeps-its-data).
3. Run `iso-integrity-check.exe`.

Keep the DLLs and plugin folders next to the executable. If Windows reports missing runtime DLLs, install the latest [Microsoft Visual C++ Redistributable (x64)](https://aka.ms/vs/17/release/vc_redist.x64.exe).

### Linux (AppImage)

1. Download `ISO-Integrity-Check-<version>-x86_64.AppImage`.
2. Make it executable and run it:

```bash
chmod +x ISO-Integrity-Check-*-x86_64.AppImage
./ISO-Integrity-Check-*-x86_64.AppImage
```

The app keeps its settings in an `ISO Integrity Check data` folder beside the `.AppImage` file, so give it a folder of its own if you would rather not have that folder in, say, Downloads. See [Where the app keeps its data](#where-the-app-keeps-its-data).

The AppImage works on Ubuntu 22.04+, Fedora, Arch, and other recent x86_64 distros. On systems without FUSE2 (some Ubuntu 24.04+ setups), install `libfuse2` or extract and run manually:

```bash
./ISO-Integrity-Check-*-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun
```

### Verifying your download

From 1.5.0, each release includes a `SHA256SUMS` file. Check a download against it with `sha256sum -c SHA256SUMS --ignore-missing`, or with this app itself once you have a copy you trust.

A checksum published next to the download only proves the file arrived intact. To also prove it was built by this repository's release workflow, from the tagged source, check its build provenance with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify ISO-Integrity-Check-<version>-x86_64.AppImage --repo KaroqDave/ISO-Integrity-check
```

Nightly and preview builds include `SHA256SUMS` as well, but no attestation: only the release workflow signs one.

### Where the app keeps its data

The app writes nothing outside its own folder. Its settings and the keys you trust are kept in a folder named `ISO Integrity Check data`, made next to the program the first time there is something to save: next to `iso-integrity-check.exe` on Windows, and next to the `.AppImage` file on Linux. Nothing goes in the registry or in your user profile, so deleting the app's folder removes every trace of it, and copying it, to a USB stick for example, takes your settings and keys along.

| In `ISO Integrity Check data` | What it holds |
| --- | --- |
| `settings.ini` | The window's size and position, the theme, the last-used folders and the cache option |
| `trusted-keys/` | The signing keys you added, one file each, and `disabled-built-in-keys.txt`, the [built-in keys](#built-in-publisher-keys) you switched off |
| `QtProject.conf` (Linux only) | The file dialog's recent folders and view |

The CLI uses the data folder next to it, so the app and the CLI share their keys when they are in the same folder, as they are in the Windows download.

The folder has to be one the app can write to. Where it cannot, for example under `C:\Program Files`, the app still checks ISOs, but does not keep its settings, and adding a key fails with an error.

Earlier versions kept their data elsewhere, and this one does not read it, since reading the registry would write to it again. To remove what they left behind:

- **Windows:** the registry key `HKEY_CURRENT_USER\Software\KaroqDave\ISO Integrity Check` (settings), and the folder `%LOCALAPPDATA%\KaroqDave\ISO Integrity Check` (keys added with a nightly or preview build of 1.5.0). `HKEY_CURRENT_USER\Software\QtProject` holds the file dialog's history of every program built with Qt, this one included.
- **Linux:** `~/.config/KaroqDave/ISO Integrity Check.conf`, `~/.local/share/KaroqDave/ISO Integrity Check` and `~/.config/QtProject.conf`, which other Qt programs share.

Some things are recorded by the system rather than the app, as for any program: Windows remembers the folders chosen in its open-file dialog, and on Linux the AppImage is mounted under `/tmp` while it runs.

## Build From Source

Prerequisites:

- CMake 3.21 or newer.
- Qt 6.8 or newer with the `Core` and `Widgets` components (plus `Test` to run the C++ tests). The window tests run on Qt's offscreen platform, so they need no display, and keep their settings in a temporary directory rather than yours.
- OpenSSL/libcrypto development headers are recommended on Linux/Unix for faster native hashing. If OpenSSL is missing, the build falls back to Qt hashing.
- A C++17 compiler: MSVC (Visual Studio 2022+) on Windows, or GCC/Clang on Linux.

Make sure CMake can find Qt. The simplest way is to point `CMAKE_PREFIX_PATH` at your Qt kit, either as an environment variable (recommended) or on the command line:

```powershell
# Windows (PowerShell)
$env:CMAKE_PREFIX_PATH = "C:\Qt\6.10.3\msvc2022_64"
```

```bash
# Linux
export CMAKE_PREFIX_PATH=/path/to/Qt/6.x/gcc_64
```

### Build with presets (recommended)

The project ships a `CMakePresets.json`, so configuring and building is two commands:

```bash
cmake --preset windows   # use "linux" on Linux
cmake --build --preset windows
ctest --preset windows
```

The Windows build runs `windeployqt` afterwards, so Qt runtime DLLs and plugins are copied beside the executable. Output:

- Windows: `build\Release\iso-integrity-check.exe`
- Linux: `build/iso-integrity-check`

### Build without presets

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH="C:\Qt\6.10.3\msvc2022_64"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On Linux, add `-DCMAKE_BUILD_TYPE=Release`. If your Qt installation does not include the `Test` component, configure with `-DISO_BUILD_TESTS=OFF` to build just the apps.

Linux development packages by distro:

| Distro | Packages |
|--------|----------|
| Ubuntu/Debian | `qt6-base-dev`, `cmake`, `g++`, `libssl-dev`, `libgl1-mesa-dev`, `libxkbcommon-dev` |
| Fedora | `qt6-qtbase-devel`, `cmake`, `gcc-c++`, `openssl-devel`, `mesa-libGL-devel`, `libxkbcommon-devel` |
| Arch | `qt6-base`, `cmake`, `gcc`, `openssl`, `mesa`, `libxkbcommon` |

### Editor / IntelliSense setup (clangd)

clangd resolves Qt and MSVC headers from a `compile_commands.json` file. On Linux, configuring (above) creates it in `build/` automatically. On Windows, the Visual Studio generator does not emit one, so run this once after cloning (and again when you add or move source files):

```powershell
./scripts/generate-compile-commands.ps1
```

It writes `compile_commands.json` to the repo root; reload the editor window afterwards.

### Regenerating the README screenshots

The screenshots at the top of this file are the real window, rendered by the window tests on Qt's offscreen platform:

```bash
ISO_GUI_SNAPSHOTS=docs/images ./build/iso-gui-tests rendersTheMainWindow
```

That writes `docs/images/app-light.png` and `app-dark.png` with first-run settings. The window shows Ubuntu 26.04.1's real `SHA256SUMS` and signature from `tests/data/builtin-keys`, found next to a stand-in ISO in a temporary `Downloads` folder, and is made tall enough to show everything without scrolling. Render them on Linux with the Inter font installed (`fonts-inter` on Debian and Ubuntu), which the app uses where Segoe UI is missing. Review both, and regenerate them whenever the main window changes.

### Signature test fixtures

The keys, signatures and clearsigned files in `tests/data/openpgp` come from GnuPG, made by `scripts/generate-openpgp-fixtures.sh`. Those in `tests/data/image-signatures`, signatures over a small test image with OpenPGP and cosign keys, come from `scripts/generate-image-signature-fixtures.sh`, which uses GnuPG and OpenSSL (OpenSSL makes the same signature `cosign sign-blob --key` does, so cosign is not needed). Both scripts fix the clock, so the dates the tests check stay put, and check every signature with gpg or openssl before keeping it. They need running again only to add a fixture. Everything under `tests/data` is stored byte for byte (see `.gitattributes`): a changed line ending would break the signatures. `tests/data/builtin-keys` holds Ubuntu 26.04.1's real `SHA256SUMS` and its signature, which the tests check with the built-in Ubuntu key.

### Adding a built-in publisher key

The [built-in keys](#built-in-publisher-keys) are in `resources/publisher-keys`, listed in `publishers.json`. To add one:

1. Take the key's full fingerprint from the publisher's own website, never from the key or a keyserver.
2. For an OpenPGP key, run `scripts/fetch-publisher-key.sh <FINGERPRINT> <name>`. It fetches the key by that fingerprint from keyserver.ubuntu.com, keeps only the key itself, its user IDs and its own signatures, refuses anything but the key asked for, and writes `resources/publisher-keys/<name>.asc`. For a cosign key, save the `cosign.pub` the publisher's repository holds; its fingerprint is `openssl pkey -pubin -in cosign.pub -outform DER | sha256sum`.
3. Add an entry to `publishers.json` with the publisher's name, the file, `openpgp` or `cosign`, the fingerprint, and as `source` the page the fingerprint was checked against. Add the file to `publisher-keys.qrc`.
4. Add the key to the table in [Built-in publisher keys](#built-in-publisher-keys).

The app leaves out any key whose fingerprint is not the one its entry gives, and the tests fail when an entry does not load, or a key has expired or been revoked.

### Preview and nightly builds

The Build workflow publishes what it builds as a pre-release once every job has passed: a pull request from a branch of this repository as `preview-pr-N`, and each change to `main` as `nightly`. It adds a `SHA256SUMS`, and on a pull request it keeps one comment up to date with the download link. A newer commit's build replaces the pre-release, and the Preview cleanup workflow deletes a pull request's preview when it closes. Pull requests from forks get no preview, because their runs cannot write to the repository.

Those builds show a label such as "PR 4 preview build 42" beside the version. It comes from the `ISO_BUILD_LABEL` environment variable when CMake first configures a build directory, and is display only: the version stays the one in `CMakeLists.txt`. To try it locally, or to clear it from a build directory that has one:

```bash
ISO_BUILD_LABEL="local test 1" cmake --preset linux
cmake --preset linux -DISO_BUILD_LABEL=
```

The label may contain only letters, digits, spaces and `-+.`.

### Headless CLI

The C++ CLI reuses the same core hashing and parsing logic:

```powershell
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --expected <sha256>
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --checksum-file SHA256SUMS
```

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256
```

`--expected` takes a checksum in any of the forms a download page shows it: the bare digest, a whole `<hash>  <file>` line, `SHA256: <hash>`, `SHA256 (file) = <hash>`, or a checksum in space- or colon-separated groups. Without `--algorithm`, the algorithm comes from the checksum itself — from the tag or file name that names it, or else its length — and only that one is computed. A 128-character checksum with nothing to say which it is gets checked as both SHA512 and BLAKE2b, in the same read. A checksum of a type the CLI cannot compute is refused with a message naming it.

`--algorithm` also accepts a comma-separated list (names are case-insensitive, and the spellings other tools print, such as `sha-256` or `blake2b`, work too), and `--all` covers every supported algorithm. Either way the file is read once and all requested digests are computed from that single pass:

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256,SHA512
./build/iso-integrity-check-cli --file ./example.iso --all
```

With one algorithm the output keeps the `Algorithm:` / `Computed:` form. With several, each is listed as `<NAME>: <hash>`. When an expected checksum is supplied alongside several algorithms, the one whose length matches the expected value is the one verified, and the CLI prints `Verified against: <NAME>`.

When `--checksum-file` has no line naming the `--file` ISO (a renamed download, for example), a warning on stderr names the entry used instead. If the file lists other entries, the ISO is compared with them too, and a match against one of them is reported as a `MATCH` naming that entry, since the bytes are exactly what the vendor published under that name.

`--unbuffered` reads past the operating system's file cache rather than through it, so checking a large ISO does not evict the rest of the system's cached data. See [Performance](#performance) for when that is worth it.

`--find-checksum` (`-F`) uses the checksum file downloaded next to the ISO, found the same way the app finds it, and prints which one it used. Whenever a checksum file is used, its signature is checked too. The tool looks next to the file for the signature, or `--signature` names it. The keys you trust in the app count, and so do the [built-in ones](#built-in-publisher-keys) you have not switched off there, plus any given with `--key` for that run. `--no-built-in-keys` leaves the built-in ones out:

```bash
# Find SHA256SUMS next to the ISO, and check SHA256SUMS.gpg with Ubuntu's built-in key
./build/iso-integrity-check-cli --file ./ubuntu-26.04.1-desktop-amd64.iso --find-checksum
# For a script: fail unless the signature is good
./build/iso-integrity-check-cli --file ./ubuntu-26.04.1-desktop-amd64.iso --find-checksum --require-signature
# A publisher whose key is not built in: trust its key for this run
./build/iso-integrity-check-cli --file ./distro.iso --find-checksum --key ./distro-signing-key.asc --require-signature
```

A good signature prints the signing key's fingerprint, and `built into the app for Ubuntu` (or the publisher it is for) when the key is a built-in one.

A bad signature stops the run before the ISO is read, since none of the file's checksums can be relied on. A signature from a key you have not trusted is reported with the key's fingerprint and does not fail the run unless `--require-signature` is given. That option also fails when there is no signature at all.

A signature over the ISO itself, `<name>.iso.sig` (or `.asc`, `.gpg`, `.sign`) next to it, is checked in the same read as the checksum, with or without a checksum to compare. `--image-signature` names one kept elsewhere, and `--no-image-signature` skips it. `--key` takes a cosign public key (`cosign.pub`) as well as OpenPGP keys. `--require-signature` is met by a good signature on either the checksum file or the ISO:

```bash
# An OpenPGP-signed ISO (CachyOS, Arch Linux): cachyos.iso.sig is checked with the built-in key
./build/iso-integrity-check-cli --file ./cachyos.iso --require-signature
# A cosign-signed ISO (Bazzite): bazzite.iso.sig is checked with the built-in cosign key, and the checksum file too
./build/iso-integrity-check-cli --file ./bazzite.iso --find-checksum
# A publisher whose cosign key is not built in
./build/iso-integrity-check-cli --file ./distro.iso --key ./cosign.pub
```

Exit codes: `0` = match or hash-only success, `1` = mismatch, a bad signature on the checksum file or on the ISO, or no good signature with `--require-signature`, `2` = error (including no checksum file found by `--find-checksum`).

On mismatch, the CLI prints `MISMATCH:` and the computed hash. Per-character diff highlighting and position summaries are GUI-only.

## Standalone Build (Export For Distribution)

### Windows

To produce a clean, self-contained folder (and a zip ready for a release), run:

```powershell
./scripts/build-standalone.ps1
```

This builds the Release executable, exports it together with the full Qt runtime to `standalone/ISO-Integrity-Check`, and creates `standalone/ISO-Integrity-Check-<version>.zip`. The `standalone/` folder is regenerated on each run and is not tracked in git.

### Linux

To produce a portable AppImage, run:

```bash
./scripts/build-appimage.sh
```

Set `CMAKE_PREFIX_PATH` if Qt is not found automatically:

```bash
CMAKE_PREFIX_PATH=/path/to/Qt/6.x/gcc_64 ./scripts/build-appimage.sh
```

This creates `standalone/ISO-Integrity-Check-<version>-x86_64.AppImage`.
The script uses `build-linux/` by default so it does not reuse or overwrite a Windows CMake cache in `build/`.

linuxdeploy and its Qt plugin are downloaded on first use and cached. Both are pinned to a dated release and its SHA-256, set at the top of the script. A tool that does not match is deleted and the build stops. To use other releases, set `LINUXDEPLOY_TAG` and `LINUXDEPLOY_QT_PLUGIN_TAG` (`continuous` for the latest builds), and `LINUXDEPLOY_SHA256` and `LINUXDEPLOY_QT_PLUGIN_SHA256` to have them checked. The script prints the SHA-256 of each tool it uses.

AppImage packaging also needs `curl`, `libfuse2`, and either `librsvg2-bin` (`rsvg-convert`) or ImageMagick (`convert`). On a fresh clone, Git should preserve the executable bit for `scripts/build-appimage.sh`; if your filesystem strips it, run `chmod +x ./scripts/build-appimage.sh` once. The script disables linuxdeploy's strip step by default because older bundled `strip` binaries can fail on modern rolling-release distro libraries.

## Performance

On Windows, hashing uses the CNG (BCrypt) API, which is hardware-accelerated (SHA-NI) when the CPU supports it. On Linux and other Unix-like systems, hashing uses OpenSSL/libcrypto when available and falls back to Qt's `QCryptographicHash` otherwise. File reading is overlapped with hashing for large ISO files.

When several algorithms are requested (the GUI's **Auto** hash type, or `--all` / a comma-separated `--algorithm` in the CLI), the file is read once and every digest is fed from the same chunks, so the cost is one pass over the ISO rather than one per algorithm. The digests also run concurrently, one core each, so the total is set by the *slowest* algorithm rather than the sum of all of them. On a 4 GiB file, SHA256+SHA512 costs about what SHA512 costs alone, and all four algorithms together cost roughly 3.4x a lone SHA256 rather than 9.4x.

A single digest cannot be spread across cores — SHA-2 chains each block onto the previous one — so asking for more algorithms is still never free. It is just far cheaper than it used to be.

### Buffered and unbuffered reads

By default the file is read through the operating system's cache, which is the faster choice for the case this app sees most: checking an ISO that was just downloaded and is therefore still largely in memory.

**Options → Bypass the system file cache** in the GUI, or `--unbuffered` on the CLI, reads past that cache instead. The GUI setting is remembered between runs and applies to the next verification you start. It is not a speed option — on a warm file it is slightly slower, because the digest no longer finds its input already in the CPU's caches. What it buys is restraint: verifying a 5 GB ISO no longer evicts several gigabytes of whatever else the system had cached to make room for bytes that will never be read twice. On a genuinely cold file it is also the quicker path, since nothing is copied by way of the cache. On Windows this uses unbuffered overlapped reads with several requests in flight; on Linux the pages are released after each chunk instead, which reaches the same goal without `O_DIRECT`'s filesystem restrictions. Where unbuffered reads are not possible — NTFS-compressed or encrypted files, some network shares — the app quietly falls back to buffered ones.

### Measuring it yourself

`iso-hash-bench` reports whether hashing on your machine is limited by the disk or by the digest, which is the only thing that decides where further tuning would help:

```bash
./build/Release/iso-hash-bench --size 4096
```

It generates a temporary sample (or use `--file` on a real ISO), then times a read-only pass in both I/O modes, each algorithm on both the native and Qt backends, and all of them in one combined pass. Note that a sample smaller than your free memory will be served from the page cache, so the read figure measures RAM rather than the drive. Pass `-DISO_BUILD_BENCH=OFF` to CMake to skip building the tool.

## Supported Hashes

- SHA256
- SHA512
- BLAKE2b (BLAKE2b-512, as `b2sum` prints it; Arch Linux publishes these)
- SHA1
- MD5

SHA1 and MD5 are included for older ISO sources, but they are not considered strong for modern security verification. Prefer SHA256, SHA512, or BLAKE2b when the vendor provides them.

SHA512 and BLAKE2b checksums are both 128 hexadecimal characters, so a bare 128-character checksum does not say which it is. Rather than guess — and report an intact download as corrupt when the guess is wrong — the app computes both in the same read and accepts whichever matches. When the checksum file says which (a `BLAKE2b (file) =` tag, a `# BLAKE2B HASH` section, or a file named `b2sums.txt` or `SHA512SUMS`), only that one is computed.

## Supported Checksum Files

The app can import common checksum files such as:

- `SHA256SUMS`, `SHA512SUMS`, `MD5SUMS` and other `*SUMS` / `*sum` files
- `.sha256`, `.sha512`, `.b2`, `.sha1`, `.md5`, and their `.sha256sum` spellings
- `.txt`
- `CHECKSUM` files (Fedora, Rocky Linux, AlmaLinux, CentOS Stream) and FreeBSD's `CHECKSUM.SHA512-*`
- `.DIGESTS` files (Gentoo)

Any other file can still be picked with **Import checksum file...** under "All files"; its contents decide whether it is usable.

It supports plain checksum files, GNU-style files, BSD-style files, and `openssl dgst` output, including clear-signed files:

```text
f2ca1bb6c7e907d06dafe4687e579fce  example.iso
f2ca1bb6c7e907d06dafe4687e579fce *example.iso
SHA256 (example.iso) = f2ca1bb6c7e907d06dafe4687e579fce
SHA2-256(example.iso)= f2ca1bb6c7e907d06dafe4687e579fce
```

Choosing the entry:

- The line naming the selected ISO wins. If it is listed under several algorithms, SHA256 or SHA512 is preferred over SHA1 or MD5.
- If no line names it, the first entry is used, and the app says so, naming the file that entry is for. That usually means the download was renamed, so after verifying, the file is compared with every other entry too: a download saved as `ubuntu (1).iso` matches the entry for `ubuntu.iso` and is reported as such.
- Importing before choosing the ISO is fine: as long as the expected checksum has not been edited, the file is read again for the ISO's own line when you choose it.

Labels are read rather than lengths guessed. A `BLAKE2b (file) = ...` label, a `# BLAKE2B HASH` section header, or a file named like `b2sums.txt` marks its checksums as BLAKE2b. A `SHA3-256 (file) = ...` label, or another algorithm this app cannot compute (SHA384, SHA3, BLAKE3, BLAKE2b-256), gets a message naming it, instead of a false mismatch against SHA256 or SHA512 of the same length.

A clearsigned file is read only between its signature markers. Lines outside the signed part are ignored, so nothing unsigned can slip in beside the signed checksums.

Checksum files larger than 1 MB are rejected.

### Checksum files found next to the ISO

When you choose an ISO and the expected checksum is empty, the app looks in the ISO's folder for the checksum file downloaded with it. That covers names like `SHA256SUMS`, `sha256sum.txt`, Fedora's `*-CHECKSUM`, `<name>.iso.sha256` and `<name>.iso.DIGESTS`, and the same for other disk images. It fills in the ISO's checksum from that file and says which file and line it used.

A file is used only if it lists the ISO by name, or is named after the ISO and holds a single checksum. Other files that happen to share the folder are never used, and nor is one that lists the ISO only under an algorithm the app cannot compute. When several qualify, a signed one wins over an unsigned one, then the strongest hash wins. Choosing another ISO that the file does not list, or one in another folder, clears the checksum again.

To turn this off, uncheck **Options > Look for checksum files and signatures next to the ISO**. That also stops the app looking for a [signature over the ISO](#signed-isos).

## Signed Checksum Files

A checksum shows the download matches the checksum file. It says nothing about who wrote that file: someone who can replace the ISO on a mirror can often replace `SHA256SUMS` beside it. That is why distributions sign their checksum files. Ubuntu publishes `SHA256SUMS.gpg`, Debian `SHA256SUMS.sign`, and Fedora clearsigns its `CHECKSUM` file. The app checks that signature whenever there is one.

When a checksum file is imported or found, the line under the expected checksum says what its signature shows:

- **Signed by a key you trust**, or **by a key built into the app** (green): the checksum is the publisher's own. A match then means the ISO is exactly what they released, and the result says so.
- **Signed by a key you have not added** (blue): the line shows the signing key's fingerprint. If the publisher's website lists the same one, click **Add publisher key...** and choose their public key file.
- **Not valid** (red): the file was changed after it was signed, or the signature belongs to another file. It is also not valid if it was made after the key expired, or by a key revoked as compromised. **Calculate / Verify** refuses to compare the ISO against that file.
- **Cannot be checked**: the signature uses something the app does not support (below), or SHA-1, which is no longer safe for signatures.
- **No signature found**: the checksum shows the download is intact, but not who published it.

The line applies to the checksum as it was read from the file. Type or paste another over it, and the signature no longer speaks for it.

For Ubuntu, Debian, Fedora, Linux Mint, Arch Linux, CachyOS and Bazzite there is nothing to do: their keys are [built in](#built-in-publisher-keys). For any other publisher, trusting its key is your decision, made once. Before you trust one, compare its fingerprint with the one the publisher lists on its own website. A key that came with the download proves nothing by itself, since whoever could replace the ISO could replace the key too. The prompt shows the fingerprint, and says whether this is the key that signed the checksum file in front of you.

Trusted keys are listed under **Options > Trusted signing keys...**, where they can be added and removed, and the built-in ones switched off. Dropping a key file on the window offers to add it too. The same list holds the cosign keys [signed ISOs](#signed-isos) are checked with. The app and the CLI share the same keys, kept in the `trusted-keys` folder of the [app's data folder](#where-the-app-keeps-its-data).

Supported: OpenPGP version 4 keys and signatures, which is what GnuPG makes. Keys can be RSA of 2048 bits or more, or Ed25519, including signing subkeys. Signatures can be binary or ASCII-armored, detached (`.gpg`, `.sig`, `.asc` or `.sign` next to the checksum file) or clearsigned.

Not supported, and reported as such rather than guessed at:

- DSA and ECDSA OpenPGP keys, and version 6 keys.
- signify and minisign signatures.

### Signed ISOs

Some publishers sign the ISO itself rather than a checksum file: `<name>.iso.sig` next to the ISO. Arch Linux, CachyOS and Tails make it with OpenPGP. Bazzite makes it with [cosign](https://docs.sigstore.dev/cosign/), using a key pair whose public half, `cosign.pub`, is in its GitHub repository. The keys of Arch Linux, CachyOS and Bazzite are [built in](#built-in-publisher-keys).

Checking a signature like this needs a digest of the whole ISO, so the app makes it in the same read as the checksum: the signature costs no second pass over the file. When you choose an ISO, the line under it says whether a signature was found, and which of your keys should have made it. After **Calculate / Verify** it says what the signature shows, the same way as for a [signed checksum file](#signed-checksum-files):

- **Good signature from a key you trust**, or **from a key built into the app** (green): the ISO is the publisher's own. With no checksum to compare, that alone is reported as a match.
- **Not a key you have added** (blue): add the publisher's key with **Add publisher key...** beside it. The digests are kept, so the answer comes without reading the ISO again.
- **Not valid** (red): the ISO is not the file that was signed. The result is a failure even when the ISO matches a checksum, since the two then disagree.

For OpenPGP, compare the key's fingerprint with the one the publisher lists, as for checksum files. A cosign key has no name or published fingerprint: trust the `cosign.pub` the publisher links to from its own website or repository, not one that came with the download. The app identifies a cosign key by the SHA-256 of its contents, shown when you add it.

A cosign signature does not say which key made it, so until the ISO is read any trusted cosign key may have made it. When none of them matches, the ISO may have been changed, or signed with a key you have not added, and the app cannot tell which, so it reports the signature as not confirmed rather than as invalid. Also not checked: keyless cosign signatures, which come with a certificate (`.pem`) next to them and need Sigstore's online services (use `cosign verify-blob`), and OpenPGP signatures made in text mode, which are for text files.

### Built-in publisher keys

The hard part of checking a signature is getting the publisher's key, and knowing it is the right one. So the app comes with the release keys of these publishers, and trusts them without you adding anything:

| Publisher | Key | Fingerprint | Signs | Fingerprint checked against |
| --- | --- | --- | --- | --- |
| Arch Linux | Pierre Schmitz, the release signer (Ed25519) | `3E80 CA1A 8B89 F69C BA57 D98A 76A5 EF90 5444 9A5C` | the ISO's `.iso.sig` | [archlinux.org/download](https://archlinux.org/download/), which names the key by its ID, `0x54449A5C` |
| Bazzite | cosign key (ECDSA P-256) | SHA-256 `EFAA E036 A5AF EFCF E2C6 4686 DB03 11AB 64E5 7AE7 94BE 634D 80C2 5286 6953 36A6` | the ISO's `.iso.sig` | [`cosign.pub` in Bazzite's repository](https://github.com/ublue-os/bazzite/blob/main/cosign.pub) |
| CachyOS | CachyOS (RSA 3072) | `882D CFE4 8E20 51D4 8E25 62AB F3B6 0748 8DB3 5A47` | the ISO's `.iso.sig` | [wiki.cachyos.org](https://wiki.cachyos.org/cachyos_basic/download/) |
| Debian | Debian CD signing key, 2011 (RSA 4096) | `DF9B 9C49 EAA9 2984 3258 9D76 DA87 E80D 6294 BE9B` | `SHA256SUMS.sign`, `SHA512SUMS.sign` | [debian.org/CD/verify](https://www.debian.org/CD/verify) |
| Debian | Debian CD signing key, 2009 (RSA 4096) | `1046 0DAD 7616 5AD8 1FBC 0CE9 9880 21A9 64E6 EA7D` | `SHA256SUMS.sign`, `SHA512SUMS.sign` | [debian.org/CD/verify](https://www.debian.org/CD/verify) |
| Fedora | Fedora 44 (RSA 4096) | `36F6 12DC F27F 7D1A 48A8 35E4 DBFC F71C 6D9F 90A6` | the clearsigned `CHECKSUM` | [fedoraproject.org/security](https://fedoraproject.org/security/) |
| Fedora | Fedora 45 (RSA 4096) | `4F50 A611 4CD5 C697 6A7F 1179 655A 4B02 F577 861E` | the clearsigned `CHECKSUM` | [fedoraproject.org/security](https://fedoraproject.org/security/) |
| Linux Mint | Linux Mint ISO Signing Key (RSA 4096) | `27DE B156 44C6 B3CF 3BD7 D291 300F 846B A25B AE09` | `sha256sum.txt.gpg` | [Linux Mint's installation guide](https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html) |
| Ubuntu | Ubuntu CD Image Automatic Signing Key, 2012 (RSA 4096) | `8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092` | `SHA256SUMS.gpg` | [ubuntu.com](https://ubuntu.com/tutorials/how-to-verify-ubuntu) |

Each fingerprint was taken from the publisher's page in the last column, and each OpenPGP key was then fetched by its full fingerprint, which no other key can have, with certifications by other people stripped. The Ubuntu key also verifies the real `SHA256SUMS` of Ubuntu 26.04.1, which the tests check.

A signature by one of these keys is shown in green as made by "a key built into the app for Ubuntu" (or whichever publisher it is), and the tooltip names the page its fingerprint is published on. Under **Options > Trusted signing keys...** they are listed under **Built into the app**, each with a checkbox: untick one to stop trusting it, and its signatures are then reported as made by a key you have not added. Opening the publisher's key file turns a switched-off key back on. The CLI follows the same choices, and `--no-built-in-keys` leaves all of them out for one run.

Things to know:

- A built-in key is as current as your copy of the app. If a publisher revokes or replaces its key, the app learns of it with its next update. To stop trusting a key before then, untick it.
- Fedora signs each release with a key of its own. Fedora 44 and 45 are built in; for a later release, add its key from [fedoraproject.org/security](https://fedoraproject.org/security/) until an update of the app includes it.
- Tails is not built in, because its key could not be checked against its own website when these were chosen. Add it from [tails.net](https://tails.net/doc/about/openpgp_keys/).
- Keys you add yourself work alongside the built-in ones. Adding a built-in key again changes nothing.

To add a publisher to the list, see [Adding a built-in publisher key](#adding-a-built-in-publisher-key).

## How To Use

1. Click **Browse...** and select an `.iso` file or other disk image, or drag and drop one onto the ISO file section.
2. If the checksum file is in the same folder, the expected checksum is already filled in. Otherwise paste it from the vendor's download page, or click **Import checksum file...** (dragging a checksum file onto the verification input section works too). A whole line copied from a checksum list is fine; the checksum is taken out of it.
3. Click **Calculate / Verify**.

If the checksum file is signed, the line under the expected checksum says by whom. See [Signed Checksum Files](#signed-checksum-files). If the ISO itself is signed, the line under the ISO file says so, and **Calculate / Verify** checks it too. See [Signed ISOs](#signed-isos).

The hash type starts on **Auto**, so step 2 does not require knowing whether the vendor published SHA256 or SHA512 — Auto detects it from the checksum you pasted, at no cost over picking the type yourself.

While verification runs, the button changes to **Cancel** so you can stop a long hash on a large ISO. Leave the expected checksum empty to calculate the hash only — the app shows the computed value without comparing it.

### Choosing a hash type

**Auto** identifies the hash type from the expected checksum — the algorithm its checksum file or line names, or else its length — and computes only that type. Verifying under Auto therefore costs what selecting the type by hand costs: one read. You save the step of knowing whether the vendor published SHA256 or SHA512, not any speed.

The one length two supported types share is 128 characters, SHA512 and BLAKE2b. With nothing to say which, Auto checks both; they are computed side by side from the same read, so it takes about as long as SHA512 alone, and the result names the one that matched.

With no checksum pasted there is nothing to identify, so Auto computes SHA256 and SHA512 in a single read. That second digest is a hedge: paste a SHA256 or SHA512 checksum after the run and **Calculate / Verify** answers straight away from the digests already computed, rather than re-reading a multi-gigabyte file.

Switching to a hash type the run did not compute needs a fresh run. Digests accumulate across runs for as long as the file is unchanged — same path, size, and modification time — so a type computed earlier stays instant to switch back to, or to verify against again. **Clear** forgets them.

With a specific type selected, changing it clears the computed field rather than relabelling the old digest, since a hash from one algorithm must never be displayed under another's name.

### When the checksums differ

On a mismatch, the expected and computed fields are outlined in orange and a comparison panel appears below the result, highlighting every differing character and listing the 1-based positions of the differences.

If the ISO changes while it is being read — most often because a download manager is still writing it — the result is an error saying so, not a mismatch: the digest of a half-written file describes neither version, and calling it a mismatch would wrongly suggest a corrupt download.

The app streams files in chunks, so large ISO files are not loaded fully into memory.

Only trust checksums published by the official operating system or vendor download page.
