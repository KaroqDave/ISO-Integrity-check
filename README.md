# ISO Integrity Check

[![Build](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml/badge.svg)](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml)
[![Latest release](https://img.shields.io/github/v/release/KaroqDave/ISO-Integrity-check?label=release)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-blue)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A cross-platform desktop app for checking ISO file integrity with trusted checksums.

Pick your ISO, paste the checksum from the vendor's download page, and the app tells you whether the download arrived intact — with a per-character diff when it did not. The hash type defaults to **Auto**, so you do not even need to know which algorithm the vendor used.

If you downloaded the checksum file too, there is nothing to paste: the app finds it next to the ISO. When that file is signed, as Ubuntu's, Debian's and Fedora's are, it checks the signature against the publisher's key. A match then shows the ISO is exactly what the publisher released, not just what the checksum file says.

Built with C++ and Qt 6, with a matching headless CLI for scripting.

![ISO Integrity Check](docs/screenshot.png)

## What's New in 1.4.0

- **Several hash types now cost about as much as the slowest one.** Each digest runs on its own core, so a run is bounded by the slowest algorithm rather than the sum of them all. On a 4 GiB ISO, SHA256 + SHA512 is about 1.3x quicker than 1.3.1 and all four types about 2.7x. Auto with no checksum pasted computes SHA256 and SHA512 for roughly the price of SHA512 alone.
- **A quicker read path.** Read buffers are reused instead of reallocated for every chunk, and more of the file is kept in flight ahead of the digests. Worth a few percent on a single hash type, on top of the above.
- **New option: bypass the system file cache.** Under **Options** in the app, or `--unbuffered` on the CLI. Verifying a large ISO normally fills the operating system's cache with several gigabytes that will never be read again, pushing out whatever else was in it. This reads past that cache instead. It is slightly slower for a file that is still cached — the usual case right after a download — so it is off by default. See [Performance](#performance).
- **New `iso-hash-bench` tool** for anyone building from source, reporting whether hashing on a given machine and drive is limited by the disk or by the digest.

Hash values are unchanged, and so is everything about how verification behaves. This release is about how long it takes.

See the [full release notes](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest) for everything else.

### Previously, in 1.3.1

- **Auto is now the default hash type.** Nothing to choose before verifying: paste the vendor's checksum and the app works out which algorithm it belongs to.
- **Auto computes one digest, not four.** Every hash type has a distinct checksum length, so a pasted checksum identifies its algorithm outright — 1.3.0 hashed all four anyway. Verifying under Auto is as fast as picking the type by hand, which for a large ISO is roughly four times quicker than 1.3.0.
- **With no checksum pasted, Auto computes SHA256 and SHA512** in a single read, so a checksum pasted after the run usually verifies straight from the cache.
- **Behaviour change from 1.3.0:** switching the hash type after a run is no longer always instant. Auto computes only what it needs, so a type it skipped requires a fresh run. Types computed earlier stay cached for as long as the file is unchanged.

## Features

- **Auto hash type**, selected by default, that identifies the algorithm from the length of the checksum you pasted and computes just that one — as fast as picking the type by hand, without needing to know which the vendor used. SHA512 and BLAKE2b share a length, so for those it checks both in the same read, at the cost of one. With no checksum pasted it computes SHA256 and SHA512 in one read, so one pasted afterwards verifies without a second pass.
- **Cancellable verification** that runs off the UI thread, with live progress, throughput, and an estimated time remaining for large ISO files.
- **Smart checksum input**: paste the checksum on its own, the whole line it sits on (`sha256sum` or BSD style), several lines of a SUMS file, or a checksum split into groups — the app keeps just the checksum, for your ISO. It is validated as you type, and mismatches highlight all differing characters in a side-by-side comparison panel below the result.
- **Import checksum files** in plain, GNU, and BSD styles (`*.sha256`, `*.sha512`, `*.b2`, `*.sha1`, `*.md5`, `*.txt`, `*SUMS`, `*CHECKSUM`), automatically picking the line that matches the selected ISO. A download your browser saved as `name (1).iso` is still recognised by its contents.
- **Finds the checksum file for you**: choose an ISO, and the `SHA256SUMS`, `CHECKSUM` or `<name>.iso.sha256` downloaded next to it fills in its checksum. Only a file that lists the ISO is used. See [Checksum files found next to the ISO](#checksum-files-found-next-to-the-iso).
- **Checks the publisher's signature** on the checksum file (`SHA256SUMS.gpg`, `SHA256SUMS.sign`, a clearsigned `CHECKSUM`), so a match shows the checksum came from the publisher. It handles OpenPGP signatures with RSA and Ed25519 keys, and has its own code to check them, so GnuPG is not needed. See [Signed Checksum Files](#signed-checksum-files).
- **No re-reads for answers already known**: digests computed for a file are kept for as long as it is unchanged, so verifying it again, or against a checksum pasted after the run, is instant.
- **Guards against misleading results**: a file that changes while it is being read (a download still being written) is reported as such rather than as a mismatch, and checksums labelled with an algorithm the app does not support are skipped rather than guessed at.
- **Drag and drop** an ISO or checksum file straight onto the matching section. A signature or a publisher's public key can be dropped too.
- **SHA256, SHA512, BLAKE2b, SHA1, and MD5**, with native hashing via Windows CNG (BCrypt), OpenSSL when available on Linux/Unix, and Qt's `QCryptographicHash` as a fallback (and for BLAKE2b on Windows, which CNG lacks). Asking for more than one reads the file once and computes the digests side by side, so the cost is the slowest algorithm rather than the total.
- **Light, dark, and system themes**, and it remembers your window, theme, last-used folders, and cache preference between runs.
- **Headless CLI** (`iso-integrity-check-cli`) that shares the same core for scripting and automation.
- **Cross-platform**: native Windows build and a portable Linux AppImage.

## Download (Ready To Run)

Grab the latest build from the [Releases page](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest):

### Windows

1. Download `ISO-Integrity-Check-<version>.zip`.
2. Extract it anywhere.
3. Run `iso-integrity-check.exe`.

Keep the DLLs and plugin folders next to the executable. If Windows reports missing runtime DLLs, install the latest [Microsoft Visual C++ Redistributable (x64)](https://aka.ms/vs/17/release/vc_redist.x64.exe).

### Linux (AppImage)

1. Download `ISO-Integrity-Check-<version>-x86_64.AppImage`.
2. Make it executable and run it:

```bash
chmod +x ISO-Integrity-Check-*-x86_64.AppImage
./ISO-Integrity-Check-*-x86_64.AppImage
```

The AppImage works on Ubuntu 22.04+, Fedora, Arch, and other recent x86_64 distros. On systems without FUSE2 (some Ubuntu 24.04+ setups), install `libfuse2` or extract and run manually:

```bash
./ISO-Integrity-Check-*-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun
```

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

### Regenerating the README screenshot

The hero image at the top of this file is produced from a real window capture, not composed by hand:

```powershell
./scripts/capture-screenshot.ps1
```

It launches the built app, captures the window, trims the dead space below the footer, and composites it on the padded gradient at 1432x1180, overwriting `docs/screenshot.png`. Run it with nothing selected in the app, and leave the window at its default size — the script stops with an explanation rather than producing a distorted or clipped image if the proportions no longer fit. Pass `-QtBin` if the Qt runtime is not already beside the executable.

### OpenPGP test fixtures

The keys, signatures and clearsigned files in `tests/data/openpgp` come from GnuPG, made by `scripts/generate-openpgp-fixtures.sh`. The script fixes the clock, so the dates the tests check stay put, and checks every signature with gpg before keeping it. It needs regenerating only to add a fixture. Everything under `tests/data` is stored byte for byte (see `.gitattributes`): a changed line ending would break the signatures.

### Headless CLI

The C++ CLI reuses the same core hashing and parsing logic:

```powershell
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --expected <sha256>
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --checksum-file SHA256SUMS
```

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256
```

`--expected` takes a checksum as readily as the whole line it was copied from (`<hash>  file.iso`, `SHA256 (file.iso) = <hash>`, or a checksum in space- or colon-separated groups). Without `--algorithm`, the algorithm comes from the checksum itself — from its length, or from the tag or file name that names it — and only that one is computed. A 128-character checksum with nothing to say which it is gets checked as both SHA512 and BLAKE2b, in the same read.

`--algorithm` also accepts a comma-separated list (names are case-insensitive, and the spellings other tools print, such as `sha-256` or `blake2b`, work too), and `--all` covers every supported algorithm. Either way the file is read once and all requested digests are computed from that single pass:

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256,SHA512
./build/iso-integrity-check-cli --file ./example.iso --all
```

With one algorithm the output keeps the `Algorithm:` / `Computed:` form. With several, each is listed as `<NAME>: <hash>`. When an expected checksum is supplied alongside several algorithms, the one whose length matches the expected value is the one verified, and the CLI prints `Verified against: <NAME>`.

With `--checksum-file`, when the file lists several ISOs but none under this file's name, the CLI says so on stderr, compares against the first entry and then every other one. A match against another entry is reported as a `MATCH` naming that entry, since the bytes are exactly what the vendor published under that name.

`--unbuffered` reads past the operating system's file cache rather than through it, so checking a large ISO does not evict the rest of the system's cached data. See [Performance](#performance) for when that is worth it.

`--find-checksum` (`-F`) uses the checksum file downloaded next to the ISO, found the same way the app finds it, and prints which one it used. Whenever a checksum file is used, its signature is checked too. The tool looks next to the file for the signature, or `--signature` names it. The keys you trust in the app count, plus any given with `--key` for that run:

```bash
# Find SHA256SUMS next to the ISO, and check SHA256SUMS.gpg if it is there
./build/iso-integrity-check-cli --file ./ubuntu-24.04-desktop-amd64.iso --find-checksum
# For a script: trust this key for the run, and fail unless the signature is good
./build/iso-integrity-check-cli --file ./ubuntu-24.04-desktop-amd64.iso --find-checksum \
    --key ./ubuntu-cdimage-key.asc --require-signature
```

A bad signature stops the run before the ISO is read, since none of the file's checksums can be relied on. A signature from a key you have not trusted is reported with the key's fingerprint and does not fail the run unless `--require-signature` is given. That option also fails when there is no signature at all.

Exit codes: `0` = match or hash-only success, `1` = mismatch, a bad signature on the checksum file, or no good signature with `--require-signature`, `2` = error (including no checksum file found by `--find-checksum`).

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

SHA512 and BLAKE2b checksums are both 128 hexadecimal characters, so a bare 128-character checksum does not say which it is. Rather than guess — and report an intact download as corrupt when the guess is wrong — the app computes both in the same read and accepts whichever matches. When the checksum file says which (a `BLAKE2b (file) =` tag, or a file named `b2sums.txt` or `SHA512SUMS`), only that one is computed.

## Supported Checksum Files

The app can import common checksum files such as:

- `.sha256`
- `.sha512`
- `.b2`
- `.sha1`
- `.md5`
- `.txt`
- `*SUMS`, `*sum`
- `*CHECKSUM` (Fedora's, which is clearsigned)
- `.DIGESTS`

It supports plain checksum files, GNU-style files, and BSD-style files:

```text
f2ca1bb6c7e907d06dafe4687e579fce  example.iso
f2ca1bb6c7e907d06dafe4687e579fce *example.iso
SHA256 (example.iso) = f2ca1bb6c7e907d06dafe4687e579fce
```

The algorithm tag on a BSD-style line, and the `openssl dgst` form `SHA2-256(example.iso)= <hash>`, decide which algorithm a line is. A line tagged with an algorithm the app does not support — SHA384, SHA3-256, BLAKE2b-256 — is skipped rather than read by its length, since SHA3-256 is as long as SHA256 and guessing would report an intact file as corrupt. A file holding nothing else is rejected with a message naming the algorithm it uses.

If a checksum file contains multiple entries, the app prefers the line matching the selected ISO filename. If no filename matches, it uses the first supported checksum it finds, says so, and after verifying compares the file against every other entry too: a download saved as `ubuntu (1).iso` matches the entry for `ubuntu.iso` and is reported as such. Importing the checksum file before choosing the ISO works the same way — choosing the ISO afterwards picks its entry. Checksum files larger than 1 MB are rejected.

A clearsigned file is read only between its signature markers. Lines outside the signed part are ignored, so nothing unsigned can slip in beside the signed checksums.

### Checksum files found next to the ISO

When you choose an ISO and the expected checksum is empty, the app looks in the ISO's folder for the checksum file downloaded with it. That covers names like `SHA256SUMS`, `sha256sum.txt`, Fedora's `*-CHECKSUM`, `<name>.iso.sha256` and `<name>.iso.DIGESTS`. It fills in the ISO's checksum from that file and says which file and line it used.

A file is used only if it lists the ISO by name, or is named after the ISO and holds a single checksum. Other files that happen to share the folder are never used. When several qualify, a signed one wins over an unsigned one, then the strongest hash wins. Choosing another ISO that the file does not list, or one in another folder, clears the checksum again.

To turn this off, uncheck **Options > Look for checksum files next to the ISO**.

## Signed Checksum Files

A checksum shows the download matches the checksum file. It says nothing about who wrote that file: someone who can replace the ISO on a mirror can often replace `SHA256SUMS` beside it. That is why distributions sign their checksum files. Ubuntu publishes `SHA256SUMS.gpg`, Debian `SHA256SUMS.sign`, and Fedora clearsigns its `CHECKSUM` file. The app checks that signature whenever there is one.

When a checksum file is imported or found, the line under the expected checksum says what its signature shows:

- **Signed by a key you trust** (green): the checksum is the publisher's own. A match then means the ISO is exactly what they released, and the result says so.
- **Signed by a key you have not added** (blue): the line shows the signing key's fingerprint. If the publisher's website lists the same one, click **Add publisher key...** and choose their public key file.
- **Not valid** (red): the file was changed after it was signed, or the signature belongs to another file. It is also not valid if it was made after the key expired, or by a key revoked as compromised. **Calculate / Verify** refuses to compare the ISO against that file.
- **Cannot be checked**: the signature uses something the app does not support (below), or SHA-1, which is no longer safe for signatures.
- **No signature found**: the checksum shows the download is intact, but not who published it.

Trusting a key is your decision, made once per publisher. Before you trust one, compare its fingerprint with the one the publisher lists on its own website. A key that came with the download proves nothing by itself, since whoever could replace the ISO could replace the key too. The prompt shows the fingerprint, and says whether this is the key that signed the checksum file in front of you.

Trusted keys are listed under **Options > Trusted signing keys...**, where they can be added and removed. Dropping a key file on the window offers to add it too. The app and the CLI share the same keys, stored in `~/.local/share/KaroqDave/ISO Integrity Check/trusted-keys` on Linux and `%LOCALAPPDATA%\KaroqDave\ISO Integrity Check\trusted-keys` on Windows.

Supported: OpenPGP version 4 keys and signatures, which is what GnuPG makes. Keys can be RSA of 2048 bits or more, or Ed25519, including signing subkeys. Signatures can be binary or ASCII-armored, detached (`.gpg`, `.sig`, `.asc` or `.sign` next to the checksum file) or clearsigned.

Not supported, and reported as such rather than guessed at:

- DSA and ECDSA keys, and version 6 keys.
- signify and minisign signatures.
- Signatures over the ISO itself, such as Arch Linux's and Tails' `.iso.sig`. Check those with `gpg --verify`.

## How To Use

1. Click **Browse...** and select an `.iso` file, or drag and drop an ISO onto the ISO file section.
2. If the checksum file is in the same folder, the expected checksum is already filled in. Otherwise paste it from the vendor's download page — on its own, or the whole line it is on — or click **Import checksum file...** (dragging a checksum file onto the verification input section works too).
3. Click **Calculate / Verify**.

If the checksum file is signed, the line under the expected checksum says by whom. See [Signed Checksum Files](#signed-checksum-files).

The hash type starts on **Auto**, so step 2 does not require knowing whether the vendor published SHA256 or SHA512 — Auto detects it from the checksum you pasted, at no cost over picking the type yourself.

While verification runs, the button changes to **Cancel** so you can stop a long hash on a large ISO. Leave the expected checksum empty to calculate the hash only — the app shows the computed value without comparing it.

### Choosing a hash type

**Auto** identifies the hash type from the expected checksum — the algorithm its checksum file or line names, or else its length — and computes only that type. Verifying under Auto therefore costs what selecting the type by hand costs: one read. You save the step of knowing whether the vendor published SHA256 or SHA512, not any speed.

The one length two types share is 128 characters, SHA512 and BLAKE2b. With nothing to say which, Auto checks both; they are computed side by side from the same read, so it takes about as long as SHA512 alone, and the result names the one that matched.

With no checksum pasted there is nothing to identify, so Auto computes SHA256 and SHA512 in a single read. That second digest is a hedge: paste a SHA256 or SHA512 checksum after the run and **Calculate / Verify** answers straight away from the digests already computed, rather than re-reading a multi-gigabyte file.

Switching to a hash type the run did not compute needs a fresh run. Digests accumulate across runs for as long as the file is unchanged — same path, size, and modification time — so a type computed earlier stays instant to switch back to, or to verify against again. **Clear** forgets them.

With a specific type selected, changing it clears the computed field rather than relabelling the old digest, since a hash from one algorithm must never be displayed under another's name.

### When the checksums differ

On a mismatch, the expected and computed fields are outlined in orange and a comparison panel appears below the result, highlighting every differing character and listing the 1-based positions of the differences.

If the ISO changes while it is being read — most often because a download manager is still writing it — the result is an error saying so, not a mismatch: the digest of a half-written file describes neither version, and calling it a mismatch would wrongly suggest a corrupt download.

The app streams files in chunks, so large ISO files are not loaded fully into memory.

Only trust checksums published by the official operating system or vendor download page.
