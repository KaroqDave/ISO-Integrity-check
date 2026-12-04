# ISO Integrity Check

[![Build](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml/badge.svg)](https://github.com/KaroqDave/ISO-Integrity-check/actions/workflows/build.yml)
[![Latest release](https://img.shields.io/github/v/release/KaroqDave/ISO-Integrity-check?label=release)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-blue)](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A cross-platform desktop app for checking ISO file integrity with trusted checksums.

Pick your ISO, paste the checksum from the vendor's download page, and the app tells you whether the download arrived intact — with a per-character diff when it did not. The hash type defaults to **Auto**, so you do not even need to know which algorithm the vendor used.

Built with C++ and Qt 6, with a matching headless CLI for scripting.

![ISO Integrity Check](docs/screenshot.png)

## What's New in 1.5.0

- **BLAKE2b and SHA3 checksums are no longer mistaken for SHA512 and SHA256.** They have the same lengths, so 1.4.0 checked Arch Linux's `b2sums.txt` as SHA512 and reported a mismatch for a perfectly good download. Labels, section headers and the checksum file's name are now read, and a checksum of a type the app cannot compute is reported by name, with a pointer to the SHA256 or SHA512 one instead.
- **More checksum files import.** The `CHECKSUM` files of Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD, Gentoo's `.DIGESTS`, and `openssl dgst` output, alongside `SHA256SUMS` and the rest. Where a file lists several checksums for the ISO, SHA256 or SHA512 is used ahead of SHA1 and MD5.
- **No more silent fallback to another file's line.** A checksum file imported before the ISO is chosen is matched again once it is. When the file has no line for the ISO — a download saved as `ubuntu (1).iso`, say — the app and the CLI tell you which line they used instead.
- **Paste the whole line.** `<hash>  file.iso`, `SHA256: <hash>` and digests written in groups are taken as they appear on download pages, in the app and in the CLI's `--expected`.
- **Disk images other than ISOs** — `.img`, `.img.xz`, `.qcow2`, `.vmdk`, `.wim`, `.dmg` and more — can be dropped in, and **Browse...** can pick any file.
- **Verifiable downloads.** Each release now comes with a `SHA256SUMS` file and build provenance for the Windows zip and the AppImage. See [Verifying your download](#verifying-your-download).

Hash values, and how fast they are computed, are unchanged.

See the [full release notes](https://github.com/KaroqDave/ISO-Integrity-check/releases/latest) for everything else.

### Previously, in 1.4.0

- **Several hash types cost about as much as the slowest one.** Each digest runs on its own core, so a run is bounded by the slowest algorithm rather than the sum of them all. On a 4 GiB ISO, SHA256 + SHA512 is about 1.3x quicker than 1.3.1 and all four types about 2.7x. Auto with no checksum pasted computes SHA256 and SHA512 for roughly the price of SHA512 alone.
- **A quicker read path.** Read buffers are reused instead of reallocated for every chunk, and more of the file is kept in flight ahead of the digests. Worth a few percent on a single hash type, on top of the above.
- **New option: bypass the system file cache.** Under **Options** in the app, or `--unbuffered` on the CLI. Verifying a large ISO normally fills the operating system's cache with several gigabytes that will never be read again, pushing out whatever else was in it. This reads past that cache instead. It is slightly slower for a file that is still cached — the usual case right after a download — so it is off by default. See [Performance](#performance).
- **New `iso-hash-bench` tool** for anyone building from source, reporting whether hashing on a given machine and drive is limited by the disk or by the digest.

Hash values are unchanged, and so is everything about how verification behaves. This release is about how long it takes.

## Features

- **Auto hash type**, selected by default, that identifies the algorithm from the length of the checksum you pasted and computes just that one — as fast as picking the type by hand, without needing to know which the vendor used. With no checksum pasted it computes SHA256 and SHA512 in one read, so one pasted afterwards usually verifies without a second pass.
- **Cancellable verification** that runs off the UI thread, with live progress, throughput, and an estimated time remaining for large ISO files.
- **Smart checksum input**: pasted checksums are validated as you type, the algorithm is auto-detected from the checksum length, and mismatches highlight all differing characters in a side-by-side comparison panel below the result. Paste a whole line straight from a download page (`<hash>  file.iso`, `SHA256: <hash>`, a digest split into groups) and the checksum is taken out of it.
- **Import checksum files** in plain, GNU, BSD, and `openssl dgst` styles: `SHA256SUMS`, `*.sha256`, `*.sha512`, `*.sha1`, `*.md5`, `*.txt`, the `CHECKSUM` files of Fedora, Rocky Linux, AlmaLinux, CentOS Stream and FreeBSD, and `.DIGESTS` files. The line for the selected ISO is picked automatically, even if you import before choosing the ISO, and you are warned when the file has no line for it.
- **Never mistakes an unsupported checksum for a supported one.** BLAKE2b (Arch Linux's `b2sums.txt`) and SHA3 checksums have the same lengths as SHA512 and SHA256. Labels, section headers and file names are read so these are reported as unsupported instead of failing as a bogus mismatch.
- **ISO and other disk images**: `.iso`, `.img`, `.img.xz`, `.qcow2`, `.vmdk`, `.wim`, `.dmg` and other image and archive formats can be dropped in, and any file at all can be picked with **Browse...**.
- **Drag and drop** an image or checksum file straight onto the matching section.
- **SHA256, SHA512, SHA1, and MD5**, with native hashing via Windows CNG (BCrypt), OpenSSL when available on Linux/Unix, and Qt's `QCryptographicHash` as a fallback. Asking for more than one reads the file once and computes the digests side by side, so the cost is the slowest algorithm rather than the total.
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

### Verifying your download

From 1.5.0, each release includes a `SHA256SUMS` file. Check a download against it with `sha256sum -c SHA256SUMS --ignore-missing`, or with this app itself once you have a copy you trust.

A checksum published next to the download only proves the file arrived intact. To also prove it was built by this repository's release workflow, from the tagged source, check its build provenance with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify ISO-Integrity-Check-<version>-x86_64.AppImage --repo KaroqDave/ISO-Integrity-check
```

## Build From Source

Prerequisites:

- CMake 3.21 or newer.
- Qt 6.8 or newer with the `Core` and `Widgets` components (plus `Test` to run the C++ tests).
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

### Headless CLI

The C++ CLI reuses the same core hashing and parsing logic:

```powershell
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --expected <sha256>
build\Release\iso-integrity-check-cli.exe --file "C:\Downloads\example.iso" --checksum-file SHA256SUMS
```

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256
```

`--algorithm` also accepts a comma-separated list, and `--all` covers every supported algorithm. Either way the file is read once and all requested digests are computed from that single pass:

```bash
./build/iso-integrity-check-cli --file ./example.iso --algorithm SHA256,SHA512
./build/iso-integrity-check-cli --file ./example.iso --all
```

With one algorithm the output keeps the `Algorithm:` / `Computed:` form. With several, each is listed as `<NAME>: <hash>`. When an expected checksum is supplied alongside several algorithms, the one whose length matches the expected value is the one verified, and the CLI prints `Verified against: <NAME>`.

`--unbuffered` reads past the operating system's file cache rather than through it, so checking a large ISO does not evict the rest of the system's cached data. See [Performance](#performance) for when that is worth it.

Exit codes: `0` = match or hash-only success, `1` = mismatch, `2` = error.

On mismatch, the CLI prints `MISMATCH:` and the computed hash. Per-character diff highlighting and position summaries are GUI-only.

`--expected` takes a checksum in any of the forms a download page shows it: the bare digest, a whole `<hash>  <file>` line, `SHA256: <hash>`, or `SHA256 (file) = <hash>`. When `--checksum-file` has no line naming the `--file` ISO (a renamed download, for example), the first entry is used as before and a warning naming it is printed on stderr.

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
- SHA1
- MD5

SHA1 and MD5 are included for older ISO sources, but they are not considered strong for modern security verification. Prefer SHA256 or SHA512 when the vendor provides them.

## Supported Checksum Files

The app can import common checksum files such as:

- `SHA256SUMS`, `SHA512SUMS`, `MD5SUMS` and other `*SUMS` / `*sum` files
- `.sha256`, `.sha512`, `.sha1`, `.md5`, and their `.sha256sum` spellings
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
- If no line names it, the first entry is used, and the app says so, naming the file that entry is for. That usually means the download was renamed.
- Importing before choosing the ISO is fine: as long as the expected checksum has not been edited, the file is read again for the ISO's own line when you choose it.

Unsupported algorithms are recognised rather than misread. A `BLAKE2b (file) = ...` or `SHA3-256 (file) = ...` label, a `# BLAKE2B HASH` section header, or a file named like `b2sums.txt` marks its checksums as ones this app cannot compute. You get a message saying so, instead of a false mismatch against SHA512 or SHA256 of the same length.

Checksum files larger than 1 MB are rejected.

## How To Use

1. Click **Browse...** and select an `.iso` file or other disk image, or drag and drop one onto the ISO file section.
2. Paste the expected checksum from the vendor's download page, or click **Import checksum file...** (dragging a checksum file onto the verification input section works too). A whole line copied from a checksum list is fine; the checksum is taken out of it.
3. Click **Calculate / Verify**.

The hash type starts on **Auto**, so step 2 does not require knowing whether the vendor published SHA256 or SHA512 — Auto detects it from the checksum you pasted, at no cost over picking the type yourself.

While verification runs, the button changes to **Cancel** so you can stop a long hash on a large ISO. Leave the expected checksum empty to calculate the hash only — the app shows the computed value without comparing it.

### Choosing a hash type

**Auto** identifies the hash type from the length of the expected checksum — every supported type has a distinct one — and computes only that type. Verifying under Auto therefore costs exactly what selecting the type by hand costs: one digest, one read. You save the step of knowing whether the vendor published SHA256 or SHA512, not any speed.

With no checksum pasted there is nothing to identify, so Auto computes SHA256 and SHA512 in a single read. That second digest is a hedge: a checksum pasted after the run usually verifies straight from the cache rather than re-reading a multi-gigabyte file.

Switching to a hash type the run did not compute needs a fresh run. Digests accumulate across runs for as long as the file is unchanged, so a type computed earlier stays instant to switch back to.

With a specific type selected, changing it clears the computed field rather than relabelling the old digest, since a hash from one algorithm must never be displayed under another's name.

A pasted 128-character checksum is read as SHA512, but BLAKE2b checksums are 128 characters too. If one of those is pasted, the result is a mismatch, and the app points this out. Imported files do not have this problem, because their labels and names are checked.

### When the checksums differ

On a mismatch, the expected and computed fields are outlined in orange and a comparison panel appears below the result, highlighting every differing character and listing the 1-based positions of the differences.

The app streams files in chunks, so large ISO files are not loaded fully into memory.

Only trust checksums published by the official operating system or vendor download page.
