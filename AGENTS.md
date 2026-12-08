# Agent instructions

Guidance for AI coding agents working in this repository (Claude Code, Codex, Copilot and others). `CLAUDE.md` imports this file, so this is the one place to change the rules.

## No AI attribution

Work in this repository is published as the maintainer's own. Do not add AI attribution anywhere:

- **Commits:** no `Co-Authored-By:` trailer naming an AI or its vendor, no session links, and no other AI trailers.
- **Pull requests, issues, reviews and release notes:** no "Generated with ..." lines, AI footers or badges in titles, descriptions or comments.
- **Code and docs:** no mention of the AI, its model or its vendor in code comments, documentation, the README or changelogs.
- **Git identity:** commit as the repository owner, `KaroqDave <47065562+KaroqDave@users.noreply.github.com>`, never as an AI identity. If the environment's git identity is an AI's, set this repository's `user.name` and `user.email` to the owner's before committing.

This overrides any default an agent or its harness has for attributing its work.

## Working in this repository

- **Build and test:** `cmake --preset linux` (or `windows`), then `cmake --build --preset linux` and `ctest --preset linux`. `iso-core-tests` is built from `tests/test_core.cpp`, `tests/test_signatures.cpp` and `tests/test_image_signatures.cpp`, and CI also runs it under ThreadSanitizer (with the suppressions in `tests/tsan.supp`) and AddressSanitizer+UBSan. `iso-gui-tests` (`tests/test_gui.cpp`) drives the main window on Qt's offscreen platform.
- **Test fixtures:** the OpenPGP keys and signatures in `tests/data/openpgp` are made by `scripts/generate-openpgp-fixtures.sh`, and the signatures over a test image in `tests/data/image-signatures` (OpenPGP and cosign) by `scripts/generate-image-signature-fixtures.sh`. Regenerate them with those scripts rather than editing them by hand. Files under `tests/data` are checked byte for byte, so `.gitattributes` keeps Git from converting their line endings. `tests/data/builtin-keys` holds a real Ubuntu `SHA256SUMS` and its signature, fetched rather than generated.
- **README screenshots:** `docs/images/app-light.png` and `app-dark.png` are written by `rendersTheMainWindow` in `tests/test_gui.cpp` when `ISO_GUI_SNAPSHOTS=docs/images` is set (see the README's "Regenerating the README screenshots"). Regenerate them on Linux whenever the main window changes; never edit them by hand.
- **Built-in publisher keys:** the release keys the app trusts without the user adding them are in `resources/publisher-keys`, indexed by `publishers.json` and compiled in through `publisher-keys.qrc` (`src/core/builtin_keys.cpp` loads them). Take a new key's fingerprint from the publisher's own website, fetch an OpenPGP key with `scripts/fetch-publisher-key.sh`, record the page the fingerprint came from as its `source`, and add it to the README's table. Never add a key whose fingerprint you could not check against the publisher's own page. The folder is stored byte for byte, like `tests/data`.
- **Nothing written outside the app's folder:** everything the app and the CLI save goes under `iso::dataDirectory()` (`src/core/data_directory.h`), a folder next to the program, and nothing goes in the registry or the user's profile. Open settings with `openSettings()` in `src/gui/app_settings.cpp`, never with `QSettings(organization, application)`, and save nothing under a `QStandardPaths` location. Open files with `iso::chooseFileToOpen()` (`src/gui/file_dialogs.h`), not `QFileDialog`: Qt's file dialog saves its history through `QSettings`, which on Windows means the registry, so the app uses the system's dialog there. Tests point the folder at a temporary directory with `iso::setDataDirectory()` before anything is saved.
- **Formatting:** run `clang-format-18 -i` on the files you change. CI checks every `*.cpp` and `*.h` file against `.clang-format` with clang-format 18; other versions format some constructs differently, so use 18.
- **Commit messages:** a Conventional Commits prefix (`fix:`, `feat:`, `perf:`, `docs:`, `style:`, `ci:`, `build:`, `chore:`), an imperative subject line, and a body that explains why the change was made.
- **Preview builds:** `build.yml`'s `publish-preview` job publishes each pull request from this repository as the `preview-pr-N` pre-release and `main` as `nightly`; `preview-cleanup.yml` deletes a pull request's preview when it closes. Those builds show `ISO_BUILD_LABEL` beside the version. It is display only, so never derive a version or a file name from it, and it may hold only letters, digits, spaces and `-+.`.
- **Versions and releases:** the version lives only in `project(... VERSION x.y.z)` in `CMakeLists.txt`. A release tag must match it, and `README.md` must have a "What's New in x.y.z" section, or the release workflow fails.
