#!/usr/bin/env bash
#
# Builds the Release executable and packages it as a self-contained AppImage
# in standalone/ISO-Integrity-Check-<version>-x86_64.AppImage.
#
# Usage:
#   ./scripts/build-appimage.sh
#
# Optional environment variables:
#   CMAKE_PREFIX_PATH  Path to Qt 6 installation (required if Qt is not on PATH)
#   CMAKE_BUILD_TYPE   CMake build type (default: Release)
#   BUILD_DIR          CMake build directory (default: build-linux)
#   TOOLS_DIR          Where linuxdeploy tools are cached (default: $HOME/.cache/iso-integrity-check-tools)
#   NO_STRIP           Disable linuxdeploy stripping (default: true; avoids .relr.dyn issues on rolling distros)
#
# Packaging tools (pinned by default, see below):
#   LINUXDEPLOY_TAG               linuxdeploy release tag
#   LINUXDEPLOY_QT_PLUGIN_TAG     linuxdeploy-plugin-qt release tag
#   LINUXDEPLOY_SHA256            Expected SHA-256 of linuxdeploy-x86_64.AppImage
#   LINUXDEPLOY_QT_PLUGIN_SHA256  Expected SHA-256 of linuxdeploy-plugin-qt-x86_64.AppImage
#
# linuxdeploy copies these tools' output straight into the shipped AppImage, so
# a tampered download would end up in every release. Each tool is pinned to a
# dated release and refused unless it matches that release's SHA-256, cached
# copies included. Another tag, such as continuous, can be chosen with the
# variables above; it is only checked if its SHA-256 is given too. Either way
# the script prints the SHA-256 of the tools it used, so a build's log records
# exactly what packaged it.

set -euo pipefail
# Bash clears -e inside $(...), which is how the helpers below hand back their
# results; without this a failed download would carry on with an empty path.
shopt -s inherit_errexit

# To move a pin, take the newest dated tag from the tool's GitHub releases page
# (not continuous, which is rebuilt in place) and the SHA-256 this script
# prints for it, and check that against the digest the page lists, where it
# lists one.
readonly PinnedLinuxdeployTag="1-alpha-20251107-1"
readonly PinnedLinuxdeploySha256="c20cd71e3a4e3b80c3483cef793cda3f4e990aca14014d23c544ca3ce1270b4d"
readonly PinnedQtPluginTag="1-alpha-20250213-1"
readonly PinnedQtPluginSha256="15106be885c1c48a021198e7e1e9a48ce9d02a86dd0a1848f00bdbf3c1c92724"

readonly LINUXDEPLOY_TAG="${LINUXDEPLOY_TAG:-$PinnedLinuxdeployTag}"
readonly LINUXDEPLOY_QT_PLUGIN_TAG="${LINUXDEPLOY_QT_PLUGIN_TAG:-$PinnedQtPluginTag}"
# A pinned SHA-256 belongs to its tag alone: with another tag it would refuse
# every download.
if [[ "$LINUXDEPLOY_TAG" == "$PinnedLinuxdeployTag" ]]; then
    : "${LINUXDEPLOY_SHA256:=$PinnedLinuxdeploySha256}"
fi
if [[ "$LINUXDEPLOY_QT_PLUGIN_TAG" == "$PinnedQtPluginTag" ]]; then
    : "${LINUXDEPLOY_QT_PLUGIN_SHA256:=$PinnedQtPluginSha256}"
fi
readonly LINUXDEPLOY_URL="https://github.com/linuxdeploy/linuxdeploy/releases/download/${LINUXDEPLOY_TAG}/linuxdeploy-x86_64.AppImage"
readonly LINUXDEPLOY_QT_PLUGIN_URL="https://github.com/linuxdeploy/linuxdeploy-plugin-qt/releases/download/${LINUXDEPLOY_QT_PLUGIN_TAG}/linuxdeploy-plugin-qt-x86_64.AppImage"

RepoRoot="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CMAKE_BUILD_TYPE="${CMAKE_BUILD_TYPE:-Release}"
BuildDir="${BUILD_DIR:-$RepoRoot/build-linux}"
ToolsDir="${TOOLS_DIR:-$HOME/.cache/iso-integrity-check-tools}"
OutputRoot="$RepoRoot/standalone"
AppName="ISO-Integrity-Check"

HostOs="$(uname -s)"
HostArch="$(uname -m)"
if [[ "$HostOs" != "Linux" || "$HostArch" != "x86_64" ]]; then
    echo "error: AppImage packaging must run on Linux x86_64 (detected: $HostOs $HostArch)" >&2
    exit 1
fi

# AppImage bundling needs symlinks; WSL drvfs (/mnt/c) does not support them.
if [[ "$RepoRoot" == /mnt/* ]]; then
    AppDir="${TMPDIR:-/tmp}/iso-integrity-check-AppDir"
    BuildOutputDir="${TMPDIR:-/tmp}/iso-integrity-check-appimage-build"
else
    AppDir="${APP_DIR:-$RepoRoot/AppDir}"
    BuildOutputDir="$OutputRoot/appimage-build"
fi

step() {
    echo ""
    echo "==> $1"
}

get_project_version() {
    grep -oE 'project[[:space:]]*\([^)]*VERSION[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+' "$RepoRoot/CMakeLists.txt" \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' \
        | head -1
}

# Downloads a packaging tool once into the cache, checks it against an expected
# SHA-256 when one is given, and prints the path.
fetch_tool() {
    local label="$1" url="$2" tag="$3" expected_sha256="$4" path="$5"
    mkdir -p "$(dirname "$path")"

    if [[ ! -x "$path" ]]; then
        echo "Downloading $label ($tag)..." >&2
        # Into a temporary file first, so an interrupted download is never
        # mistaken for a cached tool on the next run.
        if ! curl -fsSL -o "$path.part" "$url"; then
            rm -f "$path.part"
            echo "error: could not download $label from $url" >&2
            return 1
        fi
        chmod +x "$path.part"
        mv "$path.part" "$path"
    fi

    local actual_sha256
    actual_sha256="$(sha256sum "$path" | cut -d' ' -f1)"
    echo "$label ($tag) SHA-256: $actual_sha256" >&2
    if [[ -z "$expected_sha256" ]]; then
        echo "warning: $label ($tag) is not pinned, so its SHA-256 was not checked." >&2
    elif [[ "$actual_sha256" != "${expected_sha256,,}" ]]; then
        echo "error: $label does not match the pinned SHA-256." >&2
        echo "  expected: ${expected_sha256,,}" >&2
        echo "  actual:   $actual_sha256" >&2
        rm -f "$path"
        return 1
    fi
    echo "$path"
}

# linuxdeploy finds "--plugin qt" by looking next to itself, so both tools are
# kept in one directory. It is named after both tags, so changing either pin
# fetches afresh instead of reusing what an earlier pin left there.
ensure_linuxdeploy() {
    local tools_dir="$ToolsDir/linuxdeploy-$LINUXDEPLOY_TAG+qt-$LINUXDEPLOY_QT_PLUGIN_TAG"
    local linuxdeploy
    linuxdeploy="$(fetch_tool linuxdeploy "$LINUXDEPLOY_URL" "$LINUXDEPLOY_TAG" \
        "${LINUXDEPLOY_SHA256:-}" "$tools_dir/linuxdeploy-x86_64.AppImage")" || return 1
    fetch_tool "linuxdeploy Qt plugin" "$LINUXDEPLOY_QT_PLUGIN_URL" "$LINUXDEPLOY_QT_PLUGIN_TAG" \
        "${LINUXDEPLOY_QT_PLUGIN_SHA256:-}" "$tools_dir/linuxdeploy-plugin-qt-x86_64.AppImage" > /dev/null || return 1

    echo "$linuxdeploy"
}

prepare_qt_plugin_scope() {
    if [[ -z "${QMAKE:-}" ]]; then
        return
    fi

    local plugin_source
    plugin_source="$("$QMAKE" -query QT_INSTALL_PLUGINS 2>/dev/null || true)"
    if [[ -z "$plugin_source" || ! -d "$plugin_source" ]]; then
        return
    fi

    local plugin_root="$BuildOutputDir/qt-plugins"
    local qmake_wrapper="$BuildOutputDir/qmake-wrapper.sh"
    mkdir -p "$plugin_root"

    copy_qt_plugin() {
        local relative_path="$1"
        local source_path="$plugin_source/$relative_path"
        local target_path="$plugin_root/$relative_path"
        if [[ -f "$source_path" ]]; then
            mkdir -p "$(dirname "$target_path")"
            cp "$source_path" "$target_path"
        fi
    }

    # Keep linuxdeploy-plugin-qt away from optional distro-wide plugins that can
    # depend on libraries unrelated to this app, especially on rolling releases.
    copy_qt_plugin "platforms/libqxcb.so"
    copy_qt_plugin "platforms/libqminimal.so"
    copy_qt_plugin "platforms/libqoffscreen.so"
    copy_qt_plugin "imageformats/libqgif.so"
    copy_qt_plugin "imageformats/libqico.so"
    copy_qt_plugin "imageformats/libqjpeg.so"
    copy_qt_plugin "imageformats/libqsvg.so"
    # The Qt plugin always looks for input context plugins, and the pinned
    # release stops with an error when their directory is missing. None are
    # shipped, as before; the directory is only there to be found empty.
    mkdir -p "$plugin_root/platforminputcontexts"

    cat > "$qmake_wrapper" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "-query" && "\${2:-}" == "QT_INSTALL_PLUGINS" ]]; then
    printf '%s\n' "$plugin_root"
    exit 0
fi
if [[ "\${1:-}" == "-query" && \$# -eq 1 ]]; then
    "$QMAKE" -query | while IFS= read -r line; do
        if [[ "\$line" == QT_INSTALL_PLUGINS:* ]]; then
            printf 'QT_INSTALL_PLUGINS:%s\n' "$plugin_root"
        else
            printf '%s\n' "\$line"
        fi
    done
    exit 0
fi
exec "$QMAKE" "\$@"
EOF
    chmod +x "$qmake_wrapper"
    export QMAKE="$qmake_wrapper"
}

Version="$(get_project_version)"
if [[ -z "$Version" ]]; then
    Version="1.0.0"
fi

echo "ISO Integrity Check AppImage build"
echo "  Version   : $Version"
echo "  Build dir : $BuildDir"
echo "  Build type: $CMAKE_BUILD_TYPE"
echo "  Output    : $OutputRoot/$AppName-$Version-x86_64.AppImage"

step "Configuring CMake"
cmake_args=(-S "$RepoRoot" -B "$BuildDir" -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TYPE")
if [[ -n "${CMAKE_PREFIX_PATH:-}" ]]; then
    cmake_args+=(-DCMAKE_PREFIX_PATH="$CMAKE_PREFIX_PATH")
fi
cmake "${cmake_args[@]}"

step "Building"
cmake --build "$BuildDir" --config "$CMAKE_BUILD_TYPE" --target iso-integrity-check iso-integrity-check-cli

step "Installing to AppDir"
rm -rf "$AppDir"
cmake --install "$BuildDir" --config "$CMAKE_BUILD_TYPE" --prefix "$AppDir/usr"

# Normalize desktop entry line endings (CRLF breaks Icon= lookup on Linux).
sed -i 's/\r$//' "$AppDir/usr/share/applications/iso-integrity-check.desktop"

ExePath="$AppDir/usr/bin/iso-integrity-check"
DesktopPath="$AppDir/usr/share/applications/iso-integrity-check.desktop"
IconPath="$AppDir/usr/share/icons/hicolor/scalable/apps/iso-integrity-check.svg"
IconPngDir="$AppDir/usr/share/icons/hicolor/256x256/apps"
IconPngPath="$IconPngDir/iso-integrity-check.png"

if [[ ! -x "$ExePath" ]]; then
    echo "error: executable not found at '$ExePath'" >&2
    exit 1
fi

mkdir -p "$IconPngDir"
if command -v rsvg-convert >/dev/null 2>&1; then
    rsvg-convert -w 256 -h 256 "$IconPath" -o "$IconPngPath"
elif command -v convert >/dev/null 2>&1; then
    convert -background none "$IconPath" -resize 256x256 "$IconPngPath"
else
    echo "error: install librsvg2-bin (rsvg-convert) or imagemagick to build the AppImage icon" >&2
    exit 1
fi

LinuxDeploy="$(ensure_linuxdeploy)"

if command -v qmake6 >/dev/null 2>&1; then
    export QMAKE="$(command -v qmake6)"
elif command -v qmake >/dev/null 2>&1; then
    export QMAKE="$(command -v qmake)"
fi

export NO_STRIP="${NO_STRIP:-true}"
export EXTRA_PLATFORM_PLUGINS="${EXTRA_PLATFORM_PLUGINS:-libqminimal.so;libqoffscreen.so}"

step "Creating AppImage"
mkdir -p "$OutputRoot"
OutputPath="$OutputRoot/$AppName-$Version-x86_64.AppImage"
rm -f "$OutputPath"

# linuxdeploy writes the AppImage to the current working directory.
rm -rf "$BuildOutputDir"
mkdir -p "$BuildOutputDir"
prepare_qt_plugin_scope
pushd "$BuildOutputDir" > /dev/null

"$LinuxDeploy" --appdir "$AppDir" \
    -e "$ExePath" \
    -d "$DesktopPath" \
    -i "$IconPngPath" \
    --plugin qt \
    --output appimage

GeneratedAppImage="$(find "$BuildOutputDir" -maxdepth 1 -name '*.AppImage' -type f | head -1)"
if [[ -z "$GeneratedAppImage" ]]; then
    echo "error: linuxdeploy did not produce an AppImage" >&2
    popd > /dev/null
    exit 1
fi

mv "$GeneratedAppImage" "$OutputPath"
popd > /dev/null
rm -rf "$BuildOutputDir"

step "Done"
echo "AppImage: $OutputPath"
