#!/usr/bin/env bash
set -euo pipefail

# Build LibGeo.xcframework (static libgeo.a + headers/modulemap) for Apple platforms.
# Must be run on macOS with Xcode command line tools installed.
#
# Usage:
#   ./scripts/build_xcframework.sh [out_dir]

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "Error: build_xcframework.sh must be run on macOS with Xcode." >&2
    exit 1
fi

for tool in cmake xcodebuild lipo; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "Error: missing required tool '${tool}'." >&2
        exit 1
    fi
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/dist/apple}"
IOS_MIN="${IOS_DEPLOYMENT_TARGET:-13.0}"
MACOS_MIN="${MACOS_DEPLOYMENT_TARGET:-12.0}"
BUILD_TYPE="${CMAKE_BUILD_TYPE:-Release}"

"${ROOT_DIR}/scripts/sync_ios_header.sh"

TMP_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/libgeo-apple.XXXXXX")"
trap 'rm -rf "${TMP_BUILD}"' EXIT

build_slice() {
    local name="$1"
    local sysname="$2"
    local sysroot="$3"
    local archs="$4"
    local dep_target="$5"
    local bdir="${TMP_BUILD}/${name}"

    echo "=== Building Apple slice: ${name} (${archs}) ==="
    cmake \
        -S "${ROOT_DIR}" \
        -B "${bdir}" \
        -DCMAKE_SYSTEM_NAME="${sysname}" \
        -DCMAKE_OSX_SYSROOT="${sysroot}" \
        -DCMAKE_OSX_ARCHITECTURES="${archs}" \
        -DCMAKE_OSX_DEPLOYMENT_TARGET="${dep_target}" \
        -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
        -DLIBGEO_BUILD_TESTS=OFF \
        -DLIBGEO_BUILD_SHARED=OFF \
        -DLIBGEO_BUILD_STATIC=ON
    cmake --build "${bdir}" --parallel
}

build_slice "ios-arm64" "iOS" "iphoneos" "arm64" "${IOS_MIN}"
build_slice "ios-sim-arm64-x86_64" "iOS" "iphonesimulator" "arm64;x86_64" "${IOS_MIN}"
build_slice "macos-arm64-x86_64" "Darwin" "macosx" "arm64;x86_64" "${MACOS_MIN}"

HEADERS_DIR="${TMP_BUILD}/headers"
mkdir -p "${HEADERS_DIR}/libgeo"
cp "${ROOT_DIR}/include/libgeo/libgeo.h" "${HEADERS_DIR}/libgeo/libgeo.h"
cp "${ROOT_DIR}/bindings/ios/Sources/CLibGeo/module.modulemap" "${HEADERS_DIR}/libgeo/module.modulemap"

mkdir -p "${OUT_DIR}"
XCFRAMEWORK_OUT="${OUT_DIR}/LibGeo.xcframework"
rm -rf "${XCFRAMEWORK_OUT}"

xcodebuild -create-xcframework \
    -library "${TMP_BUILD}/ios-arm64/libgeo.a" -headers "${HEADERS_DIR}" \
    -library "${TMP_BUILD}/ios-sim-arm64-x86_64/libgeo.a" -headers "${HEADERS_DIR}" \
    -library "${TMP_BUILD}/macos-arm64-x86_64/libgeo.a" -headers "${HEADERS_DIR}" \
    -output "${XCFRAMEWORK_OUT}"

echo "XCFramework written to ${XCFRAMEWORK_OUT}"
