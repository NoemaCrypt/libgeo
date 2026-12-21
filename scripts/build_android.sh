#!/usr/bin/env bash
set -euo pipefail

# Cross-compile libgeo.so + libgeo_jni.so for Android ABIs using Android NDK.
# Requirements:
#   - ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) pointing to Android NDK r25+
#   - cmake 3.16+ and ninja (optional, falls back to Unix Makefiles)
#
# Usage:
#   ANDROID_NDK_HOME=/path/to/ndk ./scripts/build_android.sh [out_dir]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/dist/android}"
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
API_LEVEL="${ANDROID_API_LEVEL:-23}"
ABIS=(${ANDROID_ABIS:-arm64-v8a armeabi-v7a x86_64})
BUILD_TYPE="${CMAKE_BUILD_TYPE:-Release}"

if [[ -z "${NDK_DIR}" || ! -f "${NDK_DIR}/build/cmake/android.toolchain.cmake" ]]; then
    echo "Error: set ANDROID_NDK_HOME to a valid Android NDK directory." >&2
    exit 1
fi

GEN_ARGS=()
if command -v ninja >/dev/null 2>&1; then
    GEN_ARGS=(-G Ninja)
fi

mkdir -p "${OUT_DIR}/jniLibs"
TMP_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/libgeo-android.XXXXXX")"
trap 'rm -rf "${TMP_BUILD}"' EXIT

for ABI in "${ABIS[@]}"; do
    echo "=== Building Android ABI: ${ABI} (API ${API_LEVEL}, ${BUILD_TYPE}) ==="
    BDIR="${TMP_BUILD}/${ABI}"
    cmake "${GEN_ARGS[@]}" \
        -S "${ROOT_DIR}/bindings/android" \
        -B "${BDIR}" \
        -DCMAKE_TOOLCHAIN_FILE="${NDK_DIR}/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI="${ABI}" \
        -DANDROID_PLATFORM="android-${API_LEVEL}" \
        -DANDROID_STL=c++_shared \
        -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
        -DLIBGEO_BUILD_TESTS=OFF \
        -DLIBGEO_BUILD_SHARED=ON \
        -DLIBGEO_BUILD_STATIC=OFF
    cmake --build "${BDIR}" --parallel

    ABI_OUT="${OUT_DIR}/jniLibs/${ABI}"
    mkdir -p "${ABI_OUT}"
    cp -P "${BDIR}/libgeo/libgeo.so"* "${ABI_OUT}/"
    cp -P "${BDIR}/libgeo_jni.so" "${ABI_OUT}/"
done

echo "Android libraries written to ${OUT_DIR}/jniLibs"
