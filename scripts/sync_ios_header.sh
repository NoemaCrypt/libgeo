#!/usr/bin/env bash
set -euo pipefail

# Sync public C header into bindings/ios/Sources/CLibGeo/libgeo.h so the Swift
# package stays self-contained (including when bundled inside an XCFramework).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cp "${ROOT_DIR}/include/libgeo/libgeo.h" "${ROOT_DIR}/bindings/ios/Sources/CLibGeo/libgeo.h"
echo "Synced bindings/ios/Sources/CLibGeo/libgeo.h"
