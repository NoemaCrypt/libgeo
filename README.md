# libgeo

Standalone cross-platform C SDK for [GeoCoin](https://github.com/NoemaCrypt/GeoCoin) (addresses, Falcon-512 recoverable signatures, multisig, and transaction building/signing/verification).

No RocksDB, Boost, or Qt dependencies are required to build `libgeo`.

## Build & Test

```bash
git clone --recursive https://github.com/NoemaCrypt/libgeo.git
cd libgeo
cmake --preset linux-release -DLIBGEO_BUILD_TESTS=ON -DLIBGEO_BUILD_STATIC=ON
cmake --build out/build/linux-release -j
ctest --test-dir out/build/linux-release --output-on-failure
```

## Install & Consume

```bash
cmake --install out/build/linux-release --prefix /usr/local
```

### CMake (`find_package`)
```cmake
find_package(libgeo 0.3.1 REQUIRED)
target_link_libraries(my_app PRIVATE libgeo::geo)
```

For a static-only installation, configure with `-DLIBGEO_BUILD_SHARED=OFF -DLIBGEO_BUILD_STATIC=ON`.
The same `libgeo::geo` target then selects the archive. When both variants are installed,
select the static component explicitly.

```cmake
find_package(libgeo 0.3.1 REQUIRED COMPONENTS static)
target_link_libraries(my_app PRIVATE libgeo::geo_static)
```

The archive includes GeoCoin, GeographicLib and the selected liboqs objects.
Static consumers also need OpenSSL, threads and the platform C++ runtime.

### `pkg-config`
```bash
cc main.c $(pkg-config --cflags --libs libgeo)
```

For a static-only installation use `pkg-config --static --cflags --libs libgeo`.

## Public C API

Header: `include/libgeo/libgeo.h` (`LIBGEO_API_VERSION = 1`, version `0.3.1`, `SONAME = libgeo.so.1`, symbol versions `LIBGEO_1.0` + `LIBGEO_1.1` + `LIBGEO_1.2`).

- Metadata, lifecycle & utils: `geo_api_version`, `geo_version_string`, `geo_init`, `geo_strerror`, `geo_last_error`, `geo_clear_last_error`, `geo_max_signature_size`, `geo_max_raw_tx_size`, `geo_public_key_size`, `geo_secure_zero`
- Hashing, keys & addresses: `geo_sha256`, `geo_generate_private_key`, `geo_derive_public_key_from_private_key`, `geo_address_from_public_key`, `geo_verify_address`, `geo_derive_address_from_private_key`
- Signatures & multisig: `geo_sign_digest32_recoverable`, `geo_verify_signed_message`, `geo_recover_signer_address`, `geo_multisig_create`, `geo_multisig_verify`
- Fee estimation: `geo_estimate_min_fee_for_size`, `geo_tx_estimate_min_fee`
- Transaction crypto: `geo_tx_hash_from_raw`, `geo_tx_signing_hash_from_raw`, `geo_tx_sign_input`, `geo_tx_verify_input_signature`, `geo_tx_recover_input_signer_address`
- Transaction object: `geo_tx_new`, `geo_tx_free`, `geo_tx_deserialize`, `geo_tx_serialize`, `geo_tx_serialized_size`, `geo_tx_set_header`, `geo_tx_get_header`, `geo_tx_add_input`, `geo_tx_input_count`, `geo_tx_get_input`, `geo_tx_get_input_signature`, `geo_tx_get_input_pubkey`, `geo_tx_get_input_signature_hash`, `geo_tx_add_output`, `geo_tx_output_count`, `geo_tx_get_output`, `geo_tx_set_input_signature`, `geo_tx_sign_input_inplace`, `geo_tx_hash`, `geo_tx_signing_hash`, `geo_tx_verify`, `geo_tx_verify_input`
- Streaming SHA-256 (`LIBGEO_1.2`): `geo_sha256_new`, `geo_sha256_update`, `geo_sha256_final`, `geo_sha256_free`
- Prefixed message & raw NFT payload signing (`LIBGEO_1.2`): `geo_sign_message`, `geo_verify_message`, `geo_recover_message_signer`, `geo_sign_nft_payload`, `geo_verify_nft_payload_signature`, `geo_recover_nft_payload_signer`
- Non-custodial NFT tx helpers (`LIBGEO_1.2`): `geo_nft_tx_new_transfer`, `geo_nft_tx_new_burn`, `geo_nft_tx_get_payload_to_sign`, `geo_nft_tx_set_signature`, `geo_nft_tx_sign_inplace`, `geo_nft_tx_verify_signature`, `geo_nft_tx_inspect_json`
- Offline WGS84 geometry (`LIBGEO_1.2`): `geo_geometry_analyze_json`, `geo_geometry_convert_json`

### Geometry conversion

Native polygons use WGS84 geodesics. GeoJSON uses straight segments in longitude
and latitude. Conversion subdivides edges as needed in both directions. Choose
`tolerance_m` between 0.001 and 1000 metres. Analysis uses one metre.

GeoJSON input supports Polygon, MultiPolygon and a Feature containing either.
Close each ring, split edges at the antimeridian and use longitude before latitude.
Optional altitude is ignored. Native geometry allows 16 parts, 64 rings and
256 vertices in total, including any extra vertices needed on import. If import
exceeds this limit, increase the tolerance or simplify the source geometry.
Export can produce a MultiPolygon at the antimeridian or a display geometry with
more than 256 vertices. Keep the original native coordinates for storage.

## Bindings

- Android JNI (`LibGeo`, `GeoTransaction` `AutoCloseable`, AAR config): `bindings/android/`
  - Cross-build `.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`:
    `ANDROID_NDK_HOME=/path/to/ndk ./scripts/build_android.sh`
  - JVM smoke test: `bindings/android/src/test/java/com/geocoin/libgeo/LibGeoSmokeTest.java`
- iOS / macOS Swift (`LibGeo`, `GeoTransaction`, SwiftPM + XCTest): `bindings/ios/`
  - Sync vendored C header: `./scripts/sync_ios_header.sh`
  - Build `LibGeo.xcframework` (on macOS with Xcode): `./scripts/build_xcframework.sh`

## Examples, Golden Vectors & Fuzzing

- **C11 examples** (`examples/`): `quickstart_wallet.c`, `nft_and_geometry.c` (consumed via `find_package(libgeo 0.3.1 REQUIRED)`).
- **Golden JSON vectors**: `tests/vectors/libgeo_vectors.json`, verified automatically by `test_vectors` in `ctest`.
- **libFuzzer targets** (requires Clang):
  ```bash
  cmake -S . -B build-fuzz -G Ninja -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined" \
    -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address,undefined" \
    -DLIBGEO_BUILD_FUZZERS=ON -DLIBGEO_HARDEN_BUILD=OFF
  cmake --build build-fuzz -j
  ```
- **CI matrix**: `.github/workflows/ci.yml` (Linux Release/ASan/TSan, Clang libFuzzer smoke, Android/JVM JNI, Windows MSVC, macOS SwiftPM).

## License

MIT — see [LICENSE](LICENSE).
