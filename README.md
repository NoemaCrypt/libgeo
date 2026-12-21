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
find_package(libgeo 0.1.4 REQUIRED)
target_link_libraries(my_app PRIVATE libgeo::geo)
```

### `pkg-config`
```bash
cc main.c $(pkg-config --cflags --libs libgeo)
```

## Public C API

Header: `include/libgeo/libgeo.h` (`LIBGEO_API_VERSION = 1`, `SONAME = libgeo.so.1`, version script `LIBGEO_1.0`).

- `geo_api_version`, `geo_last_error`
- `geo_verify_address`, `geo_derive_address_from_private_key`
- `geo_sign_digest32_recoverable`, `geo_verify_signed_message`, `geo_recover_signer_address`
- `geo_multisig_create`, `geo_multisig_verify`
- `geo_tx_hash_from_raw`, `geo_tx_signing_hash_from_raw`, `geo_tx_sign_input`, `geo_tx_verify_input_signature`, `geo_tx_recover_input_signer_address`
- `geo_tx_new`, `geo_tx_free`, `geo_tx_deserialize`, `geo_tx_serialize`, `geo_tx_set_header`, `geo_tx_add_input`, `geo_tx_add_output`, `geo_tx_set_input_signature`, `geo_tx_sign_input_inplace`, `geo_tx_hash`, `geo_tx_signing_hash`, `geo_tx_verify`, `geo_tx_verify_input`

## Bindings

- Android JNI: `bindings/android/`
- iOS / macOS Swift: `bindings/ios/`

## License

MIT — see [LICENSE](LICENSE).
