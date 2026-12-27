#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
  #if defined(LIBGEO_STATIC)
    #define LIBGEO_API
  #elif defined(LIBGEO_EXPORTS)
    #define LIBGEO_API __declspec(dllexport)
  #else
    #define LIBGEO_API __declspec(dllimport)
  #endif
#else
  #define LIBGEO_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** ABI generation (stays 1 for backward-compatible additions). */
#define LIBGEO_API_VERSION 1

/** Semantic library version (matches libgeo.so version / CMake project version). */
#define LIBGEO_VERSION_MAJOR 0
#define LIBGEO_VERSION_MINOR 3
#define LIBGEO_VERSION_PATCH 1

/** Fixed protocol / buffer bounds guaranteed by libgeo. */
#define LIBGEO_ADDRESS_MAX_LEN        128
#define LIBGEO_PRIVATE_KEY_LEN        32
#define LIBGEO_PUBLIC_KEY_LEN         897
#define LIBGEO_HASH32_LEN             32
#define LIBGEO_MAX_SIGNATURE_SIZE     4096
#define LIBGEO_MAX_TX_SIZE            100000
#define LIBGEO_MAX_SIGNED_MESSAGE_LEN 65536
#define LIBGEO_MAX_GEOMETRY_JSON_BYTES 262144
#define LIBGEO_COIN                   100000000LL

/** Canonical GeoCoin transaction type identifiers. */
#define LIBGEO_TX_TYPE_STANDARD         0
#define LIBGEO_TX_TYPE_ANGLE_COMMITMENT 1
#define LIBGEO_TX_TYPE_NFT_CREATE       10
#define LIBGEO_TX_TYPE_NFT_TRANSFER     11
#define LIBGEO_TX_TYPE_NFT_BURN         12
#define LIBGEO_TX_TYPE_CADASTRAL_DOC    20

typedef enum geo_status_t {
    GEO_OK = 0,
    GEO_ERR_INVALID_ARG = 1,
    GEO_ERR_BUFFER_TOO_SMALL = 2,
    GEO_ERR_CRYPTO = 3,
    GEO_ERR_INVALID_ADDRESS = 4,
    GEO_ERR_INTERNAL = 255
} geo_status_t;

typedef struct geo_tx_t geo_tx_t;
typedef struct geo_sha256_ctx_t geo_sha256_ctx_t;

/* === Library metadata, lifecycle, limits & error handling === */

/** Returns LIBGEO_API_VERSION. Thread-safe. */
LIBGEO_API uint32_t geo_api_version(void);

/** Returns a static NUL-terminated semantic version string (e.g. "0.3.1"). Thread-safe. */
LIBGEO_API const char* geo_version_string(void);

/**
 * Explicitly initializes the underlying post-quantum runtime (liboqs/SHA-3 dispatch).
 * Idempotent and thread-safe. Also called automatically by crypto functions.
 */
LIBGEO_API geo_status_t geo_init(void);

/** Returns a static human-readable message for a status code. Thread-safe. */
LIBGEO_API const char* geo_strerror(geo_status_t status);

/**
 * Returns the thread-local error message from the last call on the calling thread.
 * Pointer stays valid for the lifetime of the calling thread.
 */
LIBGEO_API const char* geo_last_error(void);

/** Clears the calling thread's last error buffer. Thread-safe. */
LIBGEO_API void geo_clear_last_error(void);

/** Returns runtime maximum packed Falcon-512 signature size in bytes. */
LIBGEO_API size_t geo_max_signature_size(void);

/** Returns runtime maximum serialized transaction size in bytes. */
LIBGEO_API size_t geo_max_raw_tx_size(void);

/** Returns the fixed Falcon-512 public key length in bytes (897). */
LIBGEO_API size_t geo_public_key_size(void);

/** Securely wipes `len` bytes at `ptr` (no-op if ptr is NULL or len is 0). */
LIBGEO_API void geo_secure_zero(void* ptr, size_t len);

/* === Hashing, keys & addresses === */

/** Computes SHA-256(data[0..data_len]). */
LIBGEO_API geo_status_t geo_sha256(
    const uint8_t* data,
    size_t data_len,
    uint8_t out_hash32[32]
);

/** Generates a cryptographically secure 32-byte private key seed (CSPRNG). */
LIBGEO_API geo_status_t geo_generate_private_key(
    uint8_t private_key_out[32]
);

/** Deterministically derives the Falcon-512 public key (897 bytes) from a 32-byte seed. */
LIBGEO_API geo_status_t geo_derive_public_key_from_private_key(
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* public_key_out,
    size_t public_key_out_len,
    size_t* public_key_written
);

/** Computes the GEO... address from a Falcon-512 public key. */
LIBGEO_API geo_status_t geo_address_from_public_key(
    const uint8_t* public_key,
    size_t public_key_len,
    char* address_out,
    size_t address_out_len
);

LIBGEO_API geo_status_t geo_verify_address(const char* address, int* is_valid);

LIBGEO_API geo_status_t geo_derive_address_from_private_key(
    const uint8_t* private_key,
    size_t private_key_len,
    char* address_out,
    size_t address_out_len
);

/* === Recoverable digest signatures === */

LIBGEO_API geo_status_t geo_sign_digest32_recoverable(
    const uint8_t msg32[32],
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
);

LIBGEO_API geo_status_t geo_verify_signed_message(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
);

LIBGEO_API geo_status_t geo_recover_signer_address(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
);

/* === Multisig address helpers === */

LIBGEO_API geo_status_t geo_multisig_create(
    uint8_t m,
    uint8_t n,
    const char* const* participant_addresses,
    char* multisig_address_out,
    size_t multisig_address_out_len
);

LIBGEO_API geo_status_t geo_multisig_verify(
    const char* multisig_address,
    int* is_valid
);

/* === Transaction crypto API === */

LIBGEO_API geo_status_t geo_tx_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_tx_hash32[32]
);

LIBGEO_API geo_status_t geo_tx_signing_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_hash32[32]
);

LIBGEO_API geo_status_t geo_tx_sign_input(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
);

LIBGEO_API geo_status_t geo_tx_verify_input_signature(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
);

LIBGEO_API geo_status_t geo_tx_recover_input_signer_address(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
);

/* === Fee estimation helpers === */

/** Computes the minimum relay fee (in angles) for a serialized tx size. */
LIBGEO_API geo_status_t geo_estimate_min_fee_for_size(
    size_t serialized_size,
    int64_t* fee_out
);

/**
 * Estimates the minimum relay fee (in angles) for a transaction object.
 * Unsigned witness inputs are conservatively estimated using TX_INPUT_SIZE.
 */
LIBGEO_API geo_status_t geo_tx_estimate_min_fee(
    const geo_tx_t* tx,
    int64_t* fee_out
);

/* === Transaction object API === */

/** All transaction constructors set a non-NULL tx_out to NULL on failure. */

LIBGEO_API geo_status_t geo_tx_new(geo_tx_t** tx_out);
LIBGEO_API void geo_tx_free(geo_tx_t* tx);

LIBGEO_API geo_status_t geo_tx_deserialize(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    geo_tx_t** tx_out
);

/**
 * A NULL or undersized output buffer returns GEO_ERR_BUFFER_TOO_SMALL and
 * the required byte count. Transactions larger than LIBGEO_MAX_TX_SIZE
 * return GEO_ERR_INVALID_ARG and a zero byte count.
 */
LIBGEO_API geo_status_t geo_tx_serialize(
    const geo_tx_t* tx,
    uint8_t* out_raw_tx,
    size_t out_raw_tx_len,
    size_t* out_written
);

/** Returns the exact byte count, subject to the same size limit as geo_tx_serialize. */
LIBGEO_API geo_status_t geo_tx_serialized_size(
    const geo_tx_t* tx,
    size_t* size_out
);

LIBGEO_API geo_status_t geo_tx_set_header(
    geo_tx_t* tx,
    uint32_t version,
    uint8_t type,
    uint64_t timestamp,
    uint32_t lock_time
);

/** Reads transaction header fields. Any output pointer may be NULL. */
LIBGEO_API geo_status_t geo_tx_get_header(
    const geo_tx_t* tx,
    uint32_t* version_out,
    uint8_t* type_out,
    uint64_t* timestamp_out,
    uint32_t* lock_time_out
);

LIBGEO_API geo_status_t geo_tx_add_input(
    geo_tx_t* tx,
    const uint8_t prev_tx_hash32[32],
    uint32_t vout,
    uint32_t sequence
);

LIBGEO_API geo_status_t geo_tx_input_count(
    const geo_tx_t* tx,
    size_t* count_out
);

/** Reads input fields at `input_index`. Any optional output pointer may be NULL. */
LIBGEO_API geo_status_t geo_tx_get_input(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t prev_tx_hash32_out[32],
    uint32_t* vout_out,
    uint32_t* sequence_out
);

/**
 * Reads the input signature bytes at `input_index`:
 * - ANGLE_COMMITMENT: raw input.signature
 * - Witness tx types: F512-packed witness (public_key + signature) if present
 * Sets `*signature_written` to the required size; returns GEO_ERR_BUFFER_TOO_SMALL
 * if `signature_out` is NULL or too small (unless required size is 0).
 */
LIBGEO_API geo_status_t geo_tx_get_input_signature(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
);

/** Reads the witness public key at `input_index` (0 bytes if absent). */
LIBGEO_API geo_status_t geo_tx_get_input_pubkey(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t* public_key_out,
    size_t public_key_out_len,
    size_t* public_key_written
);

/** Reads the 32-byte input signature_hash committed in the transaction body. */
LIBGEO_API geo_status_t geo_tx_get_input_signature_hash(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t out_hash32[32]
);

LIBGEO_API geo_status_t geo_tx_add_output(
    geo_tx_t* tx,
    int64_t value,
    const char* address
);

LIBGEO_API geo_status_t geo_tx_output_count(
    const geo_tx_t* tx,
    size_t* count_out
);

/** Reads output fields at `output_index`. `value_out` or `address_out` may be NULL. */
LIBGEO_API geo_status_t geo_tx_get_output(
    const geo_tx_t* tx,
    size_t output_index,
    int64_t* value_out,
    char* address_out,
    size_t address_out_len
);

LIBGEO_API geo_status_t geo_tx_set_input_signature(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len
);

LIBGEO_API geo_status_t geo_tx_sign_input_inplace(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len
);

LIBGEO_API geo_status_t geo_tx_hash(
    const geo_tx_t* tx,
    uint8_t out_tx_hash32[32]
);

LIBGEO_API geo_status_t geo_tx_signing_hash(
    const geo_tx_t* tx,
    uint8_t out_hash32[32]
);

LIBGEO_API geo_status_t geo_tx_verify(
    const geo_tx_t* tx,
    int* is_valid
);

LIBGEO_API geo_status_t geo_tx_verify_input(
    const geo_tx_t* tx,
    uint64_t input_index,
    int* is_valid
);

/* === Streaming SHA-256 (LIBGEO_1.2) === */

/** Allocates a reusable streaming SHA-256 context (e.g. for large photo hashing). */
LIBGEO_API geo_status_t geo_sha256_new(geo_sha256_ctx_t** ctx_out);
LIBGEO_API geo_status_t geo_sha256_update(
    geo_sha256_ctx_t* ctx,
    const uint8_t* data,
    size_t data_len
);
/** Finalizes digest into out_hash32 and resets ctx for reuse. */
LIBGEO_API geo_status_t geo_sha256_final(
    geo_sha256_ctx_t* ctx,
    uint8_t out_hash32[32]
);
LIBGEO_API void geo_sha256_free(geo_sha256_ctx_t* ctx);

/* === Prefixed message signing (LIBGEO_1.2, matches RPC signmessage/verifysignature) === */

/**
 * Signs an arbitrary message using the exact GeoCoin RPC framing:
 *   sha256("GeoCoin Signed Message:\n" || u32_le(message_len) || message)
 * Maximum message_len is LIBGEO_MAX_SIGNED_MESSAGE_LEN (64 KiB).
 */
LIBGEO_API geo_status_t geo_sign_message(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
);

LIBGEO_API geo_status_t geo_verify_message(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
);

LIBGEO_API geo_status_t geo_recover_message_signer(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
);

/* === Raw NFT payload signing (LIBGEO_1.2, matches nft_validator: sha256(payload), no prefix) === */

LIBGEO_API geo_status_t geo_sign_nft_payload(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
);

LIBGEO_API geo_status_t geo_verify_nft_payload_signature(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
);

LIBGEO_API geo_status_t geo_recover_nft_payload_signer(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
);

/* === Non-custodial NFT transaction helpers (LIBGEO_1.2) === */

/** Builds an unsigned NFT_TRANSFER transaction object offline. */
LIBGEO_API geo_status_t geo_nft_tx_new_transfer(
    const uint8_t nft_id32[32],
    const char* from_address,
    const char* to_address,
    int64_t fee_angles,
    uint64_t timestamp,
    geo_tx_t** tx_out
);

/** Builds an unsigned NFT_BURN transaction object offline. */
LIBGEO_API geo_status_t geo_nft_tx_new_burn(
    const uint8_t nft_id32[32],
    const char* owner_address,
    int64_t fee_angles,
    uint64_t timestamp,
    geo_tx_t** tx_out
);

/** Extracts serialize_for_signing() bytes for NFT_CREATE, NFT_TRANSFER, or NFT_BURN. */
LIBGEO_API geo_status_t geo_nft_tx_get_payload_to_sign(
    const geo_tx_t* tx,
    uint8_t* payload_out,
    size_t payload_out_len,
    size_t* payload_written
);

/** Attaches a packed F512 signature to an NFT transaction payload (validates format). */
LIBGEO_API geo_status_t geo_nft_tx_set_signature(
    geo_tx_t* tx,
    const uint8_t* signature,
    size_t signature_len
);

/**
 * Signs an NFT transaction payload in place. Fails with GEO_ERR_INVALID_ARG if
 * the derived address does not match creator_address / from / owner.
 */
LIBGEO_API geo_status_t geo_nft_tx_sign_inplace(
    geo_tx_t* tx,
    const uint8_t* private_key,
    size_t private_key_len
);

/** Verifies the canonical Falcon-512 payload signature against creator_address / from / owner. */
LIBGEO_API geo_status_t geo_nft_tx_verify_signature(
    const geo_tx_t* tx,
    int* is_valid
);

/**
 * Returns a JSON summary of an NFT transaction (type, nft_id, addresses, fee, metadata)
 * so wallets can display and verify exact signing intent before signing.
 * Sets *json_written to the required buffer size INCLUDING the trailing NUL byte.
 */
LIBGEO_API geo_status_t geo_nft_tx_inspect_json(
    const geo_tx_t* tx,
    char* json_out,
    size_t json_out_len,
    size_t* json_written
);

/* === Offline WGS84 geometry validation, measurement & conversion (LIBGEO_1.2) === */

/**
 * Validates and measures a native GeoCoin geometry JSON ({"parts":[...]}) or
 * RFC 7946 GeoJSON Polygon/MultiPolygon using GeographicLib WGS84 geodesics.
 * GeoJSON is imported with a one-metre tolerance. Input is limited to
 * LIBGEO_MAX_GEOMETRY_JSON_BYTES bytes and 32 levels of JSON nesting.
 * Optional outputs may be NULL. On validation failure sets *is_valid=0 and
 * writes a structured JSON issue object to error_json_out if provided.
 * Small buffers receive just the code, then {} or an empty string if needed.
 */
LIBGEO_API geo_status_t geo_geometry_analyze_json(
    const char* geometry_json,
    int* is_valid,
    double* area_sqm_out,
    double* perimeter_m_out,
    char* error_json_out,
    size_t error_json_out_len
);

/**
 * Converts between native GeoCoin geometry JSON (nanodegrees) and RFC 7946 GeoJSON.
 * - to_geojson != 0: native -> GeoJSON (subdividing geodesic arcs to tolerance_m)
 * - to_geojson == 0: GeoJSON -> native (with tolerance_m)
 * Accepts 0.001 to 1000 metres. Nonpositive or nonfinite values select 1 m.
 * GeoJSON rings must be closed and cut at the antimeridian. Import may add
 * vertices to approximate straight segments within the native 256-vertex limit.
 * Display GeoJSON may contain more vertices than can be imported.
 * Sets *json_written to the required buffer size INCLUDING the trailing NUL byte.
 */
LIBGEO_API geo_status_t geo_geometry_convert_json(
    const char* input_json,
    int to_geojson,
    double tolerance_m,
    char* json_out,
    size_t json_out_len,
    size_t* json_written
);

#ifdef __cplusplus
}
#endif
