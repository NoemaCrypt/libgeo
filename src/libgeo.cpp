#include "libgeo/libgeo.h"
#include "libgeo_error.hpp"

#include "geocoin/consensus/consensus.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/crypto/falcon512.hpp"
#include "geocoin/crypto/geo_area.hpp"
#define IOKE_SHA256_NO_OPENSSL_COMPAT_NAMES
#include "geocoin/crypto/ioke_sha256.h"
#include "geocoin/crypto/oqs_init.hpp"
#include "geocoin/crypto/signatures.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/nft/geodesy.hpp"
#include "geocoin/nft/geometry_codec.hpp"
#include "geocoin/nft/nft_types.hpp"
#include "geocoin/utils/secure_memory.hpp"
#include "geocoin/utils/u64_math.hpp"
#include "geocoin/wallet/multisig.hpp"
#include "nlohmann_json.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <string.h>
#include <vector>

struct geo_tx_t {
    geocoin::core::Transaction tx;
};

struct geo_sha256_ctx_t {
    EVP_MD_CTX* md = nullptr;
    geo_sha256_ctx_t() : md(EVP_MD_CTX_new()) {}
    ~geo_sha256_ctx_t() noexcept {
        if (md != nullptr) {
            EVP_MD_CTX_free(md);
            md = nullptr;
        }
    }
    geo_sha256_ctx_t(const geo_sha256_ctx_t&) = delete;
    geo_sha256_ctx_t& operator=(const geo_sha256_ctx_t&) = delete;
};

namespace {
thread_local char g_last_error[libgeo_internal::kLastErrorBufSize] = {0};

void clear_error() noexcept {
    libgeo_internal::clear_error_buf(g_last_error);
}

geo_status_t set_error(geo_status_t code, const char* msg) noexcept {
    return libgeo_internal::set_error_buf(g_last_error, code, msg);
}

static_assert(sizeof(g_last_error) == 512);
static_assert(noexcept(clear_error()));
static_assert(noexcept(set_error(GEO_ERR_INTERNAL, "")));
static_assert(LIBGEO_ADDRESS_MAX_LEN == geocoin::consensus::params::MAX_ADDRESS_SIZE);
static_assert(LIBGEO_PUBLIC_KEY_LEN == geocoin::consensus::params::WITNESS_PUBKEY_SIZE);
static_assert(LIBGEO_MAX_SIGNATURE_SIZE == geocoin::consensus::params::MAX_SIGNATURE_SIZE);
static_assert(LIBGEO_MAX_TX_SIZE == geocoin::consensus::params::MAX_TX_SIZE);
static_assert(LIBGEO_COIN == geocoin::COIN);

constexpr const char* kLibGeoVersionString = "0.3.0";
constexpr size_t kMaxGeometryJsonBytes = 256u * 1024u;
constexpr size_t kMaxJsonNestingDepth = 32u;
constexpr int64_t kMaxCoinSupplyAngles = 21000000LL * geocoin::COIN;

geocoin::Hash256 hash_prefixed_message(const uint8_t* message, size_t message_len) {
    static constexpr const char kPrefix[] = "GeoCoin Signed Message:\n";
    static constexpr size_t kPrefixLen = sizeof(kPrefix) - 1u;
    const uint32_t len_u32 = static_cast<uint32_t>(message_len);
    const uint8_t len_le[4] = {
        static_cast<uint8_t>(len_u32 & 0xFFu),
        static_cast<uint8_t>((len_u32 >> 8) & 0xFFu),
        static_cast<uint8_t>((len_u32 >> 16) & 0xFFu),
        static_cast<uint8_t>((len_u32 >> 24) & 0xFFu)
    };
    IOKE_SHA256_CTX ctx;
    if (!IOKE_SHA256_Init(&ctx) ||
        !IOKE_SHA256_Update(&ctx, kPrefix, kPrefixLen) ||
        !IOKE_SHA256_Update(&ctx, len_le, sizeof(len_le)) ||
        (message_len > 0 && !IOKE_SHA256_Update(&ctx, message, message_len))) {
        throw std::runtime_error("SHA-256 digest failed");
    }
    geocoin::Hash256 out{};
    if (!IOKE_SHA256_Final(out.data(), &ctx)) {
        throw std::runtime_error("SHA-256 digest failed");
    }
    return out;
}

bool check_json_nesting_depth(const std::string& raw, size_t max_depth = kMaxJsonNestingDepth) noexcept {
    size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (unsigned char ch : raw) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_string = false;
            }
            continue;
        }
        if (ch == '"') {
            in_string = true;
        } else if (ch == '{' || ch == '[') {
            ++depth;
            if (depth > max_depth) {
                return false;
            }
        } else if (ch == '}' || ch == ']') {
            if (depth > 0) {
                --depth;
            }
        }
    }
    return true;
}

std::string bytes_to_lower_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2u] = kHex[(data[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = kHex[data[i] & 0x0Fu];
    }
    return out;
}

geo_status_t write_cstr_with_size(
    const std::string& src,
    char* dst,
    size_t dst_len,
    size_t* written_out,
    const char* err_msg
) {
    const size_t needed = src.size() + 1u;
    if (written_out != nullptr) {
        *written_out = needed;
    }
    if (dst == nullptr || dst_len < needed) {
        return set_error(GEO_ERR_BUFFER_TOO_SMALL, err_msg);
    }
    std::memcpy(dst, src.c_str(), needed);
    return GEO_OK;
}

bool extract_nft_signing_payload(
    const geocoin::core::Transaction& tx,
    geocoin::bytes& payload_out,
    geocoin::Address& expected_signer_out,
    geocoin::Signature* sig_out = nullptr
) {
    if (tx.type == geocoin::core::TransactionType::NFT_CREATE && tx.nft_create.has_value()) {
        payload_out = tx.nft_create->serialize_for_signing();
        expected_signer_out = tx.nft_create->creator_address;
        if (sig_out != nullptr) {
            *sig_out = tx.nft_create->signature;
        }
        return true;
    }
    if (tx.type == geocoin::core::TransactionType::NFT_TRANSFER && tx.nft_transfer.has_value()) {
        payload_out = tx.nft_transfer->serialize_for_signing();
        expected_signer_out = tx.nft_transfer->from;
        if (sig_out != nullptr) {
            *sig_out = tx.nft_transfer->signature;
        }
        return true;
    }
    if (tx.type == geocoin::core::TransactionType::NFT_BURN && tx.nft_burn.has_value()) {
        payload_out = tx.nft_burn->serialize_for_signing();
        expected_signer_out = tx.nft_burn->owner;
        if (sig_out != nullptr) {
            *sig_out = tx.nft_burn->signature;
        }
        return true;
    }
    return false;
}

int64_t deg_to_ndeg_checked(double deg, double min_deg, double max_deg, const char* axis_name) {
    if (!std::isfinite(deg) || deg < min_deg || deg > max_deg) {
        throw std::invalid_argument(std::string(axis_name) + " out of WGS84 bounds");
    }
    return static_cast<int64_t>(std::llround(deg * 1e9));
}

geocoin::nft::coordinates::Ring geojson_ring_to_native(
    const nlohmann::json& ring_json,
    size_t& total_vertices
) {
    if (!ring_json.is_array() || ring_json.size() < 3u) {
        throw std::invalid_argument("GeoJSON ring must be an array of coordinates");
    }
    if (ring_json.size() > geocoin::nft::coordinates::kMaxGeometryVertices + 1u) {
        throw std::invalid_argument("GeoJSON ring exceeds maximum vertex limit");
    }
    geocoin::nft::coordinates::Ring ring;
    ring.reserve(ring_json.size());
    for (const auto& coord : ring_json) {
        if (!coord.is_array() || coord.size() < 2u || !coord[0].is_number() || !coord[1].is_number()) {
            throw std::invalid_argument("GeoJSON coordinate must be [lon, lat]");
        }
        const int64_t lon_ndeg = deg_to_ndeg_checked(coord[0].get<double>(), -180.0, 180.0, "longitude");
        const int64_t lat_ndeg = deg_to_ndeg_checked(coord[1].get<double>(), -90.0, 90.0, "latitude");
        ring.push_back(geocoin::nft::coordinates::Point{lat_ndeg, lon_ndeg});
    }
    if (ring.size() >= 2u && ring.front() == ring.back()) {
        ring.pop_back();
    }
    if (ring.size() < geocoin::nft::coordinates::kMinRingVertices) {
        throw std::invalid_argument("GeoJSON ring has fewer than 3 distinct vertices");
    }
    if (ring.size() > geocoin::nft::coordinates::kMaxGeometryVertices - total_vertices) {
        throw std::invalid_argument("GeoJSON geometry exceeds maximum total vertex limit");
    }
    total_vertices += ring.size();
    return ring;
}

geocoin::nft::coordinates::Polygon geojson_polygon_coords_to_native(
    const nlohmann::json& rings_json,
    size_t& total_rings,
    size_t& total_vertices
) {
    if (!rings_json.is_array() || rings_json.empty()) {
        throw std::invalid_argument("GeoJSON Polygon coordinates must be a non-empty array of rings");
    }
    if (rings_json.size() > geocoin::nft::coordinates::kMaxGeometryRings - total_rings) {
        throw std::invalid_argument("GeoJSON geometry exceeds maximum ring limit");
    }
    total_rings += rings_json.size();
    geocoin::nft::coordinates::Polygon poly;
    poly.exterior = geojson_ring_to_native(rings_json[0], total_vertices);
    poly.holes.reserve(rings_json.size() - 1u);
    for (size_t i = 1; i < rings_json.size(); ++i) {
        poly.holes.push_back(geojson_ring_to_native(rings_json[i], total_vertices));
    }
    return poly;
}

geocoin::nft::coordinates::Geometry geojson_to_native_simple(const nlohmann::json& j) {
    const nlohmann::json* geom_obj = &j;
    if (j.is_object() && j.contains("type") && j["type"].is_string() &&
        j["type"].get_ref<const std::string&>() == "Feature") {
        if (!j.contains("geometry") || !j["geometry"].is_object()) {
            throw std::invalid_argument("GeoJSON Feature missing geometry object");
        }
        geom_obj = &j["geometry"];
    }
    if (!geom_obj->is_object()) {
        throw std::invalid_argument("GeoJSON geometry must be an object");
    }
    if (!geom_obj->contains("type") || !(*geom_obj)["type"].is_string()) {
        throw std::invalid_argument("GeoJSON geometry type must be a string");
    }
    const std::string& type = (*geom_obj)["type"].get_ref<const std::string&>();
    if (!geom_obj->contains("coordinates")) {
        throw std::invalid_argument("GeoJSON geometry missing coordinates");
    }
    const auto& coords = (*geom_obj)["coordinates"];
    geocoin::nft::coordinates::Geometry out;
    out.polygons.clear();
    size_t total_rings = 0;
    size_t total_vertices = 0;
    if (type == "Polygon") {
        out.polygons.push_back(geojson_polygon_coords_to_native(coords, total_rings, total_vertices));
    } else if (type == "MultiPolygon") {
        if (!coords.is_array() || coords.empty()) {
            throw std::invalid_argument("GeoJSON MultiPolygon coordinates must be non-empty");
        }
        if (coords.size() > geocoin::nft::coordinates::kMaxGeometryParts) {
            throw std::invalid_argument("GeoJSON MultiPolygon exceeds maximum part limit");
        }
        out.polygons.reserve(coords.size());
        for (const auto& poly_coords : coords) {
            out.polygons.push_back(geojson_polygon_coords_to_native(poly_coords, total_rings, total_vertices));
        }
    } else {
        throw std::invalid_argument("GeoJSON type must be Polygon, MultiPolygon, or Feature");
    }
    return out;
}

nlohmann::json native_ring_to_geojson(const geocoin::nft::coordinates::Ring& ring) {
    nlohmann::json out = nlohmann::json::array();
    for (const auto& p : ring) {
        out.push_back({static_cast<double>(p.lon_ndeg) / 1e9, static_cast<double>(p.lat_ndeg) / 1e9});
    }
    if (!ring.empty()) {
        out.push_back({static_cast<double>(ring.front().lon_ndeg) / 1e9, static_cast<double>(ring.front().lat_ndeg) / 1e9});
    }
    return out;
}

nlohmann::json native_to_geojson_simple(const geocoin::nft::coordinates::Geometry& geom) {
    if (geom.polygons.size() == 1u) {
        nlohmann::json coords = nlohmann::json::array();
        coords.push_back(native_ring_to_geojson(geom.polygons[0].exterior));
        for (const auto& hole : geom.polygons[0].holes) {
            coords.push_back(native_ring_to_geojson(hole));
        }
        return {{"type", "Polygon"}, {"coordinates", std::move(coords)}};
    }
    nlohmann::json multi = nlohmann::json::array();
    for (const auto& poly : geom.polygons) {
        nlohmann::json coords = nlohmann::json::array();
        coords.push_back(native_ring_to_geojson(poly.exterior));
        for (const auto& hole : poly.holes) {
            coords.push_back(native_ring_to_geojson(hole));
        }
        multi.push_back(std::move(coords));
    }
    return {{"type", "MultiPolygon"}, {"coordinates", std::move(multi)}};
}

geocoin::nft::coordinates::Geometry parse_geometry_auto(const nlohmann::json& j, double /*tolerance_m*/) {
    if (j.is_object() && j.contains("type")) {
        return geojson_to_native_simple(j);
    }
    return geocoin::nft::coordinates::geometry_from_json(j);
}

bool pack_f512_for_output(
    const geocoin::bytes& public_key,
    const geocoin::Signature& raw_sig,
    geocoin::bytes& out
) {
    if (public_key.empty() || raw_sig.empty() ||
        public_key.size() > 0xFFFFu || raw_sig.size() > 0xFFFFu) {
        return false;
    }
    const size_t total = 8u + public_key.size() + raw_sig.size();
    if (total > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
        return false;
    }
    out.resize(total);
    out[0] = 'F';
    out[1] = '5';
    out[2] = '1';
    out[3] = '2';
    out[4] = static_cast<uint8_t>((public_key.size() >> 8) & 0xFFu);
    out[5] = static_cast<uint8_t>(public_key.size() & 0xFFu);
    out[6] = static_cast<uint8_t>((raw_sig.size() >> 8) & 0xFFu);
    out[7] = static_cast<uint8_t>(raw_sig.size() & 0xFFu);
    std::memcpy(out.data() + 8u, public_key.data(), public_key.size());
    std::memcpy(out.data() + 8u + public_key.size(), raw_sig.data(), raw_sig.size());
    return true;
}

geo_status_t write_bytes(
    const uint8_t* src,
    size_t src_len,
    uint8_t* dst,
    size_t dst_len,
    size_t* written_out,
    const char* err_msg
) {
    *written_out = src_len;
    if (src_len == 0) {
        return GEO_OK;
    }
    if (dst == nullptr || dst_len < src_len) {
        return set_error(GEO_ERR_BUFFER_TOO_SMALL, err_msg);
    }
    std::memcpy(dst, src, src_len);
    return GEO_OK;
}

uint64_t required_fee_for_size_u64(size_t serialized_size) noexcept {
    const uint64_t min_fee = static_cast<uint64_t>(geocoin::consensus::params::MIN_TX_FEE);
    const uint64_t rate_per_kb = static_cast<uint64_t>(geocoin::consensus::params::FEE_RATE_PER_KB);
    const geocoin::utils::U128Parts product = geocoin::utils::mul_u64_wide(
        static_cast<uint64_t>(serialized_size),
        rate_per_kb
    );
    uint64_t size_fee = (std::numeric_limits<uint64_t>::max)();
    if (product.hi < 1000u) {
        uint64_t remainder = 0;
        size_fee = geocoin::utils::div_u128_by_u64_fast(
            product.hi,
            product.lo,
            1000u,
            &remainder
        );
        if (remainder != 0 && size_fee != (std::numeric_limits<uint64_t>::max)()) {
            ++size_fee;
        }
    }
    return std::max(min_fee, size_fee);
}

bool bounded_cstr_copy(const char* s, size_t max_len, std::string& out) {
    if (s == nullptr) {
        return false;
    }
    const size_t len = ::strnlen(s, max_len + 1);
    if (len > max_len) {
        return false;
    }
    out.assign(s, len);
    return true;
}

bool input_index_fits_size_t(uint64_t input_index) noexcept {
    if constexpr ((std::numeric_limits<uint64_t>::max)() > (std::numeric_limits<size_t>::max)()) {
        return input_index <= static_cast<uint64_t>((std::numeric_limits<size_t>::max)());
    }
    (void)input_index;
    return true;
}

geo_status_t write_address(const geocoin::Address& address, char* out, size_t out_len) {
    if (out == nullptr || out_len == 0) {
        return set_error(GEO_ERR_INVALID_ARG, "address_out is null or empty");
    }

    const std::string& s = address.str();
    if (s.size() + 1 > out_len) {
        return set_error(GEO_ERR_BUFFER_TOO_SMALL, "address_out buffer too small");
    }

    std::memcpy(out, s.c_str(), s.size() + 1);
    return GEO_OK;
}

bool load_hash32(const uint8_t* in, geocoin::Hash256& out) {
    if (in == nullptr) {
        return false;
    }
    std::memcpy(out.data(), in, 32);
    return true;
}

}  // namespace

extern "C" {

uint32_t geo_api_version(void) {
    return LIBGEO_API_VERSION;
}

const char* geo_version_string(void) {
    return kLibGeoVersionString;
}

geo_status_t geo_init(void) {
    try {
        clear_error();
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

const char* geo_strerror(geo_status_t status) {
    switch (status) {
        case GEO_OK:
            return "ok";
        case GEO_ERR_INVALID_ARG:
            return "invalid argument";
        case GEO_ERR_BUFFER_TOO_SMALL:
            return "buffer too small";
        case GEO_ERR_CRYPTO:
            return "cryptographic error";
        case GEO_ERR_INVALID_ADDRESS:
            return "invalid address";
        case GEO_ERR_INTERNAL:
            return "internal error";
        default:
            return "unknown status";
    }
}

const char* geo_last_error(void) {
    return g_last_error;
}

void geo_clear_last_error(void) {
    clear_error();
}

size_t geo_max_signature_size(void) {
    return geocoin::consensus::params::MAX_SIGNATURE_SIZE;
}

size_t geo_max_raw_tx_size(void) {
    return geocoin::consensus::params::MAX_TX_SIZE;
}

size_t geo_public_key_size(void) {
    return geocoin::consensus::params::WITNESS_PUBKEY_SIZE;
}

void geo_secure_zero(void* ptr, size_t len) {
    if (ptr != nullptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

geo_status_t geo_sha256(
    const uint8_t* data,
    size_t data_len,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (out_hash32 == nullptr || (data_len > 0 && data == nullptr)) {
            return set_error(GEO_ERR_INVALID_ARG, "data/out_hash32 is null");
        }
        const geocoin::Hash256 h = geocoin::crypto::sha256(data, data_len);
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_generate_private_key(
    uint8_t private_key_out[32]
) {
    try {
        clear_error();
        if (private_key_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key_out is null");
        }
        if (RAND_priv_bytes(private_key_out, LIBGEO_PRIVATE_KEY_LEN) != 1) {
            OPENSSL_cleanse(private_key_out, LIBGEO_PRIVATE_KEY_LEN);
            return set_error(GEO_ERR_CRYPTO, "RAND_priv_bytes failed");
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_derive_public_key_from_private_key(
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* public_key_out,
    size_t public_key_out_len,
    size_t* public_key_written
) {
    try {
        clear_error();
        if (private_key == nullptr || public_key_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null input/output pointer");
        }
        if (private_key_len != LIBGEO_PRIVATE_KEY_LEN) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }
        *public_key_written = LIBGEO_PUBLIC_KEY_LEN;
        if (public_key_out == nullptr || public_key_out_len < LIBGEO_PUBLIC_KEY_LEN) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "public_key_out buffer too small");
        }

        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        geocoin::bytes pub;
        if (!geocoin::crypto::falcon512::public_key_from_seed32(sk, pub) || pub.empty()) {
            return set_error(GEO_ERR_CRYPTO, "public_key_from_seed32 failed");
        }
        return write_bytes(
            pub.data(),
            pub.size(),
            public_key_out,
            public_key_out_len,
            public_key_written,
            "public_key_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_address_from_public_key(
    const uint8_t* public_key,
    size_t public_key_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (public_key == nullptr || address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "public_key/address_out is null");
        }
        if (public_key_len != LIBGEO_PUBLIC_KEY_LEN) {
            return set_error(GEO_ERR_INVALID_ARG, "public_key must be 897 bytes");
        }

        geocoin::bytes pub(public_key, public_key + public_key_len);
        geocoin::Address address;
        if (!geocoin::crypto::address_from_public_key(pub, address)) {
            return set_error(GEO_ERR_CRYPTO, "address_from_public_key failed");
        }
        return write_address(address, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_verify_address(const char* address, int* is_valid) {
    try {
        clear_error();
        if (address == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "address/is_valid is null");
        }

        std::string addr_str;
        if (!bounded_cstr_copy(address, LIBGEO_ADDRESS_MAX_LEN, addr_str) || addr_str.empty()) {
            *is_valid = 0;
            return GEO_OK;
        }

        const geocoin::Address addr(addr_str);
        *is_valid = geocoin::crypto::verify_address(addr) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_derive_address_from_private_key(
    const uint8_t* private_key,
    size_t private_key_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (private_key == nullptr || private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }

        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        geocoin::Address address;
        if (!geocoin::crypto::derive_identity_address_from_private_key(sk, address)) {
            return set_error(GEO_ERR_CRYPTO, "derive_identity_address_from_private_key failed");
        }

        return write_address(address, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_sign_digest32_recoverable(
    const uint8_t msg32[32],
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (msg32 == nullptr || private_key == nullptr || signature_out == nullptr || signature_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null input/output pointer");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_recoverable_message(msg_hash, sk);

        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "sign_recoverable_message failed");
        }
        if (sig.size() > signature_out_len) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "signature_out buffer too small");
        }

        std::memcpy(signature_out, sig.data(), sig.size());
        *signature_written = sig.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_verify_signed_message(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (msg32 == nullptr || signature == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32/signature/is_valid is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::Signature sig(signature, signature + signature_len);
        *is_valid = geocoin::crypto::verify_signed_message(msg_hash, sig) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_recover_signer_address(
    const uint8_t msg32[32],
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (msg32 == nullptr || signature == nullptr || address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32/signature/address_out is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }

        geocoin::Hash256 msg_hash;
        if (!load_hash32(msg32, msg_hash)) {
            return set_error(GEO_ERR_INVALID_ARG, "msg32 is null");
        }

        geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address signer;
        if (!geocoin::crypto::recover_signer_address_from_signed_message(msg_hash, sig, signer)) {
            return set_error(GEO_ERR_CRYPTO, "recover_signer_address_from_signed_message failed");
        }

        return write_address(signer, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_multisig_create(
    uint8_t m,
    uint8_t n,
    const char* const* participant_addresses,
    char* multisig_address_out,
    size_t multisig_address_out_len
) {
    try {
        clear_error();
        if (participant_addresses == nullptr || multisig_address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "participant_addresses/multisig_address_out is null");
        }
        if (m < 1 || n < m || n > 15) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid multisig threshold (require 1 <= m <= n <= 15)");
        }

        std::vector<geocoin::Address> participants;
        std::set<std::string> seen_participants;
        participants.reserve(n);
        for (uint8_t i = 0; i < n; ++i) {
            const char* p = participant_addresses[i];
            if (p == nullptr) {
                return set_error(GEO_ERR_INVALID_ARG, "participant address is null");
            }
            std::string p_str;
            if (!bounded_cstr_copy(p, LIBGEO_ADDRESS_MAX_LEN, p_str)) {
                return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
            }
            geocoin::Address addr(p_str);
            if (!geocoin::crypto::verify_address(addr) ||
                geocoin::wallet::is_multisig_address(addr.str())) {
                return set_error(GEO_ERR_INVALID_ADDRESS, "participant address is invalid");
            }
            if (!seen_participants.insert(addr.str()).second) {
                return set_error(GEO_ERR_INVALID_ARG, "duplicate participant address");
            }
            participants.push_back(addr);
        }

        geocoin::wallet::MultisigAddress ms = geocoin::wallet::create_multisig_address(m, n, participants);
        geocoin::Address ms_addr(ms.address);
        return write_address(ms_addr, multisig_address_out, multisig_address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_multisig_verify(
    const char* multisig_address,
    int* is_valid
) {
    try {
        clear_error();
        if (multisig_address == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "multisig_address/is_valid is null");
        }

        std::string ms;
        if (!bounded_cstr_copy(multisig_address, LIBGEO_ADDRESS_MAX_LEN, ms) || ms.empty()) {
            *is_valid = 0;
            return GEO_OK;
        }

        const geocoin::Address addr(ms);
        *is_valid = (geocoin::wallet::is_multisig_address(ms) && geocoin::crypto::verify_address(addr)) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_tx_hash32[32]
) {
    try {
        clear_error();
        if (raw_tx == nullptr || out_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/out_tx_hash32 is null");
        }
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }

        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        const geocoin::Hash256 h = geocoin::core::Transaction::canonical_hash_from_serialized(raw);
        std::memcpy(out_tx_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::bad_alloc& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_signing_hash_from_raw(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (raw_tx == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/out_hash32 is null");
        }
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }

        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        const geocoin::core::Transaction tx =
            geocoin::core::Transaction::deserialize_canonical(raw);
        const geocoin::Hash256 h = tx.get_input_signature_message_hash();
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::bad_alloc& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_sign_input(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || private_key == nullptr || signature_out == nullptr || signature_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null input/output pointer");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_transaction_input(
            tx_hash,
            static_cast<size_t>(input_index),
            sk
        );

        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "sign_transaction_input failed");
        }
        if (sig.size() > signature_out_len) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "signature_out buffer too small");
        }

        std::memcpy(signature_out, sig.data(), sig.size());
        *signature_written = sig.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify_input_signature(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || signature == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_hash32/signature/is_valid is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::Signature sig(signature, signature + signature_len);

        *is_valid = geocoin::crypto::verify_transaction_input(
            tx_hash,
            static_cast<size_t>(input_index),
            sig
        ) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_recover_input_signer_address(
    const uint8_t tx_hash32[32],
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (tx_hash32 == nullptr || signature == nullptr || address_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_hash32/signature/address_out is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (!input_index_fits_size_t(input_index)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index exceeds platform size_t range");
        }

        geocoin::Hash256 tx_hash{};
        std::memcpy(tx_hash.data(), tx_hash32, tx_hash.size());
        geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address signer;
        if (!geocoin::crypto::recover_signer_address_from_transaction_input(
                tx_hash,
                static_cast<size_t>(input_index),
                sig,
                signer)) {
            return set_error(GEO_ERR_CRYPTO, "recover_signer_address_from_transaction_input failed");
        }

        return write_address(signer, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_estimate_min_fee_for_size(
    size_t serialized_size,
    int64_t* fee_out
) {
    try {
        clear_error();
        if (fee_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "fee_out is null");
        }
        const uint64_t fee = required_fee_for_size_u64(serialized_size);
        if (fee > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) {
            return set_error(GEO_ERR_INVALID_ARG, "estimated fee overflows int64_t");
        }
        *fee_out = static_cast<int64_t>(fee);
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_estimate_min_fee(
    const geo_tx_t* tx,
    int64_t* fee_out
) {
    try {
        clear_error();
        if (tx == nullptr || fee_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/fee_out is null");
        }
        size_t estimated_size = tx->tx.serialize().size();
        if (geocoin::core::transaction_requires_input_witness(tx->tx.type)) {
            for (size_t i = 0; i < tx->tx.inputs.size(); ++i) {
                const bool has_witness = i < tx->tx.witnesses.size() &&
                    !tx->tx.witnesses[i].public_key.empty() &&
                    !tx->tx.witnesses[i].signature.empty();
                if (!has_witness) {
                    if (estimated_size > (std::numeric_limits<size_t>::max)() -
                        geocoin::consensus::params::TX_INPUT_SIZE) {
                        return set_error(GEO_ERR_INVALID_ARG, "estimated transaction size overflow");
                    }
                    estimated_size += geocoin::consensus::params::TX_INPUT_SIZE;
                }
            }
        }
        const uint64_t fee = required_fee_for_size_u64(estimated_size);
        if (fee > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) {
            return set_error(GEO_ERR_INVALID_ARG, "estimated fee overflows int64_t");
        }
        *fee_out = static_cast<int64_t>(fee);
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_new(geo_tx_t** tx_out) {
    try {
        clear_error();
        if (tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx_out is null");
        }
        *tx_out = nullptr;
        *tx_out = new geo_tx_t();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

void geo_tx_free(geo_tx_t* tx) {
    delete tx;
}

geo_status_t geo_tx_deserialize(
    const uint8_t* raw_tx,
    size_t raw_tx_len,
    geo_tx_t** tx_out
) {
    try {
        clear_error();
        if (raw_tx == nullptr || tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx/tx_out is null");
        }
        *tx_out = nullptr;
        if (raw_tx_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "raw_tx exceeds maximum allowed transaction size");
        }
        geocoin::bytes raw(raw_tx, raw_tx + raw_tx_len);
        auto out = std::make_unique<geo_tx_t>();
        out->tx = geocoin::core::Transaction::deserialize_canonical(raw);
        *tx_out = out.release();
        return GEO_OK;
    } catch (const std::bad_alloc& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_serialize(
    const geo_tx_t* tx,
    uint8_t* out_raw_tx,
    size_t out_raw_tx_len,
    size_t* out_written
) {
    try {
        clear_error();
        if (tx == nullptr || out_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_written is null");
        }

        geocoin::bytes raw = tx->tx.serialize();
        *out_written = raw.size();

        if (out_raw_tx == nullptr || out_raw_tx_len < raw.size()) {
            return set_error(GEO_ERR_BUFFER_TOO_SMALL, "out_raw_tx buffer too small");
        }

        std::memcpy(out_raw_tx, raw.data(), raw.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_serialized_size(
    const geo_tx_t* tx,
    size_t* size_out
) {
    try {
        clear_error();
        if (tx == nullptr || size_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/size_out is null");
        }
        *size_out = tx->tx.serialize().size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_set_header(
    geo_tx_t* tx,
    uint32_t version,
    uint8_t type,
    uint64_t timestamp,
    uint32_t lock_time
) {
    try {
        clear_error();
        if (tx == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is null");
        }
        const auto tx_type = static_cast<geocoin::core::TransactionType>(type);
        if (!geocoin::core::is_known_transaction_type(tx_type)) {
            return set_error(GEO_ERR_INVALID_ARG, "unknown transaction type");
        }
        tx->tx.version = version;
        tx->tx.type = tx_type;
        tx->tx.timestamp = timestamp;
        tx->tx.lock_time = lock_time;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_header(
    const geo_tx_t* tx,
    uint32_t* version_out,
    uint8_t* type_out,
    uint64_t* timestamp_out,
    uint32_t* lock_time_out
) {
    try {
        clear_error();
        if (tx == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is null");
        }
        if (version_out != nullptr) *version_out = tx->tx.version;
        if (type_out != nullptr) *type_out = static_cast<uint8_t>(tx->tx.type);
        if (timestamp_out != nullptr) *timestamp_out = tx->tx.timestamp;
        if (lock_time_out != nullptr) *lock_time_out = tx->tx.lock_time;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_add_input(
    geo_tx_t* tx,
    const uint8_t prev_tx_hash32[32],
    uint32_t vout,
    uint32_t sequence
) {
    try {
        clear_error();
        if (tx == nullptr || prev_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/prev_tx_hash32 is null");
        }
        if (tx->tx.inputs.size() >= geocoin::consensus::params::MAX_TX_INPUTS) {
            return set_error(GEO_ERR_INVALID_ARG, "transaction input limit exceeded");
        }
        geocoin::core::TxInput in;
        std::memcpy(in.prev_tx_hash.data(), prev_tx_hash32, in.prev_tx_hash.size());
        in.vout = vout;
        in.sequence = sequence;
        tx->tx.inputs.push_back(std::move(in));
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_add_output(
    geo_tx_t* tx,
    int64_t value,
    const char* address
) {
    try {
        clear_error();
        if (tx == nullptr || address == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/address is null");
        }
        if (value < 0 || value > kMaxCoinSupplyAngles) {
            return set_error(GEO_ERR_INVALID_ARG, "output value out of range");
        }
        if (tx->tx.outputs.size() >= geocoin::consensus::params::MAX_TX_OUTPUTS) {
            return set_error(GEO_ERR_INVALID_ARG, "transaction output limit exceeded");
        }
        std::string addr_str;
        if (!bounded_cstr_copy(address, LIBGEO_ADDRESS_MAX_LEN, addr_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
        }
        geocoin::Address out_addr(addr_str);
        if (!geocoin::crypto::verify_address(out_addr)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "invalid output address");
        }
        geocoin::core::TxOutput out;
        out.value = static_cast<geocoin::Amount>(value);
        out.address = out_addr;
        tx->tx.outputs.push_back(std::move(out));
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_input_count(
    const geo_tx_t* tx,
    size_t* count_out
) {
    try {
        clear_error();
        if (tx == nullptr || count_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/count_out is null");
        }
        *count_out = tx->tx.inputs.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_input(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t prev_tx_hash32_out[32],
    uint32_t* vout_out,
    uint32_t* sequence_out
) {
    try {
        clear_error();
        if (tx == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const auto& in = tx->tx.inputs[input_index];
        if (prev_tx_hash32_out != nullptr) {
            std::memcpy(prev_tx_hash32_out, in.prev_tx_hash.data(), in.prev_tx_hash.size());
        }
        if (vout_out != nullptr) *vout_out = in.vout;
        if (sequence_out != nullptr) *sequence_out = in.sequence;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_input_signature(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (tx == nullptr || signature_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/signature_written is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        if (tx->tx.type == geocoin::core::TransactionType::ANGLE_COMMITMENT) {
            const auto& sig = tx->tx.inputs[input_index].signature;
            return write_bytes(
                sig.data(),
                sig.size(),
                signature_out,
                signature_out_len,
                signature_written,
                "signature_out buffer too small"
            );
        }
        if (input_index >= tx->tx.witnesses.size() ||
            tx->tx.witnesses[input_index].public_key.empty() ||
            tx->tx.witnesses[input_index].signature.empty()) {
            *signature_written = 0;
            return GEO_OK;
        }
        geocoin::bytes packed;
        if (!pack_f512_for_output(
                tx->tx.witnesses[input_index].public_key,
                tx->tx.witnesses[input_index].signature,
                packed)) {
            return set_error(GEO_ERR_CRYPTO, "failed to pack F512 witness signature");
        }
        return write_bytes(
            packed.data(),
            packed.size(),
            signature_out,
            signature_out_len,
            signature_written,
            "signature_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_input_pubkey(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t* public_key_out,
    size_t public_key_out_len,
    size_t* public_key_written
) {
    try {
        clear_error();
        if (tx == nullptr || public_key_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/public_key_written is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        if (input_index >= tx->tx.witnesses.size()) {
            *public_key_written = 0;
            return GEO_OK;
        }
        const auto& pub = tx->tx.witnesses[input_index].public_key;
        return write_bytes(
            pub.data(),
            pub.size(),
            public_key_out,
            public_key_out_len,
            public_key_written,
            "public_key_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_input_signature_hash(
    const geo_tx_t* tx,
    size_t input_index,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (tx == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_hash32 is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const auto& h = tx->tx.inputs[input_index].signature_hash;
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_output_count(
    const geo_tx_t* tx,
    size_t* count_out
) {
    try {
        clear_error();
        if (tx == nullptr || count_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/count_out is null");
        }
        *count_out = tx->tx.outputs.size();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_get_output(
    const geo_tx_t* tx,
    size_t output_index,
    int64_t* value_out,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (tx == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is null");
        }
        if (output_index >= tx->tx.outputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "output_index out of range");
        }
        const auto& out = tx->tx.outputs[output_index];
        if (value_out != nullptr) *value_out = static_cast<int64_t>(out.value);
        if (address_out != nullptr) {
            return write_address(out.address, address_out, address_out_len);
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_set_input_signature(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* signature,
    size_t signature_len
) {
    try {
        clear_error();
        if (tx == nullptr || signature == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/signature is null");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature exceeds maximum allowed size");
        }
        if (tx->tx.type == geocoin::core::TransactionType::ANGLE_COMMITMENT) {
            if (input_index >= tx->tx.inputs.size()) {
                return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
            }
            const size_t idx = static_cast<size_t>(input_index);
            tx->tx.inputs[idx].signature.assign(signature, signature + signature_len);
            tx->tx.inputs[idx].signature_hash = geocoin::Hash256{};
            return GEO_OK;
        }
        if (tx->tx.is_coinbase()) {
            return set_error(GEO_ERR_INVALID_ARG, "cannot sign coinbase transaction");
        }
        if (!geocoin::core::transaction_requires_input_witness(tx->tx.type)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "transaction type does not support witness input signing"
            );
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const size_t idx = static_cast<size_t>(input_index);

        geocoin::Signature packed(signature, signature + signature_len);
        geocoin::bytes pub;
        geocoin::Signature raw_sig;
        if (!geocoin::crypto::unpack_falcon_signature(packed, pub, raw_sig)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "signature must be a valid F512-packed Falcon-512 signature"
            );
        }
        if (pub.size() != geocoin::consensus::params::WITNESS_PUBKEY_SIZE || raw_sig.empty()) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "unpacked signature has invalid public key size or empty signature"
            );
        }
        if (!geocoin::crypto::falcon512::is_canonical_signature_encoding(raw_sig)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "signature must use canonical Falcon-512 encoding"
            );
        }

        const geocoin::Hash256 pub_hash = geocoin::crypto::sha256(pub);
        const geocoin::Hash256 sig_hash = geocoin::crypto::sha256(raw_sig);
        if (tx->tx.witnesses.size() != tx->tx.inputs.size()) {
            tx->tx.witnesses.resize(tx->tx.inputs.size());
        }
        auto& witness = tx->tx.witnesses[idx];
        witness.public_key = std::move(pub);
        witness.public_key_hash = pub_hash;
        witness.signature = std::move(raw_sig);
        tx->tx.inputs[idx].signature.clear();
        tx->tx.inputs[idx].signature_hash = sig_hash;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_sign_input_inplace(
    geo_tx_t* tx,
    uint64_t input_index,
    const uint8_t* private_key,
    size_t private_key_len
) {
    try {
        clear_error();
        if (tx == nullptr || private_key == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/private_key is null");
        }
        if (private_key_len != 32) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key must be 32 bytes");
        }
        if (tx->tx.is_coinbase()) {
            return set_error(GEO_ERR_INVALID_ARG, "cannot sign coinbase transaction");
        }
        if (!geocoin::core::transaction_requires_input_witness(tx->tx.type)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "transaction type does not support witness input signing"
            );
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        const size_t idx = static_cast<size_t>(input_index);
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_cleanser(sk);
        if (!tx->tx.try_sign_input(idx, sk)) {
            return set_error(GEO_ERR_CRYPTO, "sign_input failed");
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_hash(
    const geo_tx_t* tx,
    uint8_t out_tx_hash32[32]
) {
    try {
        clear_error();
        if (tx == nullptr || out_tx_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_tx_hash32 is null");
        }
        const geocoin::Hash256 h = tx->tx.get_hash();
        std::memcpy(out_tx_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_signing_hash(
    const geo_tx_t* tx,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (tx == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/out_hash32 is null");
        }
        const geocoin::Hash256 h = tx->tx.get_input_signature_message_hash();
        std::memcpy(out_hash32, h.data(), h.size());
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify(
    const geo_tx_t* tx,
    int* is_valid
) {
    try {
        clear_error();
        if (tx == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/is_valid is null");
        }
        *is_valid = tx->tx.verify() ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_tx_verify_input(
    const geo_tx_t* tx,
    uint64_t input_index,
    int* is_valid
) {
    try {
        clear_error();
        if (tx == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/is_valid is null");
        }
        if (input_index >= tx->tx.inputs.size()) {
            return set_error(GEO_ERR_INVALID_ARG, "input_index out of range");
        }
        *is_valid = tx->tx.verify_input(static_cast<size_t>(input_index)) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

/* === Streaming SHA-256 (LIBGEO_1.2) === */

geo_status_t geo_sha256_new(geo_sha256_ctx_t** ctx_out) {
    try {
        clear_error();
        if (ctx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "ctx_out is null");
        }
        *ctx_out = nullptr;
        auto ctx = std::make_unique<geo_sha256_ctx_t>();
        if (ctx->md == nullptr || EVP_DigestInit_ex(ctx->md, EVP_sha256(), nullptr) != 1) {
            return set_error(GEO_ERR_CRYPTO, "failed to initialize SHA-256 context");
        }
        *ctx_out = ctx.release();
        return GEO_OK;
    } catch (const std::bad_alloc&) {
        return set_error(GEO_ERR_INTERNAL, "out of memory");
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_sha256_update(
    geo_sha256_ctx_t* ctx,
    const uint8_t* data,
    size_t data_len
) {
    try {
        clear_error();
        if (ctx == nullptr || ctx->md == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "ctx is null");
        }
        if (data_len == 0) {
            return GEO_OK;
        }
        if (data == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "data is null");
        }
        if (EVP_DigestUpdate(ctx->md, data, data_len) != 1) {
            return set_error(GEO_ERR_CRYPTO, "SHA-256 update failed");
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_sha256_final(
    geo_sha256_ctx_t* ctx,
    uint8_t out_hash32[32]
) {
    try {
        clear_error();
        if (ctx == nullptr || ctx->md == nullptr || out_hash32 == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "ctx/out_hash32 is null");
        }
        unsigned int written = 0;
        if (EVP_DigestFinal_ex(ctx->md, out_hash32, &written) != 1 || written != 32u) {
            return set_error(GEO_ERR_CRYPTO, "SHA-256 finalize failed");
        }
        if (EVP_DigestInit_ex(ctx->md, EVP_sha256(), nullptr) != 1) {
            return set_error(GEO_ERR_CRYPTO, "failed to reset SHA-256 context");
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

void geo_sha256_free(geo_sha256_ctx_t* ctx) {
    delete ctx;
}

/* === Prefixed message signing (LIBGEO_1.2) === */

geo_status_t geo_sign_message(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (signature_written == nullptr || private_key == nullptr ||
            (message_len > 0 && message == nullptr)) {
            return set_error(GEO_ERR_INVALID_ARG, "null pointer argument");
        }
        if (message_len > LIBGEO_MAX_SIGNED_MESSAGE_LEN) {
            return set_error(GEO_ERR_INVALID_ARG, "message exceeds LIBGEO_MAX_SIGNED_MESSAGE_LEN");
        }
        if (private_key_len != 32u) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key_len must be 32");
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = hash_prefixed_message(message, message_len);
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_wipe(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_recoverable_message(digest, sk);
        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "failed to sign message");
        }
        return write_bytes(
            sig.data(), sig.size(), signature_out, signature_out_len,
            signature_written, "signature_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_verify_message(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (is_valid == nullptr || signature == nullptr || signature_len == 0 ||
            (message_len > 0 && message == nullptr)) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid argument");
        }
        if (message_len > LIBGEO_MAX_SIGNED_MESSAGE_LEN) {
            return set_error(GEO_ERR_INVALID_ARG, "message exceeds LIBGEO_MAX_SIGNED_MESSAGE_LEN");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            *is_valid = 0;
            return GEO_OK;
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = hash_prefixed_message(message, message_len);
        const geocoin::Signature sig(signature, signature + signature_len);
        *is_valid = geocoin::crypto::verify_signed_message(digest, sig, /*require_canonical=*/true) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_recover_message_signer(
    const uint8_t* message,
    size_t message_len,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (signature == nullptr || signature_len == 0 || address_out == nullptr ||
            address_out_len == 0 || (message_len > 0 && message == nullptr)) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid argument");
        }
        if (message_len > LIBGEO_MAX_SIGNED_MESSAGE_LEN) {
            return set_error(GEO_ERR_INVALID_ARG, "message exceeds LIBGEO_MAX_SIGNED_MESSAGE_LEN");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_CRYPTO, "signature exceeds maximum size");
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = hash_prefixed_message(message, message_len);
        const geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address recovered;
        if (!geocoin::crypto::recover_signer_address_from_signed_message(
                digest, sig, recovered, /*require_canonical=*/true)) {
            return set_error(GEO_ERR_CRYPTO, "failed to recover signer from message signature");
        }
        return write_address(recovered, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

/* === Raw NFT payload signing (LIBGEO_1.2) === */

geo_status_t geo_sign_nft_payload(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* signature_out,
    size_t signature_out_len,
    size_t* signature_written
) {
    try {
        clear_error();
        if (signature_written == nullptr || private_key == nullptr ||
            (payload_len > 0 && payload == nullptr)) {
            return set_error(GEO_ERR_INVALID_ARG, "null pointer argument");
        }
        if (payload_len == 0) {
            return set_error(GEO_ERR_INVALID_ARG, "payload must be non-empty");
        }
        if (payload_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "payload exceeds MAX_TX_SIZE");
        }
        if (private_key_len != 32u) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key_len must be 32");
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = geocoin::crypto::sha256(payload, payload_len);
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_wipe(sk);
        const geocoin::Signature sig = geocoin::crypto::sign_recoverable_message(digest, sk);
        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "failed to sign NFT payload");
        }
        return write_bytes(
            sig.data(), sig.size(), signature_out, signature_out_len,
            signature_written, "signature_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_verify_nft_payload_signature(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* signature,
    size_t signature_len,
    int* is_valid
) {
    try {
        clear_error();
        if (is_valid == nullptr || payload == nullptr || payload_len == 0 ||
            signature == nullptr || signature_len == 0) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid argument");
        }
        if (payload_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "payload exceeds MAX_TX_SIZE");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            *is_valid = 0;
            return GEO_OK;
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = geocoin::crypto::sha256(payload, payload_len);
        const geocoin::Signature sig(signature, signature + signature_len);
        *is_valid = geocoin::crypto::verify_signed_message(digest, sig, /*require_canonical=*/true) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_recover_nft_payload_signer(
    const uint8_t* payload,
    size_t payload_len,
    const uint8_t* signature,
    size_t signature_len,
    char* address_out,
    size_t address_out_len
) {
    try {
        clear_error();
        if (payload == nullptr || payload_len == 0 || signature == nullptr || signature_len == 0 ||
            address_out == nullptr || address_out_len == 0) {
            return set_error(GEO_ERR_INVALID_ARG, "invalid argument");
        }
        if (payload_len > geocoin::consensus::params::MAX_TX_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "payload exceeds MAX_TX_SIZE");
        }
        if (signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_CRYPTO, "signature exceeds maximum size");
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = geocoin::crypto::sha256(payload, payload_len);
        const geocoin::Signature sig(signature, signature + signature_len);
        geocoin::Address recovered;
        if (!geocoin::crypto::recover_signer_address_from_signed_message(
                digest, sig, recovered, /*require_canonical=*/true)) {
            return set_error(GEO_ERR_CRYPTO, "failed to recover signer from NFT payload signature");
        }
        return write_address(recovered, address_out, address_out_len);
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

/* === Non-custodial NFT transaction helpers (LIBGEO_1.2) === */

geo_status_t geo_nft_tx_new_transfer(
    const uint8_t nft_id32[32],
    const char* from_address,
    const char* to_address,
    int64_t fee_angles,
    uint64_t timestamp,
    geo_tx_t** tx_out
) {
    try {
        clear_error();
        if (nft_id32 == nullptr || from_address == nullptr || to_address == nullptr || tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null pointer argument");
        }
        *tx_out = nullptr;
        if (fee_angles < 0 || fee_angles > kMaxCoinSupplyAngles) {
            return set_error(GEO_ERR_INVALID_ARG, "fee_angles out of range");
        }
        std::string from_str;
        std::string to_str;
        if (!bounded_cstr_copy(from_address, LIBGEO_ADDRESS_MAX_LEN, from_str) ||
            !bounded_cstr_copy(to_address, LIBGEO_ADDRESS_MAX_LEN, to_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
        }
        if (!geocoin::crypto::verify_address(from_str) || !geocoin::crypto::verify_address(to_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "from or to address is invalid");
        }
        if (from_str == to_str) {
            return set_error(GEO_ERR_INVALID_ARG, "from and to addresses must differ");
        }
        auto obj = std::make_unique<geo_tx_t>();
        obj->tx.version = 2;
        obj->tx.type = geocoin::core::TransactionType::NFT_TRANSFER;
        obj->tx.timestamp = timestamp;
        geocoin::nft::NFTTransferTransaction transfer;
        load_hash32(nft_id32, transfer.nft_id);
        transfer.from = geocoin::Address(from_str);
        transfer.to = geocoin::Address(to_str);
        transfer.fee = static_cast<geocoin::Amount>(fee_angles);
        obj->tx.nft_transfer = std::move(transfer);
        *tx_out = obj.release();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_new_burn(
    const uint8_t nft_id32[32],
    const char* owner_address,
    int64_t fee_angles,
    uint64_t timestamp,
    geo_tx_t** tx_out
) {
    try {
        clear_error();
        if (nft_id32 == nullptr || owner_address == nullptr || tx_out == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "null pointer argument");
        }
        *tx_out = nullptr;
        if (fee_angles < 0 || fee_angles > kMaxCoinSupplyAngles) {
            return set_error(GEO_ERR_INVALID_ARG, "fee_angles out of range");
        }
        std::string owner_str;
        if (!bounded_cstr_copy(owner_address, LIBGEO_ADDRESS_MAX_LEN, owner_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "address exceeds maximum length");
        }
        if (!geocoin::crypto::verify_address(owner_str)) {
            return set_error(GEO_ERR_INVALID_ADDRESS, "owner address is invalid");
        }
        auto obj = std::make_unique<geo_tx_t>();
        obj->tx.version = 2;
        obj->tx.type = geocoin::core::TransactionType::NFT_BURN;
        obj->tx.timestamp = timestamp;
        geocoin::nft::NFTBurnTransaction burn;
        load_hash32(nft_id32, burn.nft_id);
        burn.owner = geocoin::Address(owner_str);
        burn.fee = static_cast<geocoin::Amount>(fee_angles);
        obj->tx.nft_burn = std::move(burn);
        *tx_out = obj.release();
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_get_payload_to_sign(
    const geo_tx_t* tx,
    uint8_t* payload_out,
    size_t payload_out_len,
    size_t* payload_written
) {
    try {
        clear_error();
        if (tx == nullptr || payload_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/payload_written is null");
        }
        geocoin::bytes payload;
        geocoin::Address signer;
        if (!extract_nft_signing_payload(tx->tx, payload, signer)) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is not an NFT create/transfer/burn transaction");
        }
        return write_bytes(
            payload.data(), payload.size(), payload_out, payload_out_len,
            payload_written, "payload_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_set_signature(
    geo_tx_t* tx,
    const uint8_t* signature,
    size_t signature_len
) {
    try {
        clear_error();
        if (tx == nullptr || signature == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/signature is null");
        }
        if (signature_len < 10u || signature_len > geocoin::consensus::params::MAX_SIGNATURE_SIZE) {
            return set_error(GEO_ERR_INVALID_ARG, "signature_len out of valid F512 bounds");
        }
        geocoin::Signature sig(signature, signature + signature_len);
        geocoin::bytes pub;
        geocoin::Signature raw_sig;
        if (!geocoin::crypto::unpack_falcon_signature(sig, pub, raw_sig)) {
            return set_error(GEO_ERR_INVALID_ARG, "malformed F512 signature payload");
        }
        if (pub.size() != geocoin::consensus::params::WITNESS_PUBKEY_SIZE || raw_sig.empty()) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "unpacked signature has invalid public key size or empty signature"
            );
        }
        if (!geocoin::crypto::falcon512::is_canonical_signature_encoding(raw_sig)) {
            return set_error(
                GEO_ERR_INVALID_ARG,
                "signature must use canonical Falcon-512 encoding"
            );
        }
        if (tx->tx.type == geocoin::core::TransactionType::NFT_CREATE && tx->tx.nft_create.has_value()) {
            tx->tx.nft_create->signature = std::move(sig);
            return GEO_OK;
        }
        if (tx->tx.type == geocoin::core::TransactionType::NFT_TRANSFER && tx->tx.nft_transfer.has_value()) {
            tx->tx.nft_transfer->signature = std::move(sig);
            return GEO_OK;
        }
        if (tx->tx.type == geocoin::core::TransactionType::NFT_BURN && tx->tx.nft_burn.has_value()) {
            tx->tx.nft_burn->signature = std::move(sig);
            return GEO_OK;
        }
        return set_error(GEO_ERR_INVALID_ARG, "tx is not an NFT create/transfer/burn transaction");
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_sign_inplace(
    geo_tx_t* tx,
    const uint8_t* private_key,
    size_t private_key_len
) {
    try {
        clear_error();
        if (tx == nullptr || private_key == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/private_key is null");
        }
        if (private_key_len != 32u) {
            return set_error(GEO_ERR_INVALID_ARG, "private_key_len must be 32");
        }
        geocoin::bytes payload;
        geocoin::Address expected_signer;
        if (!extract_nft_signing_payload(tx->tx, payload, expected_signer)) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is not an NFT create/transfer/burn transaction");
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        geocoin::bytes sk(private_key, private_key + private_key_len);
        geocoin::utils::ScopedContainerCleanser<geocoin::bytes> sk_wipe(sk);

        // Expand Falcon-512 keypair once for both address verification and signing (2x faster).
        geocoin::crypto::falcon512::ExpandedKeyPair expanded;
        if (!geocoin::crypto::falcon512::expand_keypair_from_seed32(sk, expanded)) {
            return set_error(GEO_ERR_CRYPTO, "failed to expand private key");
        }

        geocoin::Address derived;
        if (!geocoin::crypto::address_from_public_key(expanded.public_key, derived)) {
            return set_error(GEO_ERR_CRYPTO, "failed to derive address from private key");
        }
        if (derived.str() != expected_signer.str()) {
            return set_error(GEO_ERR_INVALID_ARG, "private key address does not match NFT tx signer");
        }

        const geocoin::Hash256 digest = geocoin::crypto::sha256(payload);
        geocoin::Signature sig = geocoin::crypto::sign_recoverable_message(digest, expanded);
        if (sig.empty()) {
            return set_error(GEO_ERR_CRYPTO, "failed to sign NFT transaction payload");
        }
        if (tx->tx.type == geocoin::core::TransactionType::NFT_CREATE) {
            tx->tx.nft_create->signature = std::move(sig);
        } else if (tx->tx.type == geocoin::core::TransactionType::NFT_TRANSFER) {
            tx->tx.nft_transfer->signature = std::move(sig);
        } else {
            tx->tx.nft_burn->signature = std::move(sig);
        }
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_verify_signature(
    const geo_tx_t* tx,
    int* is_valid
) {
    try {
        clear_error();
        if (tx == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/is_valid is null");
        }
        *is_valid = 0;
        geocoin::bytes payload;
        geocoin::Address expected_signer;
        geocoin::Signature sig;
        if (!extract_nft_signing_payload(tx->tx, payload, expected_signer, &sig)) {
            return set_error(GEO_ERR_INVALID_ARG, "tx is not an NFT create/transfer/burn transaction");
        }
        if (sig.empty() || expected_signer.str().empty()) {
            return GEO_OK;
        }
        geocoin::crypto::detail::ensure_oqs_runtime_initialized();
        const geocoin::Hash256 digest = geocoin::crypto::sha256(payload);
        geocoin::Address recovered;
        if (!geocoin::crypto::recover_signer_address_from_signed_message(
                digest, sig, recovered, /*require_canonical=*/true)) {
            return GEO_OK;
        }
        *is_valid = (recovered.str() == expected_signer.str()) ? 1 : 0;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_nft_tx_inspect_json(
    const geo_tx_t* tx,
    char* json_out,
    size_t json_out_len,
    size_t* json_written
) {
    try {
        clear_error();
        if (tx == nullptr || json_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "tx/json_written is null");
        }
        nlohmann::json out;
        out["version"] = tx->tx.version;
        out["timestamp"] = tx->tx.timestamp;
        if (tx->tx.type == geocoin::core::TransactionType::NFT_CREATE && tx->tx.nft_create.has_value()) {
            const auto& c = *tx->tx.nft_create;
            out["type"] = "nft_create";
            out["nft_id"] = bytes_to_lower_hex(c.nft_id.data(), c.nft_id.size());
            out["creator_address"] = c.creator_address.str();
            out["royalty_percent"] = c.royalty_percent;
            out["has_signature"] = !c.signature.empty();
            out["has_pol_data"] = c.pol_data.has_value();
            out["metadata"] = {
                {"name", c.metadata.name},
                {"description", c.metadata.description},
                {"image_uri", c.metadata.image_uri},
                {"content_hash", c.metadata.content_hash},
                {"location_name", c.metadata.location_name},
                {"created_at", c.metadata.created_at},
                {"geometry", geocoin::nft::coordinates::geometry_to_json(c.metadata.geometry)}
            };
        } else if (tx->tx.type == geocoin::core::TransactionType::NFT_TRANSFER && tx->tx.nft_transfer.has_value()) {
            const auto& tr = *tx->tx.nft_transfer;
            out["type"] = "nft_transfer";
            out["nft_id"] = bytes_to_lower_hex(tr.nft_id.data(), tr.nft_id.size());
            out["from"] = tr.from.str();
            out["to"] = tr.to.str();
            out["fee"] = static_cast<int64_t>(tr.fee);
            out["has_signature"] = !tr.signature.empty();
        } else if (tx->tx.type == geocoin::core::TransactionType::NFT_BURN && tx->tx.nft_burn.has_value()) {
            const auto& b = *tx->tx.nft_burn;
            out["type"] = "nft_burn";
            out["nft_id"] = bytes_to_lower_hex(b.nft_id.data(), b.nft_id.size());
            out["owner"] = b.owner.str();
            out["fee"] = static_cast<int64_t>(b.fee);
            out["has_signature"] = !b.signature.empty();
        } else {
            return set_error(GEO_ERR_INVALID_ARG, "tx is not an NFT create/transfer/burn transaction");
        }
        return write_cstr_with_size(
            out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
            json_out,
            json_out_len,
            json_written,
            "json_out buffer too small"
        );
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

/* === Offline WGS84 geometry validation, measurement & conversion (LIBGEO_1.2) === */

geo_status_t geo_geometry_analyze_json(
    const char* geometry_json,
    int* is_valid,
    double* area_sqm_out,
    double* perimeter_m_out,
    char* error_json_out,
    size_t error_json_out_len
) {
    try {
        clear_error();
        if (geometry_json == nullptr || is_valid == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "geometry_json/is_valid is null");
        }
        *is_valid = 0;
        if (area_sqm_out != nullptr) *area_sqm_out = 0.0;
        if (perimeter_m_out != nullptr) *perimeter_m_out = 0.0;
        if (error_json_out != nullptr && error_json_out_len > 0) error_json_out[0] = '\0';

        std::string raw;
        if (!bounded_cstr_copy(geometry_json, kMaxGeometryJsonBytes, raw)) {
            return set_error(GEO_ERR_INVALID_ARG, "geometry_json exceeds maximum length");
        }

        auto write_issue = [&](const nlohmann::json& issue_json) {
            if (error_json_out != nullptr && error_json_out_len > 0) {
                const std::string dumped = issue_json.dump(
                    -1, ' ', false, nlohmann::json::error_handler_t::replace
                );
                const size_t n = std::min(dumped.size(), error_json_out_len - 1u);
                std::memcpy(error_json_out, dumped.data(), n);
                error_json_out[n] = '\0';
            }
        };

        if (!check_json_nesting_depth(raw)) {
            write_issue({{"code", "nesting_depth"}, {"message", "JSON nesting depth exceeds limit"}});
            return GEO_OK;
        }

        geocoin::nft::coordinates::Geometry geom;
        try {
            const nlohmann::json parsed = nlohmann::json::parse(raw);
            geom = parse_geometry_auto(parsed, 1.0);
        } catch (const geocoin::nft::coordinates::GeometryError& ge) {
            write_issue(geocoin::nft::coordinates::geometry_issue_to_json(ge.issue));
            return GEO_OK;
        } catch (const std::exception& pe) {
            write_issue({{"code", "invalid_json"}, {"message", pe.what()}});
            return GEO_OK;
        }

        const auto validation = geocoin::nft::coordinates::validate_geometry(geom);
        if (!validation) {
            write_issue(geocoin::nft::coordinates::geometry_issue_to_json(*validation.issue));
            return GEO_OK;
        }

        const auto metrics = geocoin::nft::coordinates::measure_geometry(geom);
        if (!metrics) {
            write_issue({{"code", "measure_failed"}, {"message", "failed to compute geodesic metrics"}});
            return GEO_OK;
        }

        *is_valid = 1;
        if (area_sqm_out != nullptr) *area_sqm_out = metrics->area_sqm();
        if (perimeter_m_out != nullptr) *perimeter_m_out = metrics->perimeter_m;
        return GEO_OK;
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INTERNAL, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

geo_status_t geo_geometry_convert_json(
    const char* input_json,
    int to_geojson,
    double tolerance_m,
    char* json_out,
    size_t json_out_len,
    size_t* json_written
) {
    try {
        clear_error();
        if (input_json == nullptr || json_written == nullptr) {
            return set_error(GEO_ERR_INVALID_ARG, "input_json/json_written is null");
        }
        if (!std::isfinite(tolerance_m) || tolerance_m <= 0.0) {
            tolerance_m = 1.0;
        }
        std::string raw;
        if (!bounded_cstr_copy(input_json, kMaxGeometryJsonBytes, raw)) {
            return set_error(GEO_ERR_INVALID_ARG, "input_json exceeds maximum length");
        }
        if (!check_json_nesting_depth(raw)) {
            return set_error(GEO_ERR_INVALID_ARG, "JSON nesting depth exceeds limit");
        }
        const nlohmann::json parsed = nlohmann::json::parse(raw);
        nlohmann::json converted;
        if (to_geojson != 0) {
            const auto geom = parse_geometry_auto(parsed, tolerance_m);
            const auto validation = geocoin::nft::coordinates::validate_geometry(geom);
            if (!validation) {
                return set_error(GEO_ERR_INVALID_ARG, validation.issue->message.c_str());
            }
            converted = native_to_geojson_simple(geom);
        } else {
            const auto geom = geojson_to_native_simple(parsed);
            const auto validation = geocoin::nft::coordinates::validate_geometry(geom);
            if (!validation) {
                return set_error(GEO_ERR_INVALID_ARG, validation.issue->message.c_str());
            }
            converted = geocoin::nft::coordinates::geometry_to_json(geom);
        }
        return write_cstr_with_size(
            converted.dump(), json_out, json_out_len, json_written, "json_out buffer too small"
        );
    } catch (const geocoin::nft::coordinates::GeometryError& ge) {
        return set_error(GEO_ERR_INVALID_ARG, ge.what());
    } catch (const std::exception& e) {
        return set_error(GEO_ERR_INVALID_ARG, e.what());
    } catch (...) {
        return set_error(GEO_ERR_INTERNAL, "unknown error");
    }
}

}  // extern "C"
