#include "libgeo/libgeo.h"
#include "libgeo_error.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                        \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                \
                      << " expected true: " << #cond                             \
                      << " (last_error=\"" << geo_last_error() << "\")\n";       \
            ++g_failures;                                                        \
            return;                                                              \
        }                                                                        \
    } while (0)

#define EXPECT_EQ(lhs, rhs)                                                      \
    do {                                                                         \
        const auto _l = (lhs);                                                   \
        const auto _r = (rhs);                                                   \
        if (_l != _r) {                                                          \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                \
                      << " expected " << #lhs << " == " << #rhs                  \
                      << " (got " << static_cast<long long>(_l) << " vs "        \
                      << static_cast<long long>(_r) << ", last_error=\""         \
                      << geo_last_error() << "\")\n";                            \
            ++g_failures;                                                        \
            return;                                                              \
        }                                                                        \
    } while (0)

struct TxGuard {
    geo_tx_t* tx = nullptr;
    ~TxGuard() {
        if (tx != nullptr) {
            geo_tx_free(tx);
        }
    }
};

std::array<uint8_t, 32> make_seed(uint8_t tag) {
    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>((tag * 37u + i * 13u + 7u) & 0xFFu);
    }
    return seed;
}

std::string derive_addr(const std::array<uint8_t, 32>& seed) {
    char buf[LIBGEO_ADDRESS_MAX_LEN] = {0};
    const geo_status_t st =
        geo_derive_address_from_private_key(seed.data(), seed.size(), buf, sizeof(buf));
    if (st != GEO_OK) {
        return {};
    }
    return std::string(buf);
}

std::vector<uint8_t> serialize_tx(const geo_tx_t* tx) {
    size_t needed = 0;
    const geo_status_t probe = geo_tx_serialize(tx, nullptr, 0, &needed);
    if (probe != GEO_ERR_BUFFER_TOO_SMALL || needed == 0) {
        return {};
    }
    std::vector<uint8_t> out(needed);
    size_t written = 0;
    const geo_status_t st = geo_tx_serialize(tx, out.data(), out.size(), &written);
    if (st != GEO_OK || written != needed) {
        return {};
    }
    return out;
}

// F-TOOLS-01: 2-input external signing flow + signing-hash stability + F512 validation
void test_external_two_input_signing_flow() {
    const auto sk0 = make_seed(1);
    const auto sk1 = make_seed(2);
    const auto sk_out = make_seed(3);
    const std::string recipient = derive_addr(sk_out);
    EXPECT_TRUE(!recipient.empty());

    TxGuard guard;
    EXPECT_EQ(geo_tx_new(&guard.tx), GEO_OK);
    EXPECT_TRUE(guard.tx != nullptr);
    EXPECT_EQ(geo_tx_set_header(guard.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);

    const auto prev0 = make_seed(10);
    const auto prev1 = make_seed(11);
    EXPECT_EQ(geo_tx_add_input(guard.tx, prev0.data(), 0, 0xFFFFFFFFu), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(guard.tx, prev1.data(), 1, 0xFFFFFFFFu), GEO_OK);
    EXPECT_EQ(geo_tx_add_output(guard.tx, 100000000LL, recipient.c_str()), GEO_OK);

    uint8_t signing_hash_initial[32] = {0};
    uint8_t tx_hash_initial[32] = {0};
    EXPECT_EQ(geo_tx_signing_hash(guard.tx, signing_hash_initial), GEO_OK);
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_initial), GEO_OK);
    // Unsigned STANDARD tx has zero signature_hash fields, so initial txid == signing hash.
    EXPECT_TRUE(std::memcmp(signing_hash_initial, tx_hash_initial, 32) == 0);

    const std::vector<uint8_t> raw_unsigned = serialize_tx(guard.tx);
    EXPECT_TRUE(!raw_unsigned.empty());
    uint8_t signing_hash_raw_unsigned[32] = {0};
    uint8_t tx_hash_raw_unsigned[32] = {0};
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_unsigned.data(), raw_unsigned.size(), signing_hash_raw_unsigned),
        GEO_OK
    );
    EXPECT_EQ(
        geo_tx_hash_from_raw(raw_unsigned.data(), raw_unsigned.size(), tx_hash_raw_unsigned),
        GEO_OK
    );
    EXPECT_TRUE(std::memcmp(signing_hash_raw_unsigned, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_raw_unsigned, tx_hash_initial, 32) == 0);

    // Reject malformed non-F512 signatures on STANDARD tx
    const std::array<uint8_t, 64> garbage_sig{};
    EXPECT_EQ(
        geo_tx_set_input_signature(guard.tx, 0, garbage_sig.data(), garbage_sig.size()),
        GEO_ERR_INVALID_ARG
    );
    // Reject F512 header with wrong public key length (!= 897)
    std::vector<uint8_t> bad_publen_f512 = {'F', '5', '1', '2', 0x00, 0x04, 0x00, 0x04, 1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_EQ(
        geo_tx_set_input_signature(guard.tx, 0, bad_publen_f512.data(), bad_publen_f512.size()),
        GEO_ERR_INVALID_ARG
    );

    // Sign input 0 externally using signing_hash_initial
    std::array<uint8_t, 4096> sig0{};
    size_t sig0_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(signing_hash_initial, 0, sk0.data(), sk0.size(), sig0.data(), sig0.size(), &sig0_len),
        GEO_OK
    );
    EXPECT_TRUE(sig0_len > 8);
    EXPECT_EQ(geo_tx_set_input_signature(guard.tx, 0, sig0.data(), sig0_len), GEO_OK);

    // After attaching input 0 signature: signing hash MUST remain stable, while canonical tx_hash MUST change.
    uint8_t signing_hash_after_0[32] = {0};
    uint8_t tx_hash_after_0[32] = {0};
    EXPECT_EQ(geo_tx_signing_hash(guard.tx, signing_hash_after_0), GEO_OK);
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_after_0), GEO_OK);
    EXPECT_TRUE(std::memcmp(signing_hash_after_0, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_after_0, tx_hash_initial, 32) != 0);

    // Sign input 1 externally using signing_hash_after_0
    std::array<uint8_t, 4096> sig1{};
    size_t sig1_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(signing_hash_after_0, 1, sk1.data(), sk1.size(), sig1.data(), sig1.size(), &sig1_len),
        GEO_OK
    );
    EXPECT_TRUE(sig1_len > 8);
    EXPECT_EQ(geo_tx_set_input_signature(guard.tx, 1, sig1.data(), sig1_len), GEO_OK);

    // Verify both inputs and entire transaction
    int valid0 = 0;
    int valid1 = 0;
    int valid_all = 0;
    EXPECT_EQ(geo_tx_verify_input(guard.tx, 0, &valid0), GEO_OK);
    EXPECT_EQ(geo_tx_verify_input(guard.tx, 1, &valid1), GEO_OK);
    EXPECT_EQ(geo_tx_verify(guard.tx, &valid_all), GEO_OK);
    EXPECT_EQ(valid0, 1);
    EXPECT_EQ(valid1, 1);
    EXPECT_EQ(valid_all, 1);

    // Serialize signed transaction and check signing hash stability vs txid change
    const std::vector<uint8_t> raw_signed = serialize_tx(guard.tx);
    EXPECT_TRUE(!raw_signed.empty());

    uint8_t signing_hash_from_raw[32] = {0};
    uint8_t tx_hash_from_raw[32] = {0};
    uint8_t tx_hash_final[32] = {0};
    EXPECT_EQ(geo_tx_hash(guard.tx, tx_hash_final), GEO_OK);
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_signed.data(), raw_signed.size(), signing_hash_from_raw),
        GEO_OK
    );
    EXPECT_EQ(
        geo_tx_hash_from_raw(raw_signed.data(), raw_signed.size(), tx_hash_from_raw),
        GEO_OK
    );
    EXPECT_TRUE(std::memcmp(signing_hash_from_raw, signing_hash_initial, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_from_raw, tx_hash_final, 32) == 0);
    EXPECT_TRUE(std::memcmp(tx_hash_final, tx_hash_initial, 32) != 0);
    EXPECT_TRUE(std::memcmp(tx_hash_final, tx_hash_after_0, 32) != 0);

    // Round-trip deserialize and re-verify
    TxGuard roundtrip;
    EXPECT_EQ(geo_tx_deserialize(raw_signed.data(), raw_signed.size(), &roundtrip.tx), GEO_OK);
    int rt_valid = 0;
    EXPECT_EQ(geo_tx_verify(roundtrip.tx, &rt_valid), GEO_OK);
    EXPECT_EQ(rt_valid, 1);

    // Trailing bytes rejected by geo_tx_signing_hash_from_raw
    std::vector<uint8_t> raw_with_trailing = raw_signed;
    raw_with_trailing.push_back(0x00);
    EXPECT_EQ(
        geo_tx_signing_hash_from_raw(raw_with_trailing.data(), raw_with_trailing.size(), signing_hash_from_raw),
        GEO_ERR_INVALID_ARG
    );

    // ANGLE_COMMITMENT stores raw bytes in input.signature and zeroes signature_hash
    TxGuard angle_tx;
    EXPECT_EQ(geo_tx_new(&angle_tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_set_header(angle_tx.tx, 2, 1 /* ANGLE_COMMITMENT */, 1700000001ULL, 0), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(angle_tx.tx, prev0.data(), 0, 0xFFFFFFFFu), GEO_OK);
    const std::array<uint8_t, 16> raw_angle_sig = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    EXPECT_EQ(
        geo_tx_set_input_signature(angle_tx.tx, 0, raw_angle_sig.data(), raw_angle_sig.size()),
        GEO_OK
    );
    const std::vector<uint8_t> raw_angle = serialize_tx(angle_tx.tx);
    EXPECT_TRUE(!raw_angle.empty());
}

// F-TOOLS-02: 1 MiB oversized GEO/GEOM addresses rejected fast without copying
void test_oversized_address_rejection() {
    const std::string valid_addr1 = derive_addr(make_seed(20));
    const std::string valid_addr2 = derive_addr(make_seed(21));
    EXPECT_TRUE(!valid_addr1.empty() && !valid_addr2.empty());

    const std::string huge_geo = "GEO" + std::string(1024u * 1024u, '1');
    const std::string huge_geom = "GEOM2" + std::string(1024u * 1024u, '1');
    const std::string just_over = "GEO" + std::string(LIBGEO_ADDRESS_MAX_LEN, '1');

    const auto start = std::chrono::steady_clock::now();

    int is_valid = 1;
    EXPECT_EQ(geo_verify_address(huge_geo.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_verify_address(just_over.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_verify_address("", &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_multisig_verify(huge_geom.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    is_valid = 1;
    EXPECT_EQ(geo_multisig_verify("", &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 0);

    char ms_out[LIBGEO_ADDRESS_MAX_LEN] = {0};
    const char* bad_participants[2] = {valid_addr1.c_str(), huge_geo.c_str()};
    EXPECT_EQ(
        geo_multisig_create(1, 2, bad_participants, ms_out, sizeof(ms_out)),
        GEO_ERR_INVALID_ADDRESS
    );
    EXPECT_TRUE(std::strstr(geo_last_error(), "maximum length") != nullptr);

    TxGuard tx;
    EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_add_output(tx.tx, 5000, huge_geo.c_str()), GEO_ERR_INVALID_ADDRESS);
    EXPECT_TRUE(std::strstr(geo_last_error(), "maximum length") != nullptr);

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start
    ).count();
    EXPECT_TRUE(elapsed_ms < 250);

    // Sanity check valid addresses still pass
    is_valid = 0;
    EXPECT_EQ(geo_verify_address(valid_addr1.c_str(), &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 1);

    const char* good_participants[2] = {valid_addr1.c_str(), valid_addr2.c_str()};
    EXPECT_EQ(
        geo_multisig_create(2, 2, good_participants, ms_out, sizeof(ms_out)),
        GEO_OK
    );
    is_valid = 0;
    EXPECT_EQ(geo_multisig_verify(ms_out, &is_valid), GEO_OK);
    EXPECT_EQ(is_valid, 1);
}

// F-TOOLS-11: witness signing APIs reject non-witness/coinbase tx types and succeed on STANDARD
void test_sign_input_inplace_validation() {
    const auto sk = make_seed(30);
    const std::string recipient = derive_addr(make_seed(31));
    EXPECT_TRUE(!recipient.empty());
    const auto prev = make_seed(32);

    // Prepare a genuinely valid F512-packed signature so geo_tx_set_input_signature
    // rejections below exercise the tx-type/coinbase guard rather than F512 unpacking.
    const auto dummy_sighash = make_seed(33);
    std::array<uint8_t, 4096> valid_sig{};
    size_t valid_sig_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(
            dummy_sighash.data(),
            0,
            sk.data(),
            sk.size(),
            valid_sig.data(),
            valid_sig.size(),
            &valid_sig_len
        ),
        GEO_OK
    );
    EXPECT_TRUE(valid_sig_len > 8);

    // ANGLE_COMMITMENT: inplace witness signing is rejected, while raw signature attachment stays intact
    {
        TxGuard angle;
        EXPECT_EQ(geo_tx_new(&angle.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(angle.tx, 2, 1 /* ANGLE_COMMITMENT */, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(angle.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(angle.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        const std::array<uint8_t, 8> raw_angle_sig = {1, 2, 3, 4, 5, 6, 7, 8};
        EXPECT_EQ(
            geo_tx_set_input_signature(angle.tx, 0, raw_angle_sig.data(), raw_angle_sig.size()),
            GEO_OK
        );
    }

    // Non-witness multisig and protocol types: rejected by both inplace signing and witness sig attachment,
    // whether constructed via builder APIs or deserialized via geo_tx_deserialize with an input present.
    const uint8_t non_witness_types[] = {
        2,   // MULTISIG_SPEND
        3,   // DELEGATION_PROOF
        4,   // REVOKE_DELEGATION
        31,  // SPEND_DEPOSIT
        36,  // UPDATE_FOUNDATION_ADDRESS
        37,  // SIDECHAIN_CHECKPOINT
        40,  // BATCH_SIDECHAIN_CHECKPOINT
        41,  // INTEREST_DISTRIBUTION
    };
    for (uint8_t tx_type : non_witness_types) {
        TxGuard tx;
        EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(tx.tx, 2, tx_type, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(tx.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(tx.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);

        // Round-trip through geo_tx_deserialize with the input present
        const std::vector<uint8_t> raw = serialize_tx(tx.tx);
        EXPECT_TRUE(!raw.empty());
        TxGuard deserialized;
        EXPECT_EQ(geo_tx_deserialize(raw.data(), raw.size(), &deserialized.tx), GEO_OK);
        EXPECT_TRUE(deserialized.tx != nullptr);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(deserialized.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(deserialized.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "witness input signing") != nullptr);
    }

    // Coinbase transaction (STANDARD, 1 input with zero prev_tx_hash and vout == 0xFFFFFFFF)
    {
        TxGuard coinbase;
        EXPECT_EQ(geo_tx_new(&coinbase.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(coinbase.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);
        const std::array<uint8_t, 32> zero_hash{};
        EXPECT_EQ(geo_tx_add_input(coinbase.tx, zero_hash.data(), 0xFFFFFFFFu, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_add_output(coinbase.tx, 5000000000LL, recipient.c_str()), GEO_OK);
        EXPECT_EQ(
            geo_tx_sign_input_inplace(coinbase.tx, 0, sk.data(), sk.size()),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "coinbase") != nullptr);
        EXPECT_EQ(
            geo_tx_set_input_signature(coinbase.tx, 0, valid_sig.data(), valid_sig_len),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "coinbase") != nullptr);
    }

    // Normal STANDARD transaction succeeds and verifies
    {
        TxGuard tx;
        EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(tx.tx, 2, 0 /* STANDARD */, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_add_output(tx.tx, 100000000LL, recipient.c_str()), GEO_OK);
        EXPECT_EQ(geo_tx_sign_input_inplace(tx.tx, 0, sk.data(), sk.size()), GEO_OK);
        int is_valid = 0;
        EXPECT_EQ(geo_tx_verify(tx.tx, &is_valid), GEO_OK);
        EXPECT_EQ(is_valid, 1);
    }
}

// F-TOOLS-03: geo_last_error() fixed-buffer truncation, noexcept, format safety, thread-local isolation
void test_last_error_safety() {
    char buf[libgeo_internal::kLastErrorBufSize] = {0};
    static_assert(sizeof(buf) == 512);
    static_assert(noexcept(libgeo_internal::clear_error_buf(buf)));
    static_assert(noexcept(libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, "")));

    // >512B truncation safety
    const std::string huge_msg(2048, 'E');
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, huge_msg.c_str()),
        GEO_ERR_INTERNAL
    );
    EXPECT_EQ(std::strlen(buf), static_cast<size_t>(511));
    EXPECT_EQ(buf[511], '\0');
    EXPECT_TRUE(std::memcmp(buf, huge_msg.data(), 511) == 0);

    // Format specifier literal safety (must not interpret %s/%n)
    const char* fmt_msg = "literal %s %n %x %p";
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_INVALID_ARG, fmt_msg),
        GEO_ERR_INVALID_ARG
    );
    EXPECT_TRUE(std::strcmp(buf, fmt_msg) == 0);

    // Null message handled safely
    EXPECT_EQ(
        libgeo_internal::set_error_buf(buf, GEO_ERR_CRYPTO, nullptr),
        GEO_ERR_CRYPTO
    );
    EXPECT_EQ(buf[0], '\0');

    // Clear resets to empty
    EXPECT_EQ(libgeo_internal::set_error_buf(buf, GEO_ERR_INTERNAL, "err"), GEO_ERR_INTERNAL);
    libgeo_internal::clear_error_buf(buf);
    EXPECT_EQ(buf[0], '\0');

    // Public C API fixed thread-local buffer checks
    EXPECT_EQ(geo_verify_address(nullptr, nullptr), GEO_ERR_INVALID_ARG);
    const char* err_ptr1 = geo_last_error();
    EXPECT_TRUE(err_ptr1 != nullptr);
    EXPECT_TRUE(std::strlen(err_ptr1) > 0 && std::strlen(err_ptr1) < 512);

    EXPECT_EQ(geo_tx_new(nullptr), GEO_ERR_INVALID_ARG);
    const char* err_ptr2 = geo_last_error();
    EXPECT_TRUE(err_ptr2 == err_ptr1);  // Fixed buffer address, never reallocates

    // Succeeding API call clears g_last_error
    int valid = 0;
    EXPECT_EQ(geo_verify_address("invalid", &valid), GEO_OK);
    EXPECT_EQ(geo_last_error()[0], '\0');

    // Thread-local isolation
    std::string worker_err;
    std::thread worker([&worker_err]() {
        (void)geo_tx_new(nullptr);
        worker_err = geo_last_error();
    });
    worker.join();
    EXPECT_TRUE(!worker_err.empty());
    EXPECT_EQ(geo_last_error()[0], '\0');
}

// Sanity test for input signing/recovery API and API version
void test_api_version_and_recover() {
    EXPECT_EQ(geo_api_version(), static_cast<uint32_t>(LIBGEO_API_VERSION));

    const auto sk = make_seed(40);
    const std::string expected_addr = derive_addr(sk);
    EXPECT_TRUE(!expected_addr.empty());

    const auto tx_hash = make_seed(41);
    std::array<uint8_t, 4096> sig{};
    size_t sig_len = 0;
    EXPECT_EQ(
        geo_tx_sign_input(tx_hash.data(), 0, sk.data(), sk.size(), sig.data(), sig.size(), &sig_len),
        GEO_OK
    );

    int valid = 0;
    EXPECT_EQ(
        geo_tx_verify_input_signature(tx_hash.data(), 0, sig.data(), sig_len, &valid),
        GEO_OK
    );
    EXPECT_EQ(valid, 1);

    char recovered[LIBGEO_ADDRESS_MAX_LEN] = {0};
    EXPECT_EQ(
        geo_tx_recover_input_signer_address(tx_hash.data(), 0, sig.data(), sig_len, recovered, sizeof(recovered)),
        GEO_OK
    );
    EXPECT_TRUE(expected_addr == recovered);
}

// Stage 2: metadata, lifecycle, limits, strerror, sha256, secure_zero
void test_stage2_metadata_and_utils() {
    EXPECT_EQ(geo_init(), GEO_OK);
    EXPECT_EQ(geo_api_version(), static_cast<uint32_t>(LIBGEO_API_VERSION));
    EXPECT_TRUE(std::strcmp(geo_version_string(), "0.3.1") == 0);
    EXPECT_EQ(geo_max_signature_size(), static_cast<size_t>(LIBGEO_MAX_SIGNATURE_SIZE));
    EXPECT_EQ(geo_max_raw_tx_size(), static_cast<size_t>(LIBGEO_MAX_TX_SIZE));
    EXPECT_EQ(geo_public_key_size(), static_cast<size_t>(LIBGEO_PUBLIC_KEY_LEN));

    EXPECT_TRUE(std::strlen(geo_strerror(GEO_OK)) > 0);
    EXPECT_TRUE(std::strlen(geo_strerror(GEO_ERR_INVALID_ARG)) > 0);
    EXPECT_TRUE(std::strlen(geo_strerror(GEO_ERR_BUFFER_TOO_SMALL)) > 0);
    EXPECT_TRUE(std::strlen(geo_strerror(GEO_ERR_CRYPTO)) > 0);
    EXPECT_TRUE(std::strlen(geo_strerror(GEO_ERR_INVALID_ADDRESS)) > 0);
    EXPECT_TRUE(std::strlen(geo_strerror(GEO_ERR_INTERNAL)) > 0);
    EXPECT_TRUE(std::strstr(geo_strerror(static_cast<geo_status_t>(99)), "unknown") != nullptr);

    EXPECT_EQ(geo_tx_new(nullptr), GEO_ERR_INVALID_ARG);
    EXPECT_TRUE(std::strlen(geo_last_error()) > 0);
    geo_clear_last_error();
    EXPECT_EQ(geo_last_error()[0], '\0');

    // geo_secure_zero wipes buffer and handles NULL/0 safely
    geo_secure_zero(nullptr, 16);
    uint8_t secret[32];
    std::memset(secret, 0xA5, sizeof(secret));
    geo_secure_zero(secret, sizeof(secret));
    for (uint8_t b : secret) {
        EXPECT_EQ(b, static_cast<uint8_t>(0));
    }

    // Known SHA-256("abc") vector: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    const uint8_t abc[3] = {'a', 'b', 'c'};
    const uint8_t expected_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t digest[32] = {0};
    EXPECT_EQ(geo_sha256(abc, sizeof(abc), digest), GEO_OK);
    EXPECT_TRUE(std::memcmp(digest, expected_abc, 32) == 0);

    // Known SHA-256("") vector: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    const uint8_t expected_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    EXPECT_EQ(geo_sha256(nullptr, 0, digest), GEO_OK);
    EXPECT_TRUE(std::memcmp(digest, expected_empty, 32) == 0);
    EXPECT_EQ(geo_sha256(nullptr, 1, digest), GEO_ERR_INVALID_ARG);
}

// Stage 2: CSPRNG key generation, public key derivation, and address consistency
void test_stage2_keys_and_pubkey_derivation() {
    uint8_t sk1[LIBGEO_PRIVATE_KEY_LEN] = {0};
    uint8_t sk2[LIBGEO_PRIVATE_KEY_LEN] = {0};
    EXPECT_EQ(geo_generate_private_key(nullptr), GEO_ERR_INVALID_ARG);
    EXPECT_EQ(geo_generate_private_key(sk1), GEO_OK);
    EXPECT_EQ(geo_generate_private_key(sk2), GEO_OK);
    EXPECT_TRUE(std::memcmp(sk1, sk2, sizeof(sk1)) != 0);

    size_t pub_needed = 0;
    EXPECT_EQ(
        geo_derive_public_key_from_private_key(sk1, sizeof(sk1), nullptr, 0, &pub_needed),
        GEO_ERR_BUFFER_TOO_SMALL
    );
    EXPECT_EQ(pub_needed, static_cast<size_t>(LIBGEO_PUBLIC_KEY_LEN));

    std::vector<uint8_t> pub(pub_needed);
    size_t pub_written = 0;
    EXPECT_EQ(
        geo_derive_public_key_from_private_key(sk1, sizeof(sk1), pub.data(), pub.size(), &pub_written),
        GEO_OK
    );
    EXPECT_EQ(pub_written, static_cast<size_t>(LIBGEO_PUBLIC_KEY_LEN));

    char addr_from_sk[LIBGEO_ADDRESS_MAX_LEN] = {0};
    char addr_from_pk[LIBGEO_ADDRESS_MAX_LEN] = {0};
    EXPECT_EQ(geo_derive_address_from_private_key(sk1, sizeof(sk1), addr_from_sk, sizeof(addr_from_sk)), GEO_OK);
    EXPECT_EQ(geo_address_from_public_key(pub.data(), pub.size(), addr_from_pk, sizeof(addr_from_pk)), GEO_OK);
    EXPECT_TRUE(std::strcmp(addr_from_sk, addr_from_pk) == 0);
    EXPECT_EQ(geo_address_from_public_key(pub.data(), pub.size() - 1, addr_from_pk, sizeof(addr_from_pk)), GEO_ERR_INVALID_ARG);

    geo_secure_zero(sk1, sizeof(sk1));
    geo_secure_zero(sk2, sizeof(sk2));
}

// Stage 2: Transaction getters, serialized size, and fee estimation
void test_stage2_tx_getters_and_fees() {
    int64_t fee = 0;
    EXPECT_EQ(geo_estimate_min_fee_for_size(0, &fee), GEO_OK);
    EXPECT_EQ(fee, 500LL);
    EXPECT_EQ(geo_estimate_min_fee_for_size(100, &fee), GEO_OK);
    EXPECT_EQ(fee, 500LL);
    EXPECT_EQ(geo_estimate_min_fee_for_size(1000, &fee), GEO_OK);
    EXPECT_EQ(fee, 2000LL);
    EXPECT_EQ(geo_estimate_min_fee_for_size(1001, &fee), GEO_OK);
    EXPECT_EQ(fee, 2002LL);
    EXPECT_EQ(geo_estimate_min_fee_for_size(100, nullptr), GEO_ERR_INVALID_ARG);

    const auto sk = make_seed(55);
    const std::string recipient = derive_addr(make_seed(56));
    EXPECT_TRUE(!recipient.empty());
    const auto prev = make_seed(57);

    TxGuard tx;
    EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_set_header(tx.tx, 2, 0 /* STANDARD */, 1700001234ULL, 42u), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 3u, 0xFFFFFFFEu), GEO_OK);
    EXPECT_EQ(geo_tx_add_output(tx.tx, 123456789LL, recipient.c_str()), GEO_OK);

    int64_t unsigned_fee = 0;
    EXPECT_EQ(geo_tx_estimate_min_fee(tx.tx, &unsigned_fee), GEO_OK);
    EXPECT_TRUE(unsigned_fee >= 3600LL);

    size_t unsig_sig_len = 99;
    EXPECT_EQ(geo_tx_get_input_signature(tx.tx, 0, nullptr, 0, &unsig_sig_len), GEO_OK);
    EXPECT_EQ(unsig_sig_len, static_cast<size_t>(0));
    size_t unsig_pub_len = 99;
    EXPECT_EQ(geo_tx_get_input_pubkey(tx.tx, 0, nullptr, 0, &unsig_pub_len), GEO_OK);
    EXPECT_EQ(unsig_pub_len, static_cast<size_t>(0));

    EXPECT_EQ(geo_tx_sign_input_inplace(tx.tx, 0, sk.data(), sk.size()), GEO_OK);

    int64_t signed_fee = 0;
    EXPECT_EQ(geo_tx_estimate_min_fee(tx.tx, &signed_fee), GEO_OK);
    size_t ser_size = 0;
    EXPECT_EQ(geo_tx_serialized_size(tx.tx, &ser_size), GEO_OK);
    int64_t exact_fee = 0;
    EXPECT_EQ(geo_estimate_min_fee_for_size(ser_size, &exact_fee), GEO_OK);
    EXPECT_EQ(signed_fee, exact_fee);

    const std::vector<uint8_t> raw = serialize_tx(tx.tx);
    EXPECT_EQ(raw.size(), ser_size);

    // Deserialize and inspect every field via getters
    TxGuard rt;
    EXPECT_EQ(geo_tx_deserialize(raw.data(), raw.size(), &rt.tx), GEO_OK);

    uint32_t ver = 0, lock_time = 0;
    uint8_t type = 255;
    uint64_t ts = 0;
    EXPECT_EQ(geo_tx_get_header(rt.tx, &ver, &type, &ts, &lock_time), GEO_OK);
    EXPECT_EQ(ver, 2u);
    EXPECT_EQ(type, 0u);
    EXPECT_EQ(ts, 1700001234ULL);
    EXPECT_EQ(lock_time, 42u);

    size_t in_count = 0, out_count = 0;
    EXPECT_EQ(geo_tx_input_count(rt.tx, &in_count), GEO_OK);
    EXPECT_EQ(geo_tx_output_count(rt.tx, &out_count), GEO_OK);
    EXPECT_EQ(in_count, static_cast<size_t>(1));
    EXPECT_EQ(out_count, static_cast<size_t>(1));

    uint8_t prev_out[32] = {0};
    uint32_t vout = 0, seq = 0;
    EXPECT_EQ(geo_tx_get_input(rt.tx, 0, prev_out, &vout, &seq), GEO_OK);
    EXPECT_TRUE(std::memcmp(prev_out, prev.data(), 32) == 0);
    EXPECT_EQ(vout, 3u);
    EXPECT_EQ(seq, 0xFFFFFFFEu);
    EXPECT_EQ(geo_tx_get_input(rt.tx, 1, prev_out, &vout, &seq), GEO_ERR_INVALID_ARG);

    int64_t val = 0;
    char addr_out[LIBGEO_ADDRESS_MAX_LEN] = {0};
    EXPECT_EQ(geo_tx_get_output(rt.tx, 0, &val, addr_out, sizeof(addr_out)), GEO_OK);
    EXPECT_EQ(val, 123456789LL);
    EXPECT_TRUE(recipient == addr_out);
    EXPECT_EQ(geo_tx_get_output(rt.tx, 1, &val, addr_out, sizeof(addr_out)), GEO_ERR_INVALID_ARG);

    // Witness pubkey & packed F512 signature retrieval
    std::vector<uint8_t> pub_expected(LIBGEO_PUBLIC_KEY_LEN);
    size_t pub_expected_len = 0;
    EXPECT_EQ(geo_derive_public_key_from_private_key(sk.data(), sk.size(), pub_expected.data(), pub_expected.size(), &pub_expected_len), GEO_OK);

    size_t pub_len = 0;
    EXPECT_EQ(geo_tx_get_input_pubkey(rt.tx, 0, nullptr, 0, &pub_len), GEO_ERR_BUFFER_TOO_SMALL);
    EXPECT_EQ(pub_len, static_cast<size_t>(LIBGEO_PUBLIC_KEY_LEN));
    std::vector<uint8_t> pub_got(pub_len);
    EXPECT_EQ(geo_tx_get_input_pubkey(rt.tx, 0, pub_got.data(), pub_got.size(), &pub_len), GEO_OK);
    EXPECT_TRUE(pub_got == pub_expected);

    size_t sig_len = 0;
    EXPECT_EQ(geo_tx_get_input_signature(rt.tx, 0, nullptr, 0, &sig_len), GEO_ERR_BUFFER_TOO_SMALL);
    EXPECT_TRUE(sig_len > 8);
    std::vector<uint8_t> sig_got(sig_len);
    EXPECT_EQ(geo_tx_get_input_signature(rt.tx, 0, sig_got.data(), sig_got.size(), &sig_len), GEO_OK);
    EXPECT_TRUE(std::memcmp(sig_got.data(), "F512", 4) == 0);

    uint8_t signing_hash[32] = {0};
    EXPECT_EQ(geo_tx_signing_hash(rt.tx, signing_hash), GEO_OK);
    int sig_valid = 0;
    EXPECT_EQ(geo_tx_verify_input_signature(signing_hash, 0, sig_got.data(), sig_len, &sig_valid), GEO_OK);
    EXPECT_EQ(sig_valid, 1);

    uint8_t sig_hash[32] = {0};
    EXPECT_EQ(geo_tx_get_input_signature_hash(rt.tx, 0, sig_hash), GEO_OK);
    uint8_t zero32[32] = {0};
    EXPECT_TRUE(std::memcmp(sig_hash, zero32, 32) != 0);

    // ANGLE_COMMITMENT raw signature getter
    TxGuard angle;
    EXPECT_EQ(geo_tx_new(&angle.tx), GEO_OK);
    EXPECT_EQ(geo_tx_set_header(angle.tx, 2, 1 /* ANGLE_COMMITMENT */, 1700001235ULL, 0), GEO_OK);
    EXPECT_EQ(geo_tx_add_input(angle.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
    const std::array<uint8_t, 12> angle_sig = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xAA, 0x55};
    EXPECT_EQ(geo_tx_set_input_signature(angle.tx, 0, angle_sig.data(), angle_sig.size()), GEO_OK);
    size_t angle_len = 0;
    EXPECT_EQ(geo_tx_get_input_signature(angle.tx, 0, nullptr, 0, &angle_len), GEO_ERR_BUFFER_TOO_SMALL);
    EXPECT_EQ(angle_len, angle_sig.size());
    std::array<uint8_t, 12> angle_got{};
    EXPECT_EQ(geo_tx_get_input_signature(angle.tx, 0, angle_got.data(), angle_got.size(), &angle_len), GEO_OK);
    EXPECT_TRUE(angle_got == angle_sig);
}

// Stage 2: multi-threaded concurrent crypto & error-isolation stress test
void test_stage2_multithreaded_stress() {
    std::vector<std::thread> threads;
    std::atomic<int> thread_failures{0};
    for (int t = 0; t < 6; ++t) {
        threads.emplace_back([t, &thread_failures]() {
            if (geo_init() != GEO_OK) {
                ++thread_failures;
                return;
            }
            for (int i = 0; i < 6; ++i) {
                uint8_t sk[LIBGEO_PRIVATE_KEY_LEN] = {0};
                if (geo_generate_private_key(sk) != GEO_OK) {
                    ++thread_failures;
                    return;
                }
                char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
                if (geo_derive_address_from_private_key(sk, sizeof(sk), addr, sizeof(addr)) != GEO_OK) {
                    ++thread_failures;
                    return;
                }
                const auto msg = make_seed(static_cast<uint8_t>(t * 17 + i));
                uint8_t sig[LIBGEO_MAX_SIGNATURE_SIZE] = {0};
                size_t sig_len = 0;
                if (geo_sign_digest32_recoverable(msg.data(), sk, sizeof(sk), sig, sizeof(sig), &sig_len) != GEO_OK) {
                    ++thread_failures;
                    return;
                }
                int valid = 0;
                char rec[LIBGEO_ADDRESS_MAX_LEN] = {0};
                if (geo_verify_signed_message(msg.data(), sig, sig_len, &valid) != GEO_OK || valid != 1) {
                    ++thread_failures;
                    return;
                }
                if (geo_recover_signer_address(msg.data(), sig, sig_len, rec, sizeof(rec)) != GEO_OK ||
                    std::strcmp(addr, rec) != 0) {
                    ++thread_failures;
                    return;
                }
                // Deliberate error on one thread must not affect others
                if (t == 0 && i == 0) {
                    (void)geo_tx_new(nullptr);
                    if (geo_last_error()[0] == '\0') {
                        ++thread_failures;
                        return;
                    }
                    geo_clear_last_error();
                }
                geo_secure_zero(sk, sizeof(sk));
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    EXPECT_EQ(thread_failures.load(), 0);
}

void test_libgeo_1_2_streaming_sha256() {
    geo_sha256_ctx_t* ctx = nullptr;
    EXPECT_EQ(geo_sha256_new(&ctx), GEO_OK);
    EXPECT_TRUE(ctx != nullptr);

    const std::string part1 = "WORLD IN ";
    const std::string part2 = "YOUR HAND";
    const std::string full = part1 + part2;
    EXPECT_EQ(geo_sha256_update(ctx, reinterpret_cast<const uint8_t*>(part1.data()), part1.size()), GEO_OK);
    EXPECT_EQ(geo_sha256_update(ctx, nullptr, 0), GEO_OK);
    EXPECT_EQ(geo_sha256_update(ctx, reinterpret_cast<const uint8_t*>(part2.data()), part2.size()), GEO_OK);

    uint8_t stream_hash[32] = {0};
    uint8_t oneshot_hash[32] = {0};
    EXPECT_EQ(geo_sha256_final(ctx, stream_hash), GEO_OK);
    EXPECT_EQ(geo_sha256(reinterpret_cast<const uint8_t*>(full.data()), full.size(), oneshot_hash), GEO_OK);
    EXPECT_TRUE(std::memcmp(stream_hash, oneshot_hash, 32) == 0);

    // Context is reset and reusable after geo_sha256_final
    const std::string abc = "abc";
    uint8_t abc_stream[32] = {0};
    uint8_t abc_oneshot[32] = {0};
    EXPECT_EQ(geo_sha256_update(ctx, reinterpret_cast<const uint8_t*>(abc.data()), abc.size()), GEO_OK);
    EXPECT_EQ(geo_sha256_final(ctx, abc_stream), GEO_OK);
    EXPECT_EQ(geo_sha256(reinterpret_cast<const uint8_t*>(abc.data()), abc.size(), abc_oneshot), GEO_OK);
    EXPECT_TRUE(std::memcmp(abc_stream, abc_oneshot, 32) == 0);

    geo_sha256_free(ctx);
}

void test_libgeo_1_2_message_and_nft_payload_signing() {
    const auto sk0 = make_seed(41);
    const std::string addr0 = derive_addr(sk0);
    EXPECT_TRUE(!addr0.empty());

    const std::string msg = "WORLD IN YOUR HAND\nSign in with GeoCoin address: " + addr0 + "\nNonce: deadbeef";
    std::array<uint8_t, 4096> sig{};
    size_t sig_len = 0;
    EXPECT_EQ(
        geo_sign_message(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
            sk0.data(), sk0.size(),
            sig.data(), sig.size(), &sig_len
        ),
        GEO_OK
    );
    EXPECT_TRUE(sig_len > 10);

    int valid = 0;
    EXPECT_EQ(
        geo_verify_message(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
            sig.data(), sig_len, &valid
        ),
        GEO_OK
    );
    EXPECT_EQ(valid, 1);

    char recovered[LIBGEO_ADDRESS_MAX_LEN] = {0};
    EXPECT_EQ(
        geo_recover_message_signer(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
            sig.data(), sig_len, recovered, sizeof(recovered)
        ),
        GEO_OK
    );
    EXPECT_TRUE(addr0 == recovered);

    // Must match exact GeoCoin RPC prefix framing
    const std::string prefix = "GeoCoin Signed Message:\n";
    std::vector<uint8_t> framed(prefix.begin(), prefix.end());
    const uint32_t mlen = static_cast<uint32_t>(msg.size());
    framed.push_back(static_cast<uint8_t>(mlen & 0xFFu));
    framed.push_back(static_cast<uint8_t>((mlen >> 8) & 0xFFu));
    framed.push_back(static_cast<uint8_t>((mlen >> 16) & 0xFFu));
    framed.push_back(static_cast<uint8_t>((mlen >> 24) & 0xFFu));
    framed.insert(framed.end(), msg.begin(), msg.end());
    uint8_t framed_digest[32] = {0};
    EXPECT_EQ(geo_sha256(framed.data(), framed.size(), framed_digest), GEO_OK);
    int digest_ok = 0;
    EXPECT_EQ(geo_verify_signed_message(framed_digest, sig.data(), sig_len, &digest_ok), GEO_OK);
    EXPECT_EQ(digest_ok, 1);

    // Oversized message (> 64 KiB) rejected
    std::vector<uint8_t> huge(LIBGEO_MAX_SIGNED_MESSAGE_LEN + 1u, 'x');
    EXPECT_EQ(
        geo_sign_message(huge.data(), huge.size(), sk0.data(), sk0.size(), sig.data(), sig.size(), &sig_len),
        GEO_ERR_INVALID_ARG
    );

    // Raw NFT payload signing MUST NOT verify under prefixed geo_verify_message
    const std::vector<uint8_t> payload(msg.begin(), msg.end());
    size_t nft_sig_len = 0;
    EXPECT_EQ(
        geo_sign_nft_payload(payload.data(), payload.size(), sk0.data(), sk0.size(), sig.data(), sig.size(), &nft_sig_len),
        GEO_OK
    );
    int nft_ok = 0;
    EXPECT_EQ(geo_verify_nft_payload_signature(payload.data(), payload.size(), sig.data(), nft_sig_len, &nft_ok), GEO_OK);
    EXPECT_EQ(nft_ok, 1);
    int cross_ok = 1;
    EXPECT_EQ(geo_verify_message(payload.data(), payload.size(), sig.data(), nft_sig_len, &cross_ok), GEO_OK);
    EXPECT_EQ(cross_ok, 0);
    std::memset(recovered, 0, sizeof(recovered));
    EXPECT_EQ(geo_recover_nft_payload_signer(payload.data(), payload.size(), sig.data(), nft_sig_len, recovered, sizeof(recovered)), GEO_OK);
    EXPECT_TRUE(addr0 == recovered);
}

void test_libgeo_1_2_nft_tx_helpers() {
    const auto sk0 = make_seed(51);
    const auto sk1 = make_seed(52);
    const std::string from_addr = derive_addr(sk0);
    const std::string to_addr = derive_addr(sk1);
    const auto nft_id = make_seed(99);

    TxGuard tx;
    EXPECT_EQ(geo_nft_tx_new_transfer(nft_id.data(), from_addr.c_str(), to_addr.c_str(), 5000, 1700001234ULL, &tx.tx), GEO_OK);
    EXPECT_TRUE(tx.tx != nullptr);

    // Wrong key MUST be rejected before signing
    EXPECT_EQ(geo_nft_tx_sign_inplace(tx.tx, sk1.data(), sk1.size()), GEO_ERR_INVALID_ARG);

    // Inspect JSON exposes exact signing intent
    size_t json_len = 0;
    EXPECT_EQ(geo_nft_tx_inspect_json(tx.tx, nullptr, 0, &json_len), GEO_ERR_BUFFER_TOO_SMALL);
    EXPECT_TRUE(json_len > 20);
    std::vector<char> json_buf(json_len);
    EXPECT_EQ(geo_nft_tx_inspect_json(tx.tx, json_buf.data(), json_buf.size(), &json_len), GEO_OK);
    const std::string json_str(json_buf.data());
    EXPECT_TRUE(json_str.find("\"nft_transfer\"") != std::string::npos);
    EXPECT_TRUE(json_str.find(from_addr) != std::string::npos);
    EXPECT_TRUE(json_str.find(to_addr) != std::string::npos);
    EXPECT_TRUE(json_str.find("5000") != std::string::npos);

    // Extract payload, sign externally, attach, verify
    size_t pay_len = 0;
    EXPECT_EQ(geo_nft_tx_get_payload_to_sign(tx.tx, nullptr, 0, &pay_len), GEO_ERR_BUFFER_TOO_SMALL);
    std::vector<uint8_t> pay(pay_len);
    EXPECT_EQ(geo_nft_tx_get_payload_to_sign(tx.tx, pay.data(), pay.size(), &pay_len), GEO_OK);

    std::array<uint8_t, 4096> sig{};
    size_t sig_len = 0;
    EXPECT_EQ(geo_sign_nft_payload(pay.data(), pay.size(), sk0.data(), sk0.size(), sig.data(), sig.size(), &sig_len), GEO_OK);
    EXPECT_EQ(geo_nft_tx_set_signature(tx.tx, sig.data(), sig_len), GEO_OK);

    int ok = 0;
    EXPECT_EQ(geo_nft_tx_verify_signature(tx.tx, &ok), GEO_OK);
    EXPECT_EQ(ok, 1);

    // Round-trip via serialize/deserialize
    const std::vector<uint8_t> raw = serialize_tx(tx.tx);
    EXPECT_TRUE(!raw.empty());
    TxGuard rt;
    EXPECT_EQ(geo_tx_deserialize(raw.data(), raw.size(), &rt.tx), GEO_OK);
    ok = 0;
    EXPECT_EQ(geo_nft_tx_verify_signature(rt.tx, &ok), GEO_OK);
    EXPECT_EQ(ok, 1);

    // Burn tx offline build + in-place sign + verify
    TxGuard burn;
    EXPECT_EQ(geo_nft_tx_new_burn(nft_id.data(), from_addr.c_str(), 1000, 1700001235ULL, &burn.tx), GEO_OK);
    EXPECT_EQ(geo_nft_tx_sign_inplace(burn.tx, sk0.data(), sk0.size()), GEO_OK);
    ok = 0;
    EXPECT_EQ(geo_nft_tx_verify_signature(burn.tx, &ok), GEO_OK);
    EXPECT_EQ(ok, 1);

    // Reject same from == to
    geo_tx_t* bad = nullptr;
    EXPECT_EQ(geo_nft_tx_new_transfer(nft_id.data(), from_addr.c_str(), from_addr.c_str(), 500, 1, &bad), GEO_ERR_INVALID_ARG);
    EXPECT_TRUE(bad == nullptr);
}

void test_libgeo_1_2_geometry() {
    // Small WGS84 square around Moscow (~100m x 100m)
    const char* native_json =
        "{\"parts\":[{\"exterior\":["
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37617000000},"
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37617000000}"
        "],\"holes\":[]}]}";

    int is_valid = 0;
    double area = 0.0;
    double perim = 0.0;
    char err[512] = {0};
    EXPECT_EQ(geo_geometry_analyze_json(native_json, &is_valid, &area, &perim, err, sizeof(err)), GEO_OK);
    EXPECT_EQ(is_valid, 1);
    EXPECT_TRUE(area > 9000.0 && area < 11000.0);
    EXPECT_TRUE(perim > 380.0 && perim < 420.0);

    // Convert native -> GeoJSON -> analyze GeoJSON -> native
    size_t needed = 0;
    EXPECT_EQ(geo_geometry_convert_json(native_json, 1, 1.0, nullptr, 0, &needed), GEO_ERR_BUFFER_TOO_SMALL);
    std::vector<char> geojson_buf(needed);
    EXPECT_EQ(geo_geometry_convert_json(native_json, 1, 1.0, geojson_buf.data(), geojson_buf.size(), &needed), GEO_OK);

    int gj_valid = 0;
    double gj_area = 0.0;
    double gj_perim = 0.0;
    EXPECT_EQ(geo_geometry_analyze_json(geojson_buf.data(), &gj_valid, &gj_area, &gj_perim, err, sizeof(err)), GEO_OK);
    EXPECT_EQ(gj_valid, 1);
    EXPECT_TRUE(gj_area > 9000.0 && gj_area < 11000.0);

    // Invalid geometry (too few vertices) returns is_valid=0 and JSON error
    const char* bad_geom =
        "{\"parts\":[{\"exterior\":["
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37617000000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37618600000}"
        "],\"holes\":[]}]}";
    int bad_valid = 1;
    err[0] = '\0';
    EXPECT_EQ(geo_geometry_analyze_json(bad_geom, &bad_valid, nullptr, nullptr, err, sizeof(err)), GEO_OK);
    EXPECT_EQ(bad_valid, 0);
    EXPECT_TRUE(err[0] == '{');
}

void test_transaction_limits_and_outputs() {
    TxGuard tx;
    EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
    EXPECT_EQ(geo_tx_set_header(tx.tx, 2, LIBGEO_TX_TYPE_STANDARD, 1700000000ULL, 0), GEO_OK);
    const auto prev = make_seed(75);

    // A size probe must not advertise bytes the same SDK refuses to deserialize.
    for (uint32_t i = 0; i < 950; ++i) {
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), i, 0xFFFFFFFFu), GEO_OK);
    }
    size_t size = 123;
    EXPECT_EQ(geo_tx_serialized_size(tx.tx, &size), GEO_ERR_INVALID_ARG);
    EXPECT_EQ(size, 0u);
    size = 123;
    EXPECT_EQ(geo_tx_serialize(tx.tx, nullptr, 0, &size), GEO_ERR_INVALID_ARG);
    EXPECT_EQ(size, 0u);

    // Use a separate owner to detect stale output values on early returns.
    geo_tx_t* out = tx.tx;
    EXPECT_EQ(geo_tx_deserialize(nullptr, 0, &out), GEO_ERR_INVALID_ARG);
    EXPECT_TRUE(out == nullptr);
    out = tx.tx;
    EXPECT_EQ(geo_nft_tx_new_transfer(prev.data(), nullptr, "to", 500, 1, &out), GEO_ERR_INVALID_ARG);
    EXPECT_TRUE(out == nullptr);
    out = tx.tx;
    EXPECT_EQ(geo_nft_tx_new_burn(prev.data(), nullptr, 500, 1, &out), GEO_ERR_INVALID_ARG);
    EXPECT_TRUE(out == nullptr);
}

void test_security_hardening_regressions() {
    // 1. Deeply nested JSON must be rejected before recursive parse (no stack overflow)
    {
        const std::string deep_arr(50000u, '[');
        int is_valid = 1;
        char err[256] = {0};
        EXPECT_EQ(
            geo_geometry_analyze_json(deep_arr.c_str(), &is_valid, nullptr, nullptr, err, sizeof(err)),
            GEO_OK
        );
        EXPECT_EQ(is_valid, 0);
        EXPECT_TRUE(std::strstr(err, "nesting_depth") != nullptr);

        size_t needed = 0;
        EXPECT_EQ(
            geo_geometry_convert_json(deep_arr.c_str(), 0, 1.0, nullptr, 0, &needed),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(std::strstr(geo_last_error(), "nesting depth") != nullptr);
    }

    // 2. Oversized GeoJSON rings, MultiPolygon parts, and non-string type rejected fast
    {
        std::string huge_ring = "{\"type\":\"Polygon\",\"coordinates\":[[";
        for (int i = 0; i < 300; ++i) {
            if (i > 0) huge_ring += ",";
            huge_ring += "[37.6,55.7]";
        }
        huge_ring += "]]}";
        int is_valid = 1;
        char err[256] = {0};
        EXPECT_EQ(
            geo_geometry_analyze_json(huge_ring.c_str(), &is_valid, nullptr, nullptr, err, sizeof(err)),
            GEO_OK
        );
        EXPECT_EQ(is_valid, 0);
        size_t needed = 0;
        EXPECT_EQ(
            geo_geometry_convert_json(huge_ring.c_str(), 0, 1.0, nullptr, 0, &needed),
            GEO_ERR_INVALID_ARG
        );

        std::string too_many_parts = "{\"type\":\"MultiPolygon\",\"coordinates\":[";
        for (int i = 0; i < 17; ++i) {
            if (i > 0) too_many_parts += ",";
            too_many_parts += "[[[0,0],[1,0],[1,1],[0,0]]]";
        }
        too_many_parts += "]}";
        EXPECT_EQ(
            geo_geometry_convert_json(too_many_parts.c_str(), 0, 1.0, nullptr, 0, &needed),
            GEO_ERR_INVALID_ARG
        );

        const char* non_string_type = "{\"type\":123,\"coordinates\":[]}";
        EXPECT_EQ(
            geo_geometry_convert_json(non_string_type, 0, 1.0, nullptr, 0, &needed),
            GEO_ERR_INVALID_ARG
        );
    }

    // 3. F512 signature validation on NFT tx and STANDARD tx rejects wrong pubkey length & non-canonical padding
    {
        const auto sk0 = make_seed(71);
        const auto sk1 = make_seed(72);
        const std::string addr0 = derive_addr(sk0);
        const std::string addr1 = derive_addr(sk1);
        const auto nft_id = make_seed(73);

        TxGuard tr;
        EXPECT_EQ(
            geo_nft_tx_new_transfer(nft_id.data(), addr0.c_str(), addr1.c_str(), 500, 1700001234ULL, &tr.tx),
            GEO_OK
        );
        // Wrong pubkey length (4 bytes != 897)
        const std::vector<uint8_t> bad_publen = {'F', '5', '1', '2', 0x00, 0x04, 0x00, 0x04, 1, 2, 3, 4, 5, 6, 7, 8};
        EXPECT_EQ(
            geo_nft_tx_set_signature(tr.tx, bad_publen.data(), bad_publen.size()),
            GEO_ERR_INVALID_ARG
        );

        // Build a valid signature then append a zero byte (non-canonical encoding)
        size_t pay_len = 0;
        EXPECT_EQ(geo_nft_tx_get_payload_to_sign(tr.tx, nullptr, 0, &pay_len), GEO_ERR_BUFFER_TOO_SMALL);
        std::vector<uint8_t> pay(pay_len);
        EXPECT_EQ(geo_nft_tx_get_payload_to_sign(tr.tx, pay.data(), pay.size(), &pay_len), GEO_OK);

        std::array<uint8_t, LIBGEO_MAX_SIGNATURE_SIZE> valid_sig{};
        size_t sig_len = 0;
        EXPECT_EQ(
            geo_sign_nft_payload(pay.data(), pay.size(), sk0.data(), sk0.size(), valid_sig.data(), valid_sig.size(), &sig_len),
            GEO_OK
        );
        // Read raw_sig length from F512 header and append trailing 0x00 padding byte
        std::vector<uint8_t> padded(valid_sig.data(), valid_sig.data() + sig_len);
        const uint16_t raw_sig_len = static_cast<uint16_t>(
            (static_cast<uint16_t>(padded[6]) << 8) | padded[7]
        );
        const uint16_t padded_raw_len = static_cast<uint16_t>(raw_sig_len + 1u);
        padded[6] = static_cast<uint8_t>((padded_raw_len >> 8) & 0xFFu);
        padded[7] = static_cast<uint8_t>(padded_raw_len & 0xFFu);
        padded.push_back(0x00);

        EXPECT_EQ(geo_nft_tx_set_signature(tr.tx, padded.data(), padded.size()), GEO_ERR_INVALID_ARG);
        EXPECT_TRUE(std::strstr(geo_last_error(), "canonical") != nullptr);

        // Same canonical check on STANDARD witness tx
        TxGuard std_tx;
        EXPECT_EQ(geo_tx_new(&std_tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(std_tx.tx, 2, 0, 1700001234ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(std_tx.tx, nft_id.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_set_input_signature(std_tx.tx, 0, padded.data(), padded.size()), GEO_ERR_INVALID_ARG);
        EXPECT_TRUE(std::strstr(geo_last_error(), "canonical") != nullptr);

        // Valid single-keygen geo_nft_tx_sign_inplace works end-to-end
        EXPECT_EQ(geo_nft_tx_sign_inplace(tr.tx, sk0.data(), sk0.size()), GEO_OK);
        int ok = 0;
        EXPECT_EQ(geo_nft_tx_verify_signature(tr.tx, &ok), GEO_OK);
        EXPECT_EQ(ok, 1);

        // fee_angles exceeding total coin supply rejected
        geo_tx_t* bad_tx = nullptr;
        EXPECT_EQ(
            geo_nft_tx_new_transfer(
                nft_id.data(), addr0.c_str(), addr1.c_str(),
                21000000LL * LIBGEO_COIN + 1LL, 1700001234ULL, &bad_tx
            ),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(bad_tx == nullptr);
        EXPECT_EQ(
            geo_nft_tx_new_burn(
                nft_id.data(), addr0.c_str(),
                21000000LL * LIBGEO_COIN + 1LL, 1700001234ULL, &bad_tx
            ),
            GEO_ERR_INVALID_ARG
        );
        EXPECT_TRUE(bad_tx == nullptr);
    }

    // 4. geo_tx_deserialize rejects non-canonical CompactSize varint
    {
        const auto sk = make_seed(74);
        const std::string addr = derive_addr(sk);
        const auto prev = make_seed(75);
        TxGuard tx;
        EXPECT_EQ(geo_tx_new(&tx.tx), GEO_OK);
        EXPECT_EQ(geo_tx_set_header(tx.tx, 2, 0, 1700000000ULL, 0), GEO_OK);
        EXPECT_EQ(geo_tx_add_input(tx.tx, prev.data(), 0, 0xFFFFFFFFu), GEO_OK);
        EXPECT_EQ(geo_tx_add_output(tx.tx, 1000, addr.c_str()), GEO_OK);
        std::vector<uint8_t> raw = serialize_tx(tx.tx);
        EXPECT_TRUE(raw.size() > 14);
        // Header is version(4) + type(1) + timestamp(8) = 13 bytes; replace inputs_count=0x01 with non-canonical 0xFD 0x01 0x00
        std::vector<uint8_t> noncanon;
        noncanon.insert(noncanon.end(), raw.begin(), raw.begin() + 13);
        noncanon.push_back(0xFD);
        noncanon.push_back(0x01);
        noncanon.push_back(0x00);
        noncanon.insert(noncanon.end(), raw.begin() + 14, raw.end());
        geo_tx_t* out = nullptr;
        EXPECT_EQ(geo_tx_deserialize(noncanon.data(), noncanon.size(), &out), GEO_ERR_INVALID_ARG);
        EXPECT_TRUE(out == nullptr);
    }

    // 5. Geometry analysis reports invalid UTF-8 in a structured error.
    {
        const std::string bad_utf8 = "{\"type\":\"\xff\xfe\"}";
        int is_valid = 1;
        char err[256] = {0};
        EXPECT_EQ(
            geo_geometry_analyze_json(bad_utf8.c_str(), &is_valid, nullptr, nullptr, err, sizeof(err)),
            GEO_OK
        );
        EXPECT_EQ(is_valid, 0);
        EXPECT_TRUE(err[0] == '{');
    }

    // 6. geo_tx_hash_from_raw returns GEO_ERR_INVALID_ARG on malformed bytes
    {
        const uint8_t junk[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        uint8_t hash[32] = {0};
        EXPECT_EQ(geo_tx_hash_from_raw(junk, sizeof(junk), hash), GEO_ERR_INVALID_ARG);
    }
}

}  // namespace

int main() {
    test_external_two_input_signing_flow();
    test_oversized_address_rejection();
    test_sign_input_inplace_validation();
    test_last_error_safety();
    test_api_version_and_recover();
    test_stage2_metadata_and_utils();
    test_stage2_keys_and_pubkey_derivation();
    test_stage2_tx_getters_and_fees();
    test_stage2_multithreaded_stress();
    test_libgeo_1_2_streaming_sha256();
    test_libgeo_1_2_message_and_nft_payload_signing();
    test_libgeo_1_2_nft_tx_helpers();
    test_libgeo_1_2_geometry();
    test_transaction_limits_and_outputs();
    test_security_hardening_regressions();

    if (g_failures != 0) {
        std::cerr << "test_libgeo: " << g_failures << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "test_libgeo: all tests passed\n";
    return EXIT_SUCCESS;
}
