#include "libgeo/libgeo.h"

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > LIBGEO_MAX_TX_SIZE + 64u) {
        return 0;
    }

    uint8_t hash32[32] = {0};
    (void)geo_tx_hash_from_raw(data, size, hash32);
    (void)geo_tx_signing_hash_from_raw(data, size, hash32);

    geo_tx_t* tx = nullptr;
    if (geo_tx_deserialize(data, size, &tx) == GEO_OK && tx != nullptr) {
        int valid = 0;
        (void)geo_tx_verify(tx, &valid);
        (void)geo_tx_hash(tx, hash32);
        (void)geo_tx_signing_hash(tx, hash32);

        size_t sz = 0;
        (void)geo_tx_serialized_size(tx, &sz);

        int64_t fee = 0;
        (void)geo_tx_estimate_min_fee(tx, &fee);

        size_t in_count = 0;
        if (geo_tx_input_count(tx, &in_count) == GEO_OK && in_count > 0) {
            uint8_t prev[32] = {0};
            uint32_t vout = 0;
            uint32_t seq = 0;
            (void)geo_tx_get_input(tx, 0, prev, &vout, &seq);
            size_t needed = 0;
            (void)geo_tx_get_input_signature(tx, 0, nullptr, 0, &needed);
            (void)geo_tx_get_input_pubkey(tx, 0, nullptr, 0, &needed);
            (void)geo_tx_get_input_signature_hash(tx, 0, hash32);
            (void)geo_tx_verify_input(tx, 0, &valid);
        }

        size_t pay_len = 0;
        if (geo_nft_tx_get_payload_to_sign(tx, nullptr, 0, &pay_len) == GEO_ERR_BUFFER_TOO_SMALL &&
            pay_len <= LIBGEO_MAX_TX_SIZE) {
            std::vector<uint8_t> pay(pay_len);
            (void)geo_nft_tx_get_payload_to_sign(tx, pay.data(), pay.size(), &pay_len);
        }
        (void)geo_nft_tx_verify_signature(tx, &valid);

        size_t json_len = 0;
        if (geo_nft_tx_inspect_json(tx, nullptr, 0, &json_len) == GEO_ERR_BUFFER_TOO_SMALL &&
            json_len <= 512u * 1024u) {
            std::vector<char> jbuf(json_len);
            (void)geo_nft_tx_inspect_json(tx, jbuf.data(), jbuf.size(), &json_len);
        }

        geo_tx_free(tx);
    }

    return 0;
}
