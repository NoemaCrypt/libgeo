#include "libgeo/libgeo.h"

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 131072u) {
        return 0;
    }

    // Split input: first byte chooses mode/split length
    const size_t split = static_cast<size_t>(data[0]) % size;
    const uint8_t* a = data + 1;
    const size_t a_len = (split > 0) ? split : 0;
    const size_t rem = size - 1u;
    const size_t safe_a = (a_len <= rem) ? a_len : rem;
    const uint8_t* b = a + safe_a;
    const size_t b_len = rem - safe_a;

    // 1. Address / multisig verification with NUL-terminated copy
    if (rem <= 2048u) {
        std::string text(reinterpret_cast<const char*>(a), rem);
        int valid = 0;
        (void)geo_verify_address(text.c_str(), &valid);
        (void)geo_multisig_verify(text.c_str(), &valid);
    }

    // 2. Message & NFT payload verification + signer recovery
    if (safe_a <= LIBGEO_MAX_SIGNED_MESSAGE_LEN && b_len > 0 && b_len <= LIBGEO_MAX_SIGNATURE_SIZE) {
        int valid = 0;
        char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
        (void)geo_verify_message(a, safe_a, b, b_len, &valid);
        (void)geo_recover_message_signer(a, safe_a, b, b_len, addr, sizeof(addr));
        if (safe_a > 0) {
            (void)geo_verify_nft_payload_signature(a, safe_a, b, b_len, &valid);
            (void)geo_recover_nft_payload_signer(a, safe_a, b, b_len, addr, sizeof(addr));
        }
    }

    // 3. Raw digest verification when enough bytes exist
    if (rem >= 33u && (rem - 32u) <= LIBGEO_MAX_SIGNATURE_SIZE) {
        int valid = 0;
        char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
        (void)geo_verify_signed_message(a, a + 32, rem - 32u, &valid);
        (void)geo_recover_signer_address(a, a + 32, rem - 32u, addr, sizeof(addr));
    }

    return 0;
}
