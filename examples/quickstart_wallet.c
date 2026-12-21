#include "libgeo/libgeo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char* step, geo_status_t st) {
    fprintf(stderr, "ERROR in %s: %s (%s)\n", step, geo_strerror(st), geo_last_error());
    exit(EXIT_FAILURE);
}

int main(void) {
    geo_status_t st = geo_init();
    if (st != GEO_OK) die("geo_init", st);

    printf("libgeo %s (ABI v%u)\n", geo_version_string(), geo_api_version());

    /* 1. Generate a fresh 32-byte private key seed and derive pubkey + address */
    uint8_t sk[LIBGEO_PRIVATE_KEY_LEN] = {0};
    st = geo_generate_private_key(sk);
    if (st != GEO_OK) die("geo_generate_private_key", st);

    uint8_t pk[LIBGEO_PUBLIC_KEY_LEN] = {0};
    size_t pk_written = 0;
    st = geo_derive_public_key_from_private_key(sk, sizeof(sk), pk, sizeof(pk), &pk_written);
    if (st != GEO_OK) die("geo_derive_public_key_from_private_key", st);

    char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
    st = geo_address_from_public_key(pk, pk_written, addr, sizeof(addr));
    if (st != GEO_OK) die("geo_address_from_public_key", st);
    printf("Address: %s (pubkey %zu bytes)\n", addr, pk_written);

    /* 2. Sign an auth challenge matching GeoCoin RPC signmessage/verifysignature */
    const char* challenge = "WORLD IN YOUR HAND\nSign in\nNonce: 0123456789abcdef";
    uint8_t sig[LIBGEO_MAX_SIGNATURE_SIZE] = {0};
    size_t sig_written = 0;
    st = geo_sign_message(
        (const uint8_t*)challenge, strlen(challenge),
        sk, sizeof(sk),
        sig, sizeof(sig), &sig_written
    );
    if (st != GEO_OK) die("geo_sign_message", st);

    int valid = 0;
    st = geo_verify_message((const uint8_t*)challenge, strlen(challenge), sig, sig_written, &valid);
    if (st != GEO_OK || !valid) die("geo_verify_message", st);

    char recovered[LIBGEO_ADDRESS_MAX_LEN] = {0};
    st = geo_recover_message_signer((const uint8_t*)challenge, strlen(challenge), sig, sig_written, recovered, sizeof(recovered));
    if (st != GEO_OK || strcmp(addr, recovered) != 0) die("geo_recover_message_signer", st);
    printf("Message signature verified (%zu bytes, recovered matches)\n", sig_written);

    /* 3. Wipe sensitive key material */
    geo_secure_zero(sk, sizeof(sk));
    return EXIT_SUCCESS;
}
