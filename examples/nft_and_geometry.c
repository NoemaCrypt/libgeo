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

    /* 1. Streaming SHA-256 (e.g. photo content_hash) */
    geo_sha256_ctx_t* sha = NULL;
    st = geo_sha256_new(&sha);
    if (st != GEO_OK) die("geo_sha256_new", st);
    const char* chunk1 = "photo-header-";
    const char* chunk2 = "photo-body";
    if ((st = geo_sha256_update(sha, (const uint8_t*)chunk1, strlen(chunk1))) != GEO_OK) die("update1", st);
    if ((st = geo_sha256_update(sha, (const uint8_t*)chunk2, strlen(chunk2))) != GEO_OK) die("update2", st);
    uint8_t nft_id[LIBGEO_HASH32_LEN] = {0};
    if ((st = geo_sha256_final(sha, nft_id)) != GEO_OK) die("final", st);
    geo_sha256_free(sha);

    /* 2. Offline WGS84 geometry validation & GeoJSON conversion */
    const char* parcel_json =
        "{\"parts\":[{\"exterior\":["
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37617000000},"
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37617000000}"
        "],\"holes\":[]}]}";

    int is_valid = 0;
    double area_sqm = 0.0;
    double perimeter_m = 0.0;
    char err_json[512] = {0};
    st = geo_geometry_analyze_json(parcel_json, &is_valid, &area_sqm, &perimeter_m, err_json, sizeof(err_json));
    if (st != GEO_OK || !is_valid) die("geo_geometry_analyze_json", st);
    printf("Parcel valid: area=%.2f m^2, perimeter=%.2f m\n", area_sqm, perimeter_m);

    /* 3. Offline NFT_TRANSFER build, human-readable JSON intent inspect, sign & verify */
    uint8_t sk_from[LIBGEO_PRIVATE_KEY_LEN] = {0};
    uint8_t sk_to[LIBGEO_PRIVATE_KEY_LEN] = {0};
    if ((st = geo_generate_private_key(sk_from)) != GEO_OK) die("keygen from", st);
    if ((st = geo_generate_private_key(sk_to)) != GEO_OK) die("keygen to", st);

    char addr_from[LIBGEO_ADDRESS_MAX_LEN] = {0};
    char addr_to[LIBGEO_ADDRESS_MAX_LEN] = {0};
    if ((st = geo_derive_address_from_private_key(sk_from, sizeof(sk_from), addr_from, sizeof(addr_from))) != GEO_OK) die("addr from", st);
    if ((st = geo_derive_address_from_private_key(sk_to, sizeof(sk_to), addr_to, sizeof(addr_to))) != GEO_OK) die("addr to", st);

    int64_t min_fee = 0;
    if ((st = geo_estimate_min_fee_for_size(1200, &min_fee)) != GEO_OK) die("fee", st);

    geo_tx_t* tx = NULL;
    st = geo_nft_tx_new_transfer(nft_id, addr_from, addr_to, min_fee, 1700000000ULL, &tx);
    if (st != GEO_OK) die("geo_nft_tx_new_transfer", st);

    size_t json_len = 0;
    (void)geo_nft_tx_inspect_json(tx, NULL, 0, &json_len);
    char* intent = (char*)malloc(json_len);
    if (!intent) die("malloc", GEO_ERR_INTERNAL);
    st = geo_nft_tx_inspect_json(tx, intent, json_len, &json_len);
    if (st != GEO_OK) die("geo_nft_tx_inspect_json", st);
    printf("Signing intent: %s\n", intent);
    free(intent);

    st = geo_nft_tx_sign_inplace(tx, sk_from, sizeof(sk_from));
    if (st != GEO_OK) die("geo_nft_tx_sign_inplace", st);

    int ok = 0;
    st = geo_nft_tx_verify_signature(tx, &ok);
    if (st != GEO_OK || !ok) die("geo_nft_tx_verify_signature", st);
    printf("NFT_TRANSFER signed & verified offline.\n");

    geo_tx_free(tx);
    geo_secure_zero(sk_from, sizeof(sk_from));
    geo_secure_zero(sk_to, sizeof(sk_to));
    return EXIT_SUCCESS;
}
