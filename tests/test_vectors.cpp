#include "libgeo/libgeo.h"
#include "nlohmann_json.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using json = nlohmann::json;

int g_failures = 0;

#define CHECK(cond, msg)                                                                  \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            std::cerr << "[VECTOR FAIL] " << __FILE__ << ":" << __LINE__ << " " << (msg)  \
                      << " (last_error=\"" << geo_last_error() << "\")\n";                \
            ++g_failures;                                                                 \
        }                                                                                 \
    } while (0)

std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2u] = kHex[(data[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = kHex[data[i] & 0x0Fu];
    }
    return out;
}

std::vector<uint8_t> from_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    if ((hex.size() % 2u) != 0) {
        return out;
    }
    out.reserve(hex.size() / 2u);
    for (size_t i = 0; i < hex.size(); i += 2u) {
        const auto byte = static_cast<uint8_t>(std::stoul(hex.substr(i, 2u), nullptr, 16));
        out.push_back(byte);
    }
    return out;
}

std::array<uint8_t, 32> make_seed(uint8_t tag) {
    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < 32; ++i) {
        seed[i] = static_cast<uint8_t>((tag * 37u + i * 13u + 7u) & 0xFFu);
    }
    return seed;
}

json build_vectors() {
    if (geo_init() != GEO_OK) {
        std::cerr << "geo_init failed\n";
        std::exit(EXIT_FAILURE);
    }

    json doc;
    doc["schema_version"] = 1;
    doc["libgeo_version"] = geo_version_string();
    doc["abi_version"] = geo_api_version();

    // 1. SHA-256 vectors
    doc["sha256"] = json::array();
    for (const std::string& input : {std::string(""), std::string("abc"), std::string("WORLD IN YOUR HAND")}) {
        uint8_t digest[32] = {0};
        geo_sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest);
        doc["sha256"].push_back({{"input", input}, {"digest_hex", to_hex(digest, 32)}});
    }

    // 2. Deterministic keys & addresses
    const auto sk0 = make_seed(1);
    const auto sk1 = make_seed(2);
    const auto sk2 = make_seed(3);
    auto key_entry = [](const std::array<uint8_t, 32>& sk) {
        uint8_t pk[LIBGEO_PUBLIC_KEY_LEN] = {0};
        size_t pk_len = 0;
        geo_derive_public_key_from_private_key(sk.data(), sk.size(), pk, sizeof(pk), &pk_len);
        uint8_t pk_hash[32] = {0};
        geo_sha256(pk, pk_len, pk_hash);
        char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
        geo_address_from_public_key(pk, pk_len, addr, sizeof(addr));
        return json{
            {"seed_hex", to_hex(sk.data(), sk.size())},
            {"pubkey_len", pk_len},
            {"pubkey_sha256", to_hex(pk_hash, 32)},
            {"address", std::string(addr)}
        };
    };
    const json k0 = key_entry(sk0);
    const json k1 = key_entry(sk1);
    const json k2 = key_entry(sk2);
    doc["keys"] = json::array({k0, k1, k2});

    // 3. Multisig
    const std::string a0 = k0["address"];
    const std::string a1 = k1["address"];
    const std::string a2 = k2["address"];
    char ms22[LIBGEO_ADDRESS_MAX_LEN] = {0};
    char ms23[LIBGEO_ADDRESS_MAX_LEN] = {0};
    const char* p22[2] = {a0.c_str(), a1.c_str()};
    const char* p23[3] = {a0.c_str(), a1.c_str(), a2.c_str()};
    geo_multisig_create(2, 2, p22, ms22, sizeof(ms22));
    geo_multisig_create(2, 3, p23, ms23, sizeof(ms23));
    doc["multisig"] = json::array({
        {{"m", 2}, {"n", 2}, {"participants", {a0, a1}}, {"address", std::string(ms22)}},
        {{"m", 2}, {"n", 3}, {"participants", {a0, a1, a2}}, {"address", std::string(ms23)}}
    });

    // 4. Fee estimates
    doc["fees"] = json::array();
    for (size_t sz : {0u, 250u, 500u, 1000u, 1501u}) {
        int64_t fee = 0;
        geo_estimate_min_fee_for_size(sz, &fee);
        doc["fees"].push_back({{"serialized_size", sz}, {"min_fee_angles", fee}});
    }

    // 5. Prefixed RPC message signature
    const std::string auth_msg = "WORLD IN YOUR HAND\nSign in with GeoCoin address: " + a0 + "\nNonce: 0123456789abcdef";
    std::array<uint8_t, LIBGEO_MAX_SIGNATURE_SIZE> sig{};
    size_t sig_len = 0;
    geo_sign_message(
        reinterpret_cast<const uint8_t*>(auth_msg.data()), auth_msg.size(),
        sk0.data(), sk0.size(), sig.data(), sig.size(), &sig_len
    );
    doc["signed_message"] = {
        {"message", auth_msg},
        {"signer_address", a0},
        {"signature_hex", to_hex(sig.data(), sig_len)}
    };

    // 6. Standard unsigned tx hashes
    geo_tx_t* std_tx = nullptr;
    geo_tx_new(&std_tx);
    geo_tx_set_header(std_tx, 2, LIBGEO_TX_TYPE_STANDARD, 1700000000ULL, 0);
    const auto prev0 = make_seed(10);
    const auto prev1 = make_seed(11);
    geo_tx_add_input(std_tx, prev0.data(), 0, 0xFFFFFFFFu);
    geo_tx_add_input(std_tx, prev1.data(), 1, 0xFFFFFFFFu);
    geo_tx_add_output(std_tx, 100000000LL, a1.c_str());
    size_t raw_len = 0;
    geo_tx_serialized_size(std_tx, &raw_len);
    std::vector<uint8_t> raw_std(raw_len);
    geo_tx_serialize(std_tx, raw_std.data(), raw_std.size(), &raw_len);
    uint8_t std_hash[32] = {0};
    uint8_t std_sighash[32] = {0};
    geo_tx_hash(std_tx, std_hash);
    geo_tx_signing_hash(std_tx, std_sighash);
    doc["standard_tx_unsigned"] = {
        {"raw_hex", to_hex(raw_std.data(), raw_std.size())},
        {"tx_hash_hex", to_hex(std_hash, 32)},
        {"signing_hash_hex", to_hex(std_sighash, 32)}
    };
    geo_tx_free(std_tx);

    // 7. NFT_TRANSFER & NFT_BURN payloads + golden verified signatures
    const auto nft_id = make_seed(99);
    geo_tx_t* tr = nullptr;
    geo_nft_tx_new_transfer(nft_id.data(), a0.c_str(), a1.c_str(), 5000, 1700001234ULL, &tr);
    size_t tr_pay_len = 0;
    geo_nft_tx_get_payload_to_sign(tr, nullptr, 0, &tr_pay_len);
    std::vector<uint8_t> tr_pay(tr_pay_len);
    geo_nft_tx_get_payload_to_sign(tr, tr_pay.data(), tr_pay.size(), &tr_pay_len);
    size_t tr_sig_len = 0;
    geo_sign_nft_payload(tr_pay.data(), tr_pay.size(), sk0.data(), sk0.size(), sig.data(), sig.size(), &tr_sig_len);
    geo_nft_tx_set_signature(tr, sig.data(), tr_sig_len);
    size_t tr_raw_len = 0;
    geo_tx_serialized_size(tr, &tr_raw_len);
    std::vector<uint8_t> tr_raw(tr_raw_len);
    geo_tx_serialize(tr, tr_raw.data(), tr_raw.size(), &tr_raw_len);
    doc["nft_transfer"] = {
        {"nft_id_hex", to_hex(nft_id.data(), 32)},
        {"from", a0},
        {"to", a1},
        {"fee", 5000},
        {"timestamp", 1700001234ULL},
        {"payload_to_sign_hex", to_hex(tr_pay.data(), tr_pay.size())},
        {"signature_hex", to_hex(sig.data(), tr_sig_len)},
        {"signed_raw_hex", to_hex(tr_raw.data(), tr_raw.size())}
    };
    geo_tx_free(tr);

    geo_tx_t* burn = nullptr;
    geo_nft_tx_new_burn(nft_id.data(), a0.c_str(), 1000, 1700001235ULL, &burn);
    size_t burn_pay_len = 0;
    geo_nft_tx_get_payload_to_sign(burn, nullptr, 0, &burn_pay_len);
    std::vector<uint8_t> burn_pay(burn_pay_len);
    geo_nft_tx_get_payload_to_sign(burn, burn_pay.data(), burn_pay.size(), &burn_pay_len);
    size_t burn_sig_len = 0;
    geo_sign_nft_payload(burn_pay.data(), burn_pay.size(), sk0.data(), sk0.size(), sig.data(), sig.size(), &burn_sig_len);
    doc["nft_burn"] = {
        {"nft_id_hex", to_hex(nft_id.data(), 32)},
        {"owner", a0},
        {"fee", 1000},
        {"timestamp", 1700001235ULL},
        {"payload_to_sign_hex", to_hex(burn_pay.data(), burn_pay.size())},
        {"signature_hex", to_hex(sig.data(), burn_sig_len)}
    };
    geo_tx_free(burn);

    // 8. WGS84 geometry
    const std::string native_geom =
        "{\"parts\":[{\"exterior\":["
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37617000000},"
        "{\"lat_ndeg\":55755000000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37618600000},"
        "{\"lat_ndeg\":55755900000,\"lon_ndeg\":37617000000}"
        "],\"holes\":[]}]}";
    int is_valid = 0;
    double area = 0.0;
    double perim = 0.0;
    geo_geometry_analyze_json(native_geom.c_str(), &is_valid, &area, &perim, nullptr, 0);
    size_t gj_len = 0;
    geo_geometry_convert_json(native_geom.c_str(), 1, 1.0, nullptr, 0, &gj_len);
    std::vector<char> gj_buf(gj_len);
    geo_geometry_convert_json(native_geom.c_str(), 1, 1.0, gj_buf.data(), gj_buf.size(), &gj_len);
    doc["geometry"] = {
        {"native_json", native_geom},
        {"geojson", std::string(gj_buf.data())},
        {"area_sqm", area},
        {"perimeter_m", perim}
    };

    return doc;
}

void verify_vectors(const json& doc) {
    CHECK(geo_init() == GEO_OK, "geo_init");
    CHECK(doc.at("abi_version").get<uint32_t>() == geo_api_version(), "abi_version");

    // SHA-256
    for (const auto& entry : doc.at("sha256")) {
        const std::string input = entry.at("input");
        uint8_t digest[32] = {0};
        CHECK(geo_sha256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest) == GEO_OK, "sha256");
        CHECK(to_hex(digest, 32) == entry.at("digest_hex").get<std::string>(), "sha256 digest mismatch");
    }

    // Keys & addresses
    for (const auto& entry : doc.at("keys")) {
        const auto sk = from_hex(entry.at("seed_hex"));
        uint8_t pk[LIBGEO_PUBLIC_KEY_LEN] = {0};
        size_t pk_len = 0;
        CHECK(geo_derive_public_key_from_private_key(sk.data(), sk.size(), pk, sizeof(pk), &pk_len) == GEO_OK, "derive pk");
        CHECK(pk_len == entry.at("pubkey_len").get<size_t>(), "pubkey_len");
        uint8_t pk_hash[32] = {0};
        CHECK(geo_sha256(pk, pk_len, pk_hash) == GEO_OK, "pk sha256");
        CHECK(to_hex(pk_hash, 32) == entry.at("pubkey_sha256").get<std::string>(), "pubkey_sha256 mismatch");
        char addr[LIBGEO_ADDRESS_MAX_LEN] = {0};
        CHECK(geo_address_from_public_key(pk, pk_len, addr, sizeof(addr)) == GEO_OK, "addr from pk");
        CHECK(std::string(addr) == entry.at("address").get<std::string>(), "address mismatch");
        int valid = 0;
        CHECK(geo_verify_address(addr, &valid) == GEO_OK && valid == 1, "verify_address");
    }

    // Multisig
    for (const auto& entry : doc.at("multisig")) {
        const auto parts = entry.at("participants").get<std::vector<std::string>>();
        std::vector<const char*> ptrs;
        for (const auto& p : parts) ptrs.push_back(p.c_str());
        char out[LIBGEO_ADDRESS_MAX_LEN] = {0};
        CHECK(geo_multisig_create(
            static_cast<uint8_t>(entry.at("m").get<int>()),
            static_cast<uint8_t>(entry.at("n").get<int>()),
            ptrs.data(), out, sizeof(out)) == GEO_OK, "multisig_create");
        CHECK(std::string(out) == entry.at("address").get<std::string>(), "multisig address mismatch");
        int valid = 0;
        CHECK(geo_multisig_verify(out, &valid) == GEO_OK && valid == 1, "multisig_verify");
    }

    // Fees
    for (const auto& entry : doc.at("fees")) {
        int64_t fee = 0;
        CHECK(geo_estimate_min_fee_for_size(entry.at("serialized_size").get<size_t>(), &fee) == GEO_OK, "fee");
        CHECK(fee == entry.at("min_fee_angles").get<int64_t>(), "fee mismatch");
    }

    // Signed message (golden verification)
    {
        const auto& sm = doc.at("signed_message");
        const std::string msg = sm.at("message");
        const auto sig = from_hex(sm.at("signature_hex"));
        int valid = 0;
        CHECK(geo_verify_message(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig.data(), sig.size(), &valid) == GEO_OK && valid == 1, "verify_message golden");
        char rec[LIBGEO_ADDRESS_MAX_LEN] = {0};
        CHECK(geo_recover_message_signer(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig.data(), sig.size(), rec, sizeof(rec)) == GEO_OK, "recover_message_signer golden");
        CHECK(std::string(rec) == sm.at("signer_address").get<std::string>(), "recovered message signer mismatch");
    }

    // Standard unsigned tx
    {
        const auto& stx = doc.at("standard_tx_unsigned");
        const auto raw = from_hex(stx.at("raw_hex"));
        uint8_t tx_hash[32] = {0};
        uint8_t sig_hash[32] = {0};
        CHECK(geo_tx_hash_from_raw(raw.data(), raw.size(), tx_hash) == GEO_OK, "tx_hash_from_raw");
        CHECK(geo_tx_signing_hash_from_raw(raw.data(), raw.size(), sig_hash) == GEO_OK, "tx_signing_hash_from_raw");
        CHECK(to_hex(tx_hash, 32) == stx.at("tx_hash_hex").get<std::string>(), "std tx hash mismatch");
        CHECK(to_hex(sig_hash, 32) == stx.at("signing_hash_hex").get<std::string>(), "std tx sighash mismatch");
    }

    // NFT_TRANSFER
    {
        const auto& tr = doc.at("nft_transfer");
        const auto id = from_hex(tr.at("nft_id_hex"));
        const std::string from = tr.at("from");
        const std::string to = tr.at("to");
        geo_tx_t* tx = nullptr;
        CHECK(geo_nft_tx_new_transfer(id.data(), from.c_str(), to.c_str(), tr.at("fee").get<int64_t>(), tr.at("timestamp").get<uint64_t>(), &tx) == GEO_OK, "new_transfer");
        size_t pay_len = 0;
        CHECK(geo_nft_tx_get_payload_to_sign(tx, nullptr, 0, &pay_len) == GEO_ERR_BUFFER_TOO_SMALL, "pay probe");
        std::vector<uint8_t> pay(pay_len);
        CHECK(geo_nft_tx_get_payload_to_sign(tx, pay.data(), pay.size(), &pay_len) == GEO_OK, "pay read");
        CHECK(to_hex(pay.data(), pay.size()) == tr.at("payload_to_sign_hex").get<std::string>(), "nft_transfer payload mismatch");

        const auto sig = from_hex(tr.at("signature_hex"));
        CHECK(geo_nft_tx_set_signature(tx, sig.data(), sig.size()) == GEO_OK, "set_sig golden");
        int ok = 0;
        CHECK(geo_nft_tx_verify_signature(tx, &ok) == GEO_OK && ok == 1, "verify nft_transfer golden");
        geo_tx_free(tx);

        const auto signed_raw = from_hex(tr.at("signed_raw_hex"));
        geo_tx_t* rt = nullptr;
        CHECK(geo_tx_deserialize(signed_raw.data(), signed_raw.size(), &rt) == GEO_OK, "deserialize signed nft_transfer");
        ok = 0;
        CHECK(geo_nft_tx_verify_signature(rt, &ok) == GEO_OK && ok == 1, "roundtrip verify nft_transfer");
        geo_tx_free(rt);
    }

    // NFT_BURN
    {
        const auto& b = doc.at("nft_burn");
        const auto id = from_hex(b.at("nft_id_hex"));
        const std::string owner = b.at("owner");
        geo_tx_t* tx = nullptr;
        CHECK(geo_nft_tx_new_burn(id.data(), owner.c_str(), b.at("fee").get<int64_t>(), b.at("timestamp").get<uint64_t>(), &tx) == GEO_OK, "new_burn");
        size_t pay_len = 0;
        CHECK(geo_nft_tx_get_payload_to_sign(tx, nullptr, 0, &pay_len) == GEO_ERR_BUFFER_TOO_SMALL, "burn pay probe");
        std::vector<uint8_t> pay(pay_len);
        CHECK(geo_nft_tx_get_payload_to_sign(tx, pay.data(), pay.size(), &pay_len) == GEO_OK, "burn pay read");
        CHECK(to_hex(pay.data(), pay.size()) == b.at("payload_to_sign_hex").get<std::string>(), "nft_burn payload mismatch");
        const auto sig = from_hex(b.at("signature_hex"));
        int ok = 0;
        CHECK(geo_verify_nft_payload_signature(pay.data(), pay.size(), sig.data(), sig.size(), &ok) == GEO_OK && ok == 1, "verify nft_burn golden");
        geo_tx_free(tx);
    }

    // Geometry
    {
        const auto& g = doc.at("geometry");
        const std::string native_json = g.at("native_json");
        int valid = 0;
        double area = 0.0;
        double perim = 0.0;
        CHECK(geo_geometry_analyze_json(native_json.c_str(), &valid, &area, &perim, nullptr, 0) == GEO_OK && valid == 1, "geometry analyze");
        CHECK(std::fabs(area - g.at("area_sqm").get<double>()) < 1e-6, "area_sqm mismatch");
        CHECK(std::fabs(perim - g.at("perimeter_m").get<double>()) < 1e-6, "perimeter_m mismatch");
        size_t gj_len = 0;
        CHECK(geo_geometry_convert_json(native_json.c_str(), 1, 1.0, nullptr, 0, &gj_len) == GEO_ERR_BUFFER_TOO_SMALL, "gj probe");
        std::vector<char> gj_buf(gj_len);
        CHECK(geo_geometry_convert_json(native_json.c_str(), 1, 1.0, gj_buf.data(), gj_buf.size(), &gj_len) == GEO_OK, "gj convert");
        CHECK(std::string(gj_buf.data()) == g.at("geojson").get<std::string>(), "geojson mismatch");
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::strcmp(argv[1], "--generate") == 0) {
        std::ofstream out(argv[2]);
        if (!out) {
            std::cerr << "Failed to open output file: " << argv[2] << "\n";
            return EXIT_FAILURE;
        }
        out << build_vectors().dump(2) << "\n";
        std::cout << "Generated golden vectors: " << argv[2] << "\n";
        return EXIT_SUCCESS;
    }

    const std::string path = (argc == 2) ? argv[1] : LIBGEO_VECTORS_PATH;
    std::ifstream in(path);
    if (!in) {
        std::cerr << "Failed to open vectors file: " << path << "\n";
        return EXIT_FAILURE;
    }
    std::stringstream ss;
    ss << in.rdbuf();
    verify_vectors(json::parse(ss.str()));

    if (g_failures != 0) {
        std::cerr << "test_vectors: " << g_failures << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "test_vectors: all golden vectors matched\n";
    return EXIT_SUCCESS;
}
