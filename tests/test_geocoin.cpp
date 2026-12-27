#include "libgeo/libgeo.h"
#include "geocoin/core/transaction.hpp"
#include "geocoin/utils/activation_manifest.hpp"
#include "geocoin/utils/config.hpp"
#include "nlohmann_json.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

// The SDK has no NFT_CREATE constructor. Build a wire fixture with the
// production GeoCoin codec, then exercise the public inspection API.
void test_creation_metadata() {
    geocoin::core::Transaction original;
    original.version = 2;
    original.type = geocoin::core::TransactionType::NFT_CREATE;
    auto& creation = original.nft_create.emplace();
    auto& metadata = creation.metadata;
    metadata.name = "Parcel \xf0\x9f\x8c\xb3";
    metadata.description = "A\xff" "B";
    metadata.geometry.polygons.front().exterior = {{0, 0}, {0, 1000000}, {1000000, 0}};
    const auto raw = original.serialize();
    geo_tx_t* handle = nullptr;
    check(geo_tx_deserialize(raw.data(), raw.size(), &handle) == GEO_OK, geo_last_error());
    std::unique_ptr<geo_tx_t, decltype(&geo_tx_free)> tx(handle, geo_tx_free);
    size_t size = 0;
    check(geo_nft_tx_inspect_json(tx.get(), nullptr, 0, &size) == GEO_ERR_BUFFER_TOO_SMALL && size > 1,
          "NFT_CREATE inspection size");
    std::vector<char> output(size);
    check(geo_nft_tx_inspect_json(tx.get(), output.data(), output.size(), &size) == GEO_OK, geo_last_error());
    const auto info = nlohmann::json::parse(output.data());
    check(info.at("metadata").at("name") == metadata.name, "lost UTF-8 in NFT metadata");
    check(info.at("metadata").at("description") == "A\xef\xbf\xbd" "B", "missing replacement character");
    geocoin::bytes roundtrip(raw.size());
    check(geo_tx_serialize(tx.get(), roundtrip.data(), roundtrip.size(), &size) == GEO_OK &&
          size == raw.size() && roundtrip == raw, "inspection changed the transaction bytes");
}

struct Fixture {
    const std::string dir = "geocoin-test-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const std::string path = dir + "/input";
    Fixture() { check(std::filesystem::create_directory(dir), "test directory creation"); }
    ~Fixture() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(dir, ec);
    }
    void write(const std::string& data) const {
        std::ofstream out(path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out << data;
        out.close();
    }
};

void test_file_readers() {
    using geocoin::utils::read_activation_manifest;
    Fixture file;
    file.write(" = ignored\n  name =  parcel \nempty =  \nflag\n");
    const auto config = geocoin::utils::read_config_file(file.path);
    check(config.size() == 3 && config.at("name").at(0) == "parcel" &&
          config.at("empty").at(0).empty() && config.at("flag").at(0) == "1", "configuration whitespace");

    const auto manifest = [](size_t levels) {
        return "/* " + std::string(40, '[') + " */\n{\"network\":\"degree\",\"notes\":\"" +
               std::string(40, '{') + "\",\"extra\":" + std::string(levels, '[') + "0" +
               std::string(levels, ']') + "}";
    };
    auto expect_error = [&](const std::string& data, const char* part) {
        file.write(data);
        try {
            (void)read_activation_manifest(file.path);
        } catch (const std::runtime_error& e) {
            check(std::string(e.what()).find(part) != std::string::npos, "unexpected manifest diagnostic");
            return;
        }
        throw std::runtime_error("manifest limit ignored");
    };
    auto at_limit = manifest(31); // The root object is the first level.
    at_limit.resize(1024 * 1024, ' ');
    file.write(at_limit);
    check(read_activation_manifest(file.path).network == "degree", "valid manifest at both limits");
    expect_error(at_limit + " ", "maximum allowed size");
    expect_error(manifest(32), "nesting depth");
}
} // namespace

int main() {
    try {
        test_creation_metadata();
        test_file_readers();
    } catch (const std::exception& e) {
        std::cerr << "test_geocoin failed: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
