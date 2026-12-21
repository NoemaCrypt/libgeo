#include "libgeo/libgeo.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65536u) {
        return 0;
    }

    std::string json_str(reinterpret_cast<const char*>(data), size);

    int is_valid = 0;
    double area = 0.0;
    double perim = 0.0;
    char err[512] = {0};
    (void)geo_geometry_analyze_json(json_str.c_str(), &is_valid, &area, &perim, err, sizeof(err));

    size_t needed = 0;
    if (geo_geometry_convert_json(json_str.c_str(), 1, 1.0, nullptr, 0, &needed) == GEO_ERR_BUFFER_TOO_SMALL &&
        needed <= 512u * 1024u) {
        std::vector<char> out(needed);
        (void)geo_geometry_convert_json(json_str.c_str(), 1, 1.0, out.data(), out.size(), &needed);
    }

    needed = 0;
    if (geo_geometry_convert_json(json_str.c_str(), 0, 1.0, nullptr, 0, &needed) == GEO_ERR_BUFFER_TOO_SMALL &&
        needed <= 512u * 1024u) {
        std::vector<char> out(needed);
        (void)geo_geometry_convert_json(json_str.c_str(), 0, 1.0, out.data(), out.size(), &needed);
    }

    return 0;
}
