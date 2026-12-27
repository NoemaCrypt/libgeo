#include "libgeo/libgeo.h"
#include "nlohmann_json.hpp"

#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Json = nlohmann::json;

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(std::string(message) + " " + geo_last_error());
}

Json convert(const Json& input, bool to_geojson, double tolerance) {
    const auto text = input.dump();
    size_t size = 0;
    check(geo_geometry_convert_json(text.c_str(), to_geojson, tolerance, nullptr, 0, &size)
          == GEO_ERR_BUFFER_TOO_SMALL && size > 1, "size probe");
    std::vector<char> buffer(size);
    check(geo_geometry_convert_json(text.c_str(), to_geojson, tolerance, buffer.data(), buffer.size(), &size)
          == GEO_OK && size == buffer.size() && buffer.back() == '\0', "conversion");
    return Json::parse(buffer.data());
}

Json native_ring(const Json& positions) {
    Json ring = Json::array();
    for (const auto& p : positions) {
        ring.push_back({{"lon_ndeg", std::llround(p[0].get<double>() * 1e9)},
                        {"lat_ndeg", std::llround(p[1].get<double>() * 1e9)}});
    }
    return ring;
}

Json parcel(const Json& positions) {
    return {{"parts", Json::array({{{"exterior", native_ring(positions)}}})}};
}

void test_tolerance() {
    // A parallel of latitude and the shortest WGS84 geodesic diverge
    // noticeably even on this 56 km edge.
    Json points = {{10, 60}, {11, 60}, {11, 60.1}, {10, 60.1}};
    const Json native = parcel(points);
    const auto coarse = convert(native, true, 1000);
    const auto fine = convert(native, true, 1);
    check(coarse["coordinates"][0].size() == 5, "coarse export");
    const auto& ring = fine["coordinates"][0];
    check(ring.size() > 5 && ring.front() == ring.back(), "subdivide geodesic and close ring");
    bool curved = false;
    for (const auto& p : ring) {
        if (std::abs(p[0].get<double>() - 10.5) < 1e-6 &&
            p[1].get<double>() > 60.0009 && p[1].get<double>() < 60.0010) curved = true;
    }
    check(curved, "midpoint follows the WGS84 geodesic");
    check(fine == convert(native, true, 0), "default tolerance is one metre");

    const auto imported = convert(coarse, false, 1);
    const auto& exterior = imported["parts"][0]["exterior"];
    check(exterior.size() > 4, "subdivide linear GeoJSON on import");
    for (const auto& p : exterior) {
        const auto lat = p["lat_ndeg"].get<int64_t>();
        check(lat == 60000000000LL || lat == 60100000000LL, "preserve straight parallels on import");
    }
    check(convert(coarse, false, 1000)["parts"][0]["exterior"] == native_ring(points),
          "coarse import preserves original vertices");

    size_t size = 0;
    check(geo_geometry_convert_json(coarse.dump().c_str(), 0, 0.001, nullptr, 0, &size)
          == GEO_ERR_INVALID_ARG && std::string(geo_last_error()).find("256") != std::string::npos,
          "reject imports beyond the native vertex budget");
    check(geo_geometry_convert_json(native.dump().c_str(), 1, 0.0001, nullptr, 0, &size)
          == GEO_ERR_INVALID_ARG, "reject out-of-range tolerances");
}

void test_antimeridian() {
    Json native = parcel({{179.9, 10}, {-179.9, 10}, {-179.9, 10.1}, {179.9, 10.1}});
    const auto split = convert(native, true, 10);
    check(split["type"] == "MultiPolygon" && split["coordinates"].size() == 2, "cut at antimeridian");
    for (const auto& polygon : split["coordinates"]) {
        const auto& ring = polygon[0];
        check(ring.size() >= 4 && ring.front() == ring.back(), "closed part");
        for (size_t i = 1; i < ring.size(); ++i)
            check(std::abs(ring[i][0].get<double>() - ring[i-1][0].get<double>()) < 1,
                  "no edge spans the map");
    }
    check(convert(split, false, 10)["parts"].size() == 2, "import split polygon");

    auto& holes = native["parts"][0]["holes"];
    holes = Json::array({native_ring({{179.95, 10.02}, {-179.95, 10.02}, {-179.95, 10.08}, {179.95, 10.08}})});
    const auto notches = convert(native, true, 10);
    check(notches["coordinates"].size() == 2, "hole does not create extra pieces");
    for (const auto& polygon : notches["coordinates"])
        check(polygon.size() == 1 && polygon[0].size() >= 9, "cut holes become notches");

    holes = Json::array({native_ring({{179.92, 10.02}, {179.96, 10.02}, {179.96, 10.08}, {179.92, 10.08}})});
    const auto intact = convert(native, true, 10);
    check(intact["coordinates"][0].size() + intact["coordinates"][1].size() == 3, "keep intact hole once");
    for (const auto& polygon : intact["coordinates"])
        if (polygon.size() == 2) check(polygon[0][0][0].get<double>() > 0, "hole in correct part");

    const auto concave = parcel({{179.9, 10}, {-179.9, 10}, {-179.9, 10.02}, {179.93, 10.02},
                                 {179.93, 10.08}, {-179.9, 10.08}, {-179.9, 10.1}, {179.9, 10.1}});
    const auto pieces = convert(concave, true, 10);
    check(pieces["coordinates"].size() == 3 && convert(pieces, false, 10)["parts"].size() == 3,
          "concave crossing produces separate components");
    for (const double side : {1.0, -1.0}) {
        const double x = side * 179.9, cut = side * 180.0;
        const auto edge = convert(parcel({{x, 10}, {cut, 10}, {cut, 10.1}, {x, 10.1}}), true, 10);
        check(edge["type"] == "Polygon", "edge on the antimeridian stays intact");
        for (const auto& p : edge["coordinates"][0])
            check(p[0].get<double>() * side > 0, "edge stays on the correct side");

        const double lat = side * 89.98;
        const auto cap = convert(parcel({{0, lat}, {120, lat}, {-120, lat}}), true, 100);
        check(cap["type"] == "Polygon" && convert(cap, false, 100)["parts"].size() == 1,
              "polar cap round trip");
        const auto meridians = parcel({{30, side * 89.99}, {-150, lat}, {-100, side * 89.985}});
        const auto polar_edge = convert(meridians, true, 1000);
        size_t pole_points = 0;
        for (const auto& p : polar_edge["coordinates"][0])
            if (p[1].get<double>() == side * 90.0) ++pole_points;
        check(pole_points == 2, "opposite meridians meet exactly at the pole");
    }
}

void test_diagnostics() {
    int valid = 1;
    char error[32] = {};
    check(geo_geometry_analyze_json(R"({"parts":[]})", &valid, nullptr, nullptr, error, sizeof(error)) == GEO_OK
          && !valid && Json::parse(error).at("code") == "part_count", "compact issue fits small buffer");
    char tiny[2] = {'?', '?'};
    check(geo_geometry_analyze_json("{}", &valid, nullptr, nullptr, tiny, sizeof(tiny)) == GEO_OK
          && !valid && tiny[0] == '\0', "no partial JSON for tiny buffers");
    char issue[256] = {};
    const char* open = R"({"type":"Polygon","coordinates":[[[0,0],[0.01,0],[0.01,0.01]]]})";
    check(geo_geometry_analyze_json(open, &valid, nullptr, nullptr, issue, sizeof(issue)) == GEO_OK
          && !valid && Json::parse(issue).at("code") == "unclosed_ring", "report open GeoJSON ring");
}
} // namespace

int main() {
    try {
        test_tolerance();
        test_antimeridian();
        test_diagnostics();
    } catch (const std::exception& e) {
        std::cerr << "test_geometry failed: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
