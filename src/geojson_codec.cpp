// GeoJSON import and geodesic subdivision adapted from NoemaCrypt/GeoCoin
// src/geocoin/nft/geojson_codec.cpp at vendor/geocoin/UPSTREAM_COMMIT (MIT).
// Only the antimeridian needs clipping here. Keep the SDK independent of Boost.
#include "geocoin/nft/geometry_codec.hpp"
#include "geocoin/geography/wgs84.hpp"
#include "geocoin/nft/geodesy_internal.hpp"
#include "geocoin/nft/geometry_codec_internal.hpp"
#include <GeographicLib/Geodesic.hpp>
#include <GeographicLib/GeodesicLine.hpp>
#include <algorithm>
#include <cmath>
#include <utility>

namespace geocoin::nft::coordinates {
namespace {
using detail::Json;
using detail::geometry_error;
constexpr double scale = geography::kNanodegreesPerDegree;
constexpr int64_t kPoleLat = geography::kMaxLatitude;
constexpr int64_t kDatelineLon = geography::kMaxLongitude;

struct GeoJsonImportState {
    size_t parts = 0;
    size_t rings = 0;
    size_t vertices = 0;
    size_t input_vertices = 0;
    struct ExpectedPole {
        size_t part;
        size_t ring;
        int64_t pole_lat_ndeg;
    };
    std::vector<ExpectedPole> expected_poles;
};

Point read_geojson_position(const Json& raw) {
    if (!raw.is_array() || raw.size() < 2 || raw.size() > 3 ||
        !raw[0].is_number() || !raw[1].is_number() || (raw.size() == 3 && !raw[2].is_number()))
        geometry_error("position_format", "Expected longitude, latitude and optional altitude");
    const double lon = raw[0].get<double>(), lat = raw[1].get<double>();
    if (!std::isfinite(lat) || !std::isfinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180)
        geometry_error("coordinate_range", "GeoJSON position outside WGS84 range");
    return {static_cast<int64_t>(std::llround(lat * scale)), static_cast<int64_t>(std::llround(lon * scale))};
}

Ring read_geojson_ring(const Json& array, size_t part, size_t index, GeoJsonImportState& state, double tolerance) {
    Ring ring = detail::read_positions(array, part, index, read_geojson_position);
    if (ring.size() < kMinRingVertices + 1 || ring.front() != ring.back())
        geometry_error("unclosed_ring", "GeoJSON linear rings must be closed and contain at least four positions", part, index);
    ring.pop_back();
    detail::count_vertices(ring, part, index, state.input_vertices);

    // Strip RFC 7946 antimeridian-pole closure bridges:
    // (lat, ±180) -> (pole, ±180) -> (pole, ∓180) -> (lat, ∓180).
    // Leave both antimeridian endpoints in place so incident edges stay uncut;
    // the zero-length bridge (lat, ±180) -> (lat, ∓180) collapses physically below.
    while (ring.size() >= 4) {
        bool stripped = false;
        const size_t n = ring.size();
        for (size_t i = 0; i < n; ++i) {
            const Point& p0 = ring[i];
            const Point& p1 = ring[(i + 1) % n];
            const Point& p2 = ring[(i + 2) % n];
            const Point& p3 = ring[(i + 3) % n];
            if (std::abs(p0.lon_ndeg) == kDatelineLon &&
                std::abs(p0.lat_ndeg) < kPoleLat &&
                std::abs(p1.lat_ndeg) == kPoleLat &&
                p1.lon_ndeg == p0.lon_ndeg &&
                p2.lat_ndeg == p1.lat_ndeg &&
                p2.lon_ndeg == -p0.lon_ndeg &&
                p3.lat_ndeg == p0.lat_ndeg &&
                p3.lon_ndeg == -p0.lon_ndeg) {
                state.expected_poles.push_back({part, index, p1.lat_ndeg});
                Ring next_ring;
                next_ring.reserve(n - 2);
                const size_t skip1 = (i + 1) % n;
                const size_t skip2 = (i + 2) % n;
                for (size_t k = 0; k < n; ++k) {
                    const size_t idx = (i + 3 + k) % n;
                    if (idx == skip1 || idx == skip2) continue;
                    next_ring.push_back(ring[idx]);
                }
                ring = std::move(next_ring);
                stripped = true;
                break;
            }
        }
        if (!stripped) break;
    }

    if (ring.size() >= kMinRingVertices) {
        Ring refined;
        auto physical = [](Point point) {
            if (std::abs(point.lat_ndeg) == kPoleLat) point.lon_ndeg = 0;
            if (point.lon_ndeg == kDatelineLon) point.lon_ndeg = -kDatelineLon;
            return point;
        };
        auto append = [&](Point point) {
            if (refined.empty() || physical(refined.back()) != physical(point)) refined.push_back(point);
            if (refined.size() + state.vertices > kMaxGeometryVertices)
                geometry_error("import_resolution", "GeoJSON approximation exceeds 256 vertices. Increase tolerance_m", part, index);
        };
        for (size_t edge = 0; edge < ring.size(); ++edge) {
            const Point a = ring[edge], b = ring[(edge + 1) % ring.size()];
            if (physical(a) == physical(b)) continue;
            if (std::abs(a.lon_ndeg - b.lon_ndeg) > kDatelineLon &&
                std::abs(a.lat_ndeg) != kPoleLat && std::abs(b.lat_ndeg) != kPoleLat)
                geometry_error("uncut_antimeridian", "Cut GeoJSON edges at the antimeridian before importing", part, index, edge);
            // Snap pole endpoint longitude on meridian edges so linear
            // longitude interpolation tracks the exact meridian.
            Point edge_start = a, edge_finish = b;
            if (std::abs(edge_start.lat_ndeg) == kPoleLat && std::abs(edge_finish.lat_ndeg) < kPoleLat) {
                edge_start.lon_ndeg = edge_finish.lon_ndeg;
            } else if (std::abs(edge_finish.lat_ndeg) == kPoleLat && std::abs(edge_start.lat_ndeg) < kPoleLat) {
                edge_finish.lon_ndeg = edge_start.lon_ndeg;
            }
            auto split = [&](auto&& self, Point start, Point finish, unsigned depth) -> void {
                const auto line = GeographicLib::Geodesic::WGS84().InverseLine(start.lat_ndeg / scale, start.lon_ndeg / scale,
                    finish.lat_ndeg / scale, finish.lon_ndeg / scale);
                double deviation = 0;
                for (double fraction : {0.25, 0.5, 0.75}) {
                    const double lat = (start.lat_ndeg + (finish.lat_ndeg - start.lat_ndeg) * fraction) / scale;
                    const double lon = (start.lon_ndeg + (finish.lon_ndeg - start.lon_ndeg) * fraction) / scale;
                    double along, projected_lat, projected_lon, distance;
                    GeographicLib::Geodesic::WGS84().Inverse(start.lat_ndeg / scale, start.lon_ndeg / scale, lat, lon, along);
                    line.Position(std::min(along, line.Distance()), projected_lat, projected_lon);
                    GeographicLib::Geodesic::WGS84().Inverse(lat, lon, projected_lat, projected_lon, distance);
                    deviation = std::max(deviation, distance);
                }
                if (deviation <= tolerance) append(start);
                else {
                    if (depth >= 32) geometry_error("import_convergence", "GeoJSON approximation did not converge", part, index, edge);
                    const Point middle{(start.lat_ndeg + finish.lat_ndeg) / 2, (start.lon_ndeg + finish.lon_ndeg) / 2};
                    self(self, start, middle, depth + 1);
                    self(self, middle, finish, depth + 1);
                }
            };
            split(split, edge_start, edge_finish, 0);
        }
        if (refined.size() > 1 && physical(refined.front()) == physical(refined.back())) refined.pop_back();
        ring = std::move(refined);
    }
    detail::count_vertices(ring, part, index, state.vertices);
    return ring;
}

double unwrap(double longitude, double reference) {
    while (longitude - reference > 180) longitude -= 360;
    while (longitude - reference < -180) longitude += 360;
    return longitude;
}
struct Position { double lon, lat; };
std::vector<Position> densify(const Ring& ring, bool hole, double tolerance, size_t& budget) {
    std::vector<Position> result;
    if (ring.empty()) return result;
    // Start at a non-pole vertex so meridian transitions entering/leaving any
    // pole vertex carry the true incoming longitude rather than canonical lon 0.
    size_t start_idx = 0;
    while (start_idx < ring.size() && std::abs(ring[start_idx].lat_ndeg) == kPoleLat) {
        ++start_idx;
    }
    if (start_idx == ring.size()) return result;
    // Canonical exteriors run counterclockwise, holes clockwise.
    auto turns_right = [hole](double pole) { return pole > 0.0 ? hole : !hole; };
    auto append = [&](Position p) {
        if (++budget > 65536)
            geometry_error("export_limit", "Too many display positions. Increase tolerance_m");
        result.push_back(p);
    };
    append({ring[start_idx].lon_ndeg / scale, ring[start_idx].lat_ndeg / scale});
    for (size_t step = 0; step < ring.size(); ++step) {
        const auto& a = ring[(start_idx + step) % ring.size()];
        const auto& b = ring[(start_idx + step + 1) % ring.size()];
        const bool a_pole = std::abs(a.lat_ndeg) == kPoleLat;
        const bool b_pole = std::abs(b.lat_ndeg) == kPoleLat;
        if (a_pole && b_pole) continue;
        if (!a_pole && b_pole) {
            // Exact meridian transition into a pole vertex.
            append({result.back().lon, b.lat_ndeg / scale});
            continue;
        }
        if (a_pole && !b_pole) {
            // Exact transition along the pole latitude to the outgoing meridian,
            // moving in the direction that keeps the ring interior on the proper side.
            const Position first = result.back();
            const bool move_right = turns_right(first.lat);
            double b_lon = b.lon_ndeg / scale;
            if (std::abs(std::remainder(b_lon - first.lon, 360.0)) < 1e-12) {
                b_lon = first.lon;
            } else if (move_right) {
                while (b_lon <= first.lon) b_lon += 360.0;
                while (b_lon - 360.0 > first.lon) b_lon -= 360.0;
            } else {
                while (b_lon >= first.lon) b_lon -= 360.0;
                while (b_lon + 360.0 < first.lon) b_lon += 360.0;
            }
            if (b_lon != first.lon) {
                append({b_lon, first.lat});
            }
            append({b_lon, b.lat_ndeg / scale});
            continue;
        }
        // Opposite meridians meet at a pole, which need not be the
        // midpoint. Represent both meridians exactly at every tolerance.
        if (std::abs(a.lon_ndeg - b.lon_ndeg) == kDatelineLon) {
            const double pole = a.lat_ndeg + b.lat_ndeg > 0 ? 90.0 : -90.0;
            const double next_lon = result.back().lon + (turns_right(pole) ? 180.0 : -180.0);
            append({result.back().lon, pole});
            append({next_lon, pole});
            append({next_lon, b.lat_ndeg / scale});
            continue;
        }
        const auto line = GeographicLib::Geodesic::WGS84().InverseLine(a.lat_ndeg / scale, a.lon_ndeg / scale,
            b.lat_ndeg / scale, b.lon_ndeg / scale);
        const Position first = result.back();
        const Position last{unwrap(b.lon_ndeg / scale, first.lon), b.lat_ndeg / scale};
        auto split = [&](auto&& self, double sa, Position pa, double sb, Position pb, unsigned depth) -> void {
            double deviation = 0;
            Position middle{};
            for (double fraction : {0.25, 0.5, 0.75}) {
                double lat, lon, distance;
                line.Position(sa + (sb - sa) * fraction, lat, lon);
                const double linear_lon = pa.lon + (pb.lon - pa.lon) * fraction;
                lon = unwrap(lon, linear_lon);
                GeographicLib::Geodesic::WGS84().Inverse(lat, lon,
                    pa.lat + (pb.lat - pa.lat) * fraction, linear_lon, distance);
                deviation = std::max(deviation, distance);
                if (fraction == 0.5) middle = {lon, lat};
            }
            if (deviation <= tolerance && sb - sa < 1'000'000) {
                append(pb);
            } else if (depth >= 48) {
                geometry_error("export_convergence", "GeoJSON subdivision did not reach the requested tolerance");
            } else {
                self(self, sa, pa, (sa + sb) / 2, middle, depth + 1);
                self(self, (sa + sb) / 2, middle, sb, pb, depth + 1);
            }
        };
        split(split, 0, first, line.Distance(), last, 0);
    }
    return result;
}

void read_geojson(const Json& value, size_t depth, double tolerance, GeoJsonImportState& state, Geometry& out) {
    if (depth > 1) geometry_error("geojson_format", "Nested Features are invalid");
    if (!value.is_object() || !value.contains("type") || !value["type"].is_string() || value.contains("crs"))
        geometry_error("geojson_format", "Expected RFC7946 GeoJSON in WGS84 longitude/latitude");
    const auto& type = value["type"].get_ref<const std::string&>();
    if (type == "Feature") {
        if (!value.contains("geometry")) geometry_error("geojson_format", "Feature has no geometry");
        read_geojson(value["geometry"], depth + 1, tolerance, state, out);
        return;
    }
    if ((type != "Polygon" && type != "MultiPolygon") || !value.contains("coordinates") || !value["coordinates"].is_array())
        geometry_error("geojson_type", "Only Polygon and MultiPolygon are supported for parcels");
    const bool is_multi = (type == "MultiPolygon");
    const size_t part_add = is_multi ? value["coordinates"].size() : 1;
    if (part_add == 0 || state.parts + part_add > kMaxGeometryParts)
        geometry_error("part_count", "GeoJSON needs 1..16 polygon parts");
    auto read_polygon = [&](const Json& raw) {
        const size_t part_index = state.parts++;
        if (!raw.is_array() || raw.empty())
            geometry_error("ring_count", "GeoJSON polygon needs exterior and optional holes", part_index);
        if (raw.size() > kMaxGeometryRings - state.rings)
            geometry_error("ring_count", "GeoJSON exceeds 64 rings", part_index);
        Polygon polygon;
        for (size_t r = 0; r < raw.size(); ++r) {
            ++state.rings;
            auto ring = read_geojson_ring(raw[r], part_index, r, state, tolerance);
            if (r == 0) polygon.exterior = std::move(ring);
            else polygon.holes.push_back(std::move(ring));
        }
        out.polygons.push_back(std::move(polygon));
    };
    if (is_multi) {
        for (const auto& raw : value["coordinates"]) read_polygon(raw);
    } else {
        read_polygon(value["coordinates"]);
    }
}
} // namespace

Geometry geometry_from_geojson(const Json& value, double tolerance) {
    const detail::NearestRounding rounding;
    if (!std::isfinite(tolerance) || tolerance < 0.001 || tolerance > 1000)
        geometry_error("import_tolerance", "tolerance_m must be between 0.001 and 1000 metres");
    Geometry result;
    result.polygons.clear();
    GeoJsonImportState state;
    read_geojson(value, 0, tolerance, state, result);
    if (state.expected_poles.empty()) return detail::validated_geometry(std::move(result));
    auto validated = detail::validated_geometry(result);
    for (const auto& expected : state.expected_poles) {
        const Ring& ring = expected.ring == 0
            ? result.polygons[expected.part].exterior
            : result.polygons[expected.part].holes[expected.ring - 1];
        if (locate_point(ring, {expected.pole_lat_ndeg, 0}) != PointLocation::inside) {
            geometry_error("pole_closure",
                "GeoJSON antimeridian-pole closure does not match the ring's smaller interior",
                expected.part, expected.ring);
        }
    }
    return validated;
}

namespace {
// Work in nanodegrees so that the two representations of each cut have
// exactly the same latitude and outputs keep the native coordinate precision.
constexpr int64_t kTurn = 2 * kDatelineLon;
using Paths = std::vector<Ring>;

Point quantize(Position pos) {
    return {std::llround(pos.lat * scale), std::llround(pos.lon * scale)};
}

void append_segment(Paths& paths, Point a, Point b, int64_t shift) {
    if (a == b) return;
    a.lon_ndeg -= shift;
    b.lon_ndeg -= shift;
    if (paths.empty() || paths.back().back() != a) paths.push_back({a});
    paths.back().push_back(b);
}

// The input longitude is continuous along each edge and changes by at most
// one turn. An edge on the cut belongs to the side with material on its left.
void cut_segment(Paths& paths, Point a, Point b) {
    const int64_t left = std::min(a.lon_ndeg, b.lon_ndeg);
    const int64_t shift = kTurn * static_cast<int64_t>(std::floor(
        static_cast<double>(left + kDatelineLon) / kTurn));
    const int64_t cut = shift + kDatelineLon;
    if (a.lon_ndeg == b.lon_ndeg && left == shift - kDatelineLon && a.lat_ndeg < b.lat_ndeg) {
        append_segment(paths, a, b, shift - kTurn);
    } else if (std::max(a.lon_ndeg, b.lon_ndeg) <= cut) {
        append_segment(paths, a, b, shift);
    } else {
        const double fraction = static_cast<double>(cut - a.lon_ndeg) / (b.lon_ndeg - a.lon_ndeg);
        const Point middle{std::llround(a.lat_ndeg + fraction * (b.lat_ndeg - a.lat_ndeg)), cut};
        append_segment(paths, a, middle, a.lon_ndeg < cut ? shift : shift + kTurn);
        append_segment(paths, middle, b, b.lon_ndeg < cut ? shift : shift + kTurn);
    }
}

// A hole crossing the cut becomes a notch. Sort the open ends of ALL rings
// together so that concave shapes can produce several disconnected exteriors.
void close_paths(Paths& paths, Paths& exteriors) {
    std::vector<size_t> next(paths.size(), paths.size());
    for (const auto side : {-kDatelineLon, kDatelineLon}) {
        std::vector<size_t> starts, ends;
        for (size_t i = 0; i < paths.size(); ++i) {
            if (paths[i].front().lon_ndeg == side) starts.push_back(i);
            if (paths[i].back().lon_ndeg == side) ends.push_back(i);
        }
        if (starts.size() != ends.size())
            geometry_error("export_cut", "Unbalanced antimeridian intersections");
        std::sort(starts.begin(), starts.end(), [&](size_t a, size_t b) {
            return paths[a].front().lat_ndeg < paths[b].front().lat_ndeg;
        });
        std::sort(ends.begin(), ends.end(), [&](size_t a, size_t b) {
            return paths[a].back().lat_ndeg < paths[b].back().lat_ndeg;
        });
        for (size_t i = 0; i < ends.size(); ++i) next[ends[i]] = starts[i];
    }
    for (size_t i = 0; i < paths.size(); ++i) {
        if (paths[i].empty()) continue;
        Ring ring;
        size_t j = i;
        do {
            if (j >= paths.size() || paths[j].empty())
                geometry_error("export_cut", "Cannot join antimeridian intersections");
            const auto start = !ring.empty() && ring.back() == paths[j].front() ? 1 : 0;
            ring.insert(ring.end(), paths[j].begin() + start, paths[j].end());
            paths[j].clear();
            j = next[j];
        } while (j != i);
        if (ring.back() != ring.front()) ring.push_back(ring.front());
        if (ring.size() < 4) geometry_error("export_cut", "Degenerate antimeridian part");
        exteriors.push_back(std::move(ring));
    }
}

// Cut pieces are now planar. Locate the first vertex of an uncut hole to
// decide which of the possibly disconnected exterior pieces owns it.
bool contains(const Ring& ring, Point p) {
    bool inside = false;
    for (size_t i = 1; i < ring.size(); ++i) {
        const auto& a = ring[i - 1];
        const auto& b = ring[i];
        if ((a.lat_ndeg > p.lat_ndeg) == (b.lat_ndeg > p.lat_ndeg)) continue;
        const double t = static_cast<double>(p.lat_ndeg - a.lat_ndeg) / (b.lat_ndeg - a.lat_ndeg);
        if (p.lon_ndeg < a.lon_ndeg + t * (b.lon_ndeg - a.lon_ndeg)) inside = !inside;
    }
    return inside;
}

Json positions_json(const Ring& ring) {
    Json points = Json::array();
    for (const auto& p : ring) points.push_back({p.lon_ndeg / scale, p.lat_ndeg / scale});
    return points;
}

void export_polygon(const Polygon& part, double tolerance, size_t& budget, Json& output) {
    Paths open, exteriors, holes;
    bool north = false, south = false;
    auto add_ring = [&](const Ring& ring, bool hole) {
        const auto positions = densify(ring, hole, tolerance, budget);
        Paths pieces;
        for (size_t i = 1; i < positions.size(); ++i)
            cut_segment(pieces, quantize(positions[i - 1]), quantize(positions[i]));
        if (pieces.empty()) geometry_error("empty_export", "Empty display ring");
        if (pieces.size() > 1 && pieces.front().front() == pieces.back().back()) {
            auto& last = pieces.back();
            last.insert(last.end(), pieces.front().begin() + 1, pieces.front().end());
            pieces.front() = std::move(last);
            pieces.pop_back();
        }
        if (pieces.size() == 1 && pieces[0].front() == pieces[0].back()) {
            (hole ? holes : exteriors).push_back(std::move(pieces[0]));
            return;
        }
        if (std::abs(positions.back().lon - positions.front().lon) > 180) {
            if (locate_point(ring, {kPoleLat, 0}) != PointLocation::outside) north = !north;
            else south = !south;
        }
        for (auto& piece : pieces) open.push_back(std::move(piece));
    };
    add_ring(part.exterior, false);
    for (const auto& hole : part.holes) add_ring(hole, true);

    // A polar cap closes along the map boundary unless a hole removes the pole.
    if (north) open.push_back({{kPoleLat, kDatelineLon}, {kPoleLat, -kDatelineLon}});
    if (south) open.push_back({{-kPoleLat, -kDatelineLon}, {-kPoleLat, kDatelineLon}});
    close_paths(open, exteriors);
    const size_t base = output.size();
    for (const auto& exterior : exteriors) output.push_back(Json::array({positions_json(exterior)}));
    for (const auto& hole : holes) {
        const auto it = std::find_if(exteriors.begin(), exteriors.end(), [&](const Ring& outer) {
            return contains(outer, hole.front());
        });
        if (it == exteriors.end()) geometry_error("export_cut", "Cannot place hole in display geometry");
        output[base + static_cast<size_t>(it - exteriors.begin())].push_back(positions_json(hole));
    }
}
} // namespace

Json geometry_to_geojson(const Geometry& geometry, double tolerance) {
    const detail::NearestRounding rounding;
    if (!std::isfinite(tolerance) || tolerance < 0.001 || tolerance > 1000)
        geometry_error("export_tolerance", "tolerance_m must be between 0.001 and 1000 metres");
    // Both input codecs return validated, canonically oriented geometry.
    Json output = Json::array();
    size_t budget = 0;
    for (const auto& part : geometry.polygons) export_polygon(part, tolerance, budget, output);
    if (output.empty()) geometry_error("empty_export", "GeoJSON clipping produced no area");
    if (output.size() == 1) return {{"type", "Polygon"}, {"coordinates", std::move(output.front())}};
    return {{"type", "MultiPolygon"}, {"coordinates", std::move(output)}};
}
} // namespace geocoin::nft::coordinates
