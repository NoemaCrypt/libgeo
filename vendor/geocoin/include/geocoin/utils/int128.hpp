#pragma once

#include <cstdint>

#if defined(__SIZEOF_INT128__)

namespace geocoin {

using int128_t = __int128;
using uint128_t = unsigned __int128;

inline long double to_long_double(int128_t value) {
    return static_cast<long double>(value);
}

} // namespace geocoin

#else

#include "geocoin/utils/u64_math.hpp"
#include <compare>

namespace geocoin {

// Portable 128-bit unsigned/non-negative integer fallback for compilers without
// __int128 (e.g. MSVC). Supports the exact arithmetic and comparisons used by
// GeoCoin NFT cadastral area checks without overflow.
struct uint128_t {
    uint64_t hi = 0;
    uint64_t lo = 0;

    constexpr uint128_t() = default;
    constexpr uint128_t(uint64_t value) : hi(0), lo(value) {}
    constexpr uint128_t(uint64_t hi_part, uint64_t lo_part) : hi(hi_part), lo(lo_part) {}

    constexpr auto operator<=>(const uint128_t&) const = default;
    constexpr bool operator==(const uint128_t&) const = default;

    constexpr uint128_t operator-(const uint128_t& rhs) const {
        const uint64_t new_lo = lo - rhs.lo;
        const uint64_t borrow = (lo < rhs.lo) ? 1u : 0u;
        return uint128_t{hi - rhs.hi - borrow, new_lo};
    }

    constexpr uint128_t operator+(const uint128_t& rhs) const {
        const uint64_t new_lo = lo + rhs.lo;
        const uint64_t carry = (new_lo < lo) ? 1u : 0u;
        return uint128_t{hi + rhs.hi + carry, new_lo};
    }

    uint128_t operator*(uint64_t rhs) const {
        const utils::U128Parts low_prod = utils::mul_u64_wide(lo, rhs);
        const utils::U128Parts hi_prod = utils::mul_u64_wide(hi, rhs);
        return uint128_t{low_prod.hi + hi_prod.lo, low_prod.lo};
    }
};

using int128_t = uint128_t;

inline long double to_long_double(const uint128_t& value) {
    constexpr long double kTwoPow64 = 18446744073709551616.0L;
    return static_cast<long double>(value.hi) * kTwoPow64 + static_cast<long double>(value.lo);
}

} // namespace geocoin

#endif
