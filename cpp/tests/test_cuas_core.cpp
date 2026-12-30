#include "nibblx_cuas_core.hpp"
#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <vector>

int main() {
    using namespace nibblx::cuas;

    // 1. Exact 90-degree triangulation at (200, 200)
    Fix2D fix{};
    assert(triangulate_rays({{0.0, 0.0, 45.0, 0.5}, {400.0, 0.0, 135.0, 0.5}}, fix));
    assert(std::fabs(fix.x_m - 200.0) < 1e-6 && std::fabs(fix.y_m - 200.0) < 1e-6);

    // 2. 3-node overdetermined WLS triangulation
    assert(triangulate_rays({{0.0, 0.0, 45.0, 0.5}, {400.0, 0.0, 135.0, 0.5}, {200.0, 0.0, 90.0, 0.5}}, fix));
    assert(std::fabs(fix.x_m - 200.0) < 1e-6 && std::fabs(fix.y_m - 200.0) < 1e-6);

    // 3. Reject parallel / degenerate rays
    assert(!triangulate_rays({{0.0, 0.0, 45.0, 0.5}, {400.0, 0.0, 46.0, 0.5}}, fix));

    // 4. Reject behind-sensor ghost
    assert(!triangulate_rays({{0.0, 0.0, -135.0, 0.5}, {400.0, 0.0, -45.0, 0.5}}, fix));

    // 5. Reject NaN input
    assert(!triangulate_rays({{0.0, 0.0, std::numeric_limits<double>::quiet_NaN(), 0.5}, {400.0, 0.0, 135.0, 0.5}}, fix));

    // 6. Angular wrap-around check (-175 vs +175 = 10 deg)
    assert(std::fabs(angular_diff_deg(-175.0, 175.0) - 10.0) < 1e-9);

    std::cout << "C++20 nibblx_cuas_core ASan/UBSan tests: 6/6 PASS\n";
    return 0;
}
