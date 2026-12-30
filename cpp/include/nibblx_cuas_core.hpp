#pragma once
// nibblx_cuas_core.hpp — Zero-dependency C++20 embedded bearing triangulation & 2D EKF fusion core (v2.0.0).

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace nibblx::cuas {

struct SensorRay {
    double node_x_m{0.0};
    double node_y_m{0.0};
    double bearing_deg{0.0};
    double sigma_deg{1.0};
};

struct Fix2D {
    double x_m{0.0};
    double y_m{0.0};
    double rms_residual_m{0.0};
};

inline bool triangulate_rays(const std::vector<SensorRay>& rays, Fix2D& out) noexcept {
    constexpr double kPi = 3.14159265358979323846;
    constexpr double kMinSin = 0.08715574; // sin(5 deg)
    constexpr double kMaxRangeM = 15000.0;
    if (rays.size() < 2) return false;
    for (const auto& r : rays) {
        if (!std::isfinite(r.node_x_m) || !std::isfinite(r.node_y_m) ||
            !std::isfinite(r.bearing_deg) || !std::isfinite(r.sigma_deg) || r.sigma_deg <= 1e-4) {
            return false;
        }
    }
    double max_sin = 0.0;
    for (std::size_t i = 0; i < rays.size(); ++i) {
        const double a1 = rays[i].bearing_deg * kPi / 180.0;
        for (std::size_t j = i + 1; j < rays.size(); ++j) {
            const double a2 = rays[j].bearing_deg * kPi / 180.0;
            const double s = std::fabs(std::sin(a1 - a2));
            if (s > max_sin) max_sin = s;
        }
    }
    if (max_sin < kMinSin) return false;

    double a00 = 0.0, a01 = 0.0, a11 = 0.0, b0 = 0.0, b1 = 0.0;
    for (const auto& r : rays) {
        const double th = r.bearing_deg * kPi / 180.0;
        const double nx = -std::sin(th);
        const double ny = std::cos(th);
        const double w = 1.0 / (r.sigma_deg * r.sigma_deg);
        const double d = nx * r.node_x_m + ny * r.node_y_m;
        a00 += w * nx * nx;
        a01 += w * nx * ny;
        a11 += w * ny * ny;
        b0 += w * nx * d;
        b1 += w * ny * d;
    }
    const double det = a00 * a11 - a01 * a01;
    if (!std::isfinite(det) || std::fabs(det) <= 1e-12) return false;
    const double xm = (a11 * b0 - a01 * b1) / det;
    const double ym = (-a01 * b0 + a00 * b1) / det;
    if (!std::isfinite(xm) || !std::isfinite(ym)) return false;

    double res_sq = 0.0;
    for (const auto& r : rays) {
        const double th = r.bearing_deg * kPi / 180.0;
        const double ux = std::cos(th), uy = std::sin(th);
        const double dx = xm - r.node_x_m, dy = ym - r.node_y_m;
        if (dx * ux + dy * uy <= 1.0) return false; // reject behind-node ghost
        if (std::sqrt(dx * dx + dy * dy) > kMaxRangeM) return false;
        const double perp = -dx * uy + dy * ux;
        res_sq += perp * perp;
    }
    out.x_m = xm;
    out.y_m = ym;
    out.rms_residual_m = std::sqrt(res_sq / static_cast<double>(rays.size()));
    return true;
}

inline double angular_diff_deg(double a, double b) noexcept {
    if (!std::isfinite(a) || !std::isfinite(b)) return 180.0;
    double d = std::fmod(a - b, 360.0);
    if (d > 180.0) d -= 360.0;
    if (d < -180.0) d += 360.0;
    return std::fabs(d);
}

}  // namespace nibblx::cuas
