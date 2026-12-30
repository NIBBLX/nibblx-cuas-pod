//! F02: Multi-Node Bearing-Only Triangulation with Parallel-Ray, Ghost & Range-Outlier Rejection.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensorRay {
    pub node_x_m: f64,
    pub node_y_m: f64,
    /// Bearing in standard math radians/degrees: 0 deg = +X (East), 90 deg = +Y (North).
    pub bearing_deg: f64,
    pub sigma_deg: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TriangulatedFix {
    pub x_m: f64,
    pub y_m: f64,
    pub rms_residual_m: f64,
    pub crossing_angle_deg: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriangulationError {
    InsufficientRays,
    NonFiniteInput,
    DegenerateGeometry,
    BehindSensorGhost,
    OutOfRange,
}

pub const MIN_CROSSING_SIN: f64 = 0.08715574; // sin(5 deg)
pub const MAX_VALID_RANGE_M: f64 = 15_000.0;

/// Weighted least-squares bearing-line intersection across >=2 passive sensor nodes.
/// Strictly rejects parallel rays (<5 deg crossing), behind-node ghosts (t <= 0), and >15 km outliers.
pub fn triangulate_rays(rays: &[SensorRay]) -> Result<TriangulatedFix, TriangulationError> {
    if rays.len() < 2 {
        return Err(TriangulationError::InsufficientRays);
    }
    for r in rays {
        if !r.node_x_m.is_finite()
            || !r.node_y_m.is_finite()
            || !r.bearing_deg.is_finite()
            || !r.sigma_deg.is_finite()
            || r.sigma_deg <= 1e-4
        {
            return Err(TriangulationError::NonFiniteInput);
        }
    }

    // Check maximum pairwise crossing angle to reject nearly collinear/parallel lines
    let mut max_sin = 0.0f64;
    for i in 0..rays.len() {
        let a1 = rays[i].bearing_deg.to_radians();
        for j in (i + 1)..rays.len() {
            let a2 = rays[j].bearing_deg.to_radians();
            let s = (a1 - a2).sin().abs();
            if s > max_sin {
                max_sin = s;
            }
        }
    }
    if max_sin < MIN_CROSSING_SIN {
        return Err(TriangulationError::DegenerateGeometry);
    }

    // Normal equations: for each ray with unit normal n = (-sin(th), cos(th)),
    // minimize sum_i w_i * (n_i . (p - o_i))^2
    let mut a00 = 0.0;
    let mut a01 = 0.0;
    let mut a11 = 0.0;
    let mut b0 = 0.0;
    let mut b1 = 0.0;

    for r in rays {
        let th = r.bearing_deg.to_radians();
        let nx = -th.sin();
        let ny = th.cos();
        let w = 1.0 / (r.sigma_deg * r.sigma_deg);
        let d = nx * r.node_x_m + ny * r.node_y_m;
        a00 += w * nx * nx;
        a01 += w * nx * ny;
        a11 += w * ny * ny;
        b0 += w * nx * d;
        b1 += w * ny * d;
    }

    let det = a00 * a11 - a01 * a01;
    if !det.is_finite() || det.abs() <= 1e-12 {
        return Err(TriangulationError::DegenerateGeometry);
    }
    let x_m = (a11 * b0 - a01 * b1) / det;
    let y_m = (-a01 * b0 + a00 * b1) / det;
    if !x_m.is_finite() || !y_m.is_finite() {
        return Err(TriangulationError::DegenerateGeometry);
    }

    // Verify positive forward ray depth (no behind-sensor ghost) and valid range
    let mut res_sq = 0.0;
    for r in rays {
        let th = r.bearing_deg.to_radians();
        let ux = th.cos();
        let uy = th.sin();
        let dx = x_m - r.node_x_m;
        let dy = y_m - r.node_y_m;
        let forward_proj = dx * ux + dy * uy;
        if forward_proj <= 1.0 {
            return Err(TriangulationError::BehindSensorGhost);
        }
        let range = (dx * dx + dy * dy).sqrt();
        if range > MAX_VALID_RANGE_M {
            return Err(TriangulationError::OutOfRange);
        }
        let perp = -dx * uy + dy * ux;
        res_sq += perp * perp;
    }

    let rms_residual_m = (res_sq / (rays.len() as f64)).sqrt();
    let crossing_angle_deg = max_sin.clamp(0.0, 1.0).asin().to_degrees();
    Ok(TriangulatedFix {
        x_m,
        y_m,
        rms_residual_m,
        crossing_angle_deg,
    })
}
