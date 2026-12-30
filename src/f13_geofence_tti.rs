//! F13: Protected-Asset Geofencing (Concentric + Polygon) & Closest Point of Approach / Time-to-Impact (TTI).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeofenceZone {
    GreenOuter,
    AmberWarning,
    RedRestricted,
}

impl GeofenceZone {
    pub fn as_label(self) -> &'static str {
        match self {
            GeofenceZone::GreenOuter => "GREEN",
            GeofenceZone::AmberWarning => "AMBER",
            GeofenceZone::RedRestricted => "RED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProtectedAsset {
    pub name: String,
    pub center_x_m: f64,
    pub center_y_m: f64,
    pub red_radius_m: f64,
    pub amber_radius_m: f64,
    /// Optional custom polygon vertices (x_m, y_m) defining an irregular Red No-Fly Zone.
    pub red_polygon: Vec<(f64, f64)>,
}

impl ProtectedAsset {
    pub fn new(name: &str, center_x_m: f64, center_y_m: f64, red_radius_m: f64, amber_radius_m: f64) -> Self {
        Self {
            name: name.to_string(),
            center_x_m,
            center_y_m,
            red_radius_m: red_radius_m.max(10.0),
            amber_radius_m: amber_radius_m.max(red_radius_m + 50.0),
            red_polygon: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeofenceAssessment {
    pub zone: GeofenceZone,
    pub range_to_asset_m: f64,
    pub cpa_distance_m: f64,
    pub time_to_cpa_s: f64,
    /// Estimated seconds until entering the Red zone (`Some(0.0)` if already inside, `None` if not closing).
    pub time_to_red_breach_s: Option<f64>,
    pub closing_speed_mps: f64,
}

/// Ray-casting point-in-polygon check (handles arbitrary non-convex no-fly zones, zero div-by-zero).
pub fn point_in_polygon(px: f64, py: f64, poly: &[(f64, f64)]) -> bool {
    if poly.len() < 3 || !px.is_finite() || !py.is_finite() {
        return false;
    }
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let dy = yj - yi;
        if dy.abs() >= 1e-12 && ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / dy + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Evaluates geofence zone, CPA, radial closing speed, and Time-to-Impact (TTI) for a target state.
pub fn assess_geofence(asset: &ProtectedAsset, x_m: f64, y_m: f64, vx_mps: f64, vy_mps: f64) -> GeofenceAssessment {
    if !x_m.is_finite() || !y_m.is_finite() || !vx_mps.is_finite() || !vy_mps.is_finite() {
        return GeofenceAssessment {
            zone: GeofenceZone::RedRestricted,
            range_to_asset_m: 0.0,
            cpa_distance_m: 0.0,
            time_to_cpa_s: 0.0,
            time_to_red_breach_s: Some(0.0),
            closing_speed_mps: 0.0,
        };
    }

    let dx = x_m - asset.center_x_m;
    let dy = y_m - asset.center_y_m;
    let range = (dx * dx + dy * dy).sqrt();

    let in_red_poly = !asset.red_polygon.is_empty() && point_in_polygon(x_m, y_m, &asset.red_polygon);
    let zone = if in_red_poly || range <= asset.red_radius_m {
        GeofenceZone::RedRestricted
    } else if range <= asset.amber_radius_m {
        GeofenceZone::AmberWarning
    } else {
        GeofenceZone::GreenOuter
    };

    let v2 = vx_mps * vx_mps + vy_mps * vy_mps;
    let closing_speed_mps = if range > 1e-3 {
        -(dx * vx_mps + dy * vy_mps) / range
    } else {
        0.0
    };

    let (time_to_cpa_s, cpa_distance_m) = if v2 > 1e-4 {
        let t = (-(dx * vx_mps + dy * vy_mps) / v2).clamp(0.0, 300.0);
        let cx = dx + vx_mps * t;
        let cy = dy + vy_mps * t;
        (t, (cx * cx + cy * cy).sqrt())
    } else {
        (0.0, range)
    };

    let time_to_red_breach_s = if zone == GeofenceZone::RedRestricted {
        Some(0.0)
    } else if cpa_distance_m <= asset.red_radius_m && closing_speed_mps > 0.5 {
        let dist_to_edge = (range - asset.red_radius_m).max(0.0);
        Some(dist_to_edge / closing_speed_mps)
    } else {
        None
    };

    GeofenceAssessment {
        zone,
        range_to_asset_m: range,
        cpa_distance_m,
        time_to_cpa_s,
        time_to_red_breach_s,
        closing_speed_mps,
    }
}
