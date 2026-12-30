//! F03: 4-State Constant-Velocity Extended Kalman Filter ([x, y, vx, vy]) with Joseph-Form SPD Covariance
//! and adaptive innovation-scaled process noise for agile maneuvering FPV drones.

#[derive(Debug, Clone, Copy)]
pub struct EkfTrack2D {
    /// State vector [x_m, y_m, vx_mps, vy_mps]
    pub x: [f64; 4],
    /// 4x4 symmetric positive-definite covariance matrix
    pub p: [[f64; 4]; 4],
    pub process_accel_std: f64,
}

impl EkfTrack2D {
    pub const BASE_ACCEL_STD: f64 = 4.0;
    pub const MAX_MANEUVER_ACCEL_STD: f64 = 12.0;

    pub fn new(x_m: f64, y_m: f64, pos_std_m: f64, vel_std_mps: f64) -> Option<Self> {
        if !x_m.is_finite() || !y_m.is_finite() || !pos_std_m.is_finite() || !vel_std_mps.is_finite() {
            return None;
        }
        let p_pos = pos_std_m.max(0.5).powi(2);
        let p_vel = vel_std_mps.max(1.0).powi(2);
        let mut p = [[0.0; 4]; 4];
        p[0][0] = p_pos;
        p[1][1] = p_pos;
        p[2][2] = p_vel;
        p[3][3] = p_vel;
        Some(Self {
            x: [x_m, y_m, 0.0, 0.0],
            p,
            process_accel_std: Self::BASE_ACCEL_STD,
        })
    }

    /// Constant-velocity state & covariance prediction over dt_s in [0, 30 s].
    pub fn predict(&mut self, dt_s: f64) -> bool {
        if !dt_s.is_finite() || dt_s < 0.0 || dt_s > 30.0 {
            return false;
        }
        if dt_s == 0.0 {
            return true;
        }
        let f = [
            [1.0, 0.0, dt_s, 0.0],
            [0.0, 1.0, 0.0, dt_s],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ];
        let mut nx = [0.0; 4];
        for i in 0..4 {
            for j in 0..4 {
                nx[i] += f[i][j] * self.x[j];
            }
        }
        self.x = nx;

        // P = F P F^T + Q
        let fp = mat4_mul(&f, &self.p);
        let ft = mat4_transpose(&f);
        let mut np = mat4_mul(&fp, &ft);

        let q_a = self.process_accel_std * self.process_accel_std;
        let dt2 = dt_s * dt_s;
        let dt3 = dt2 * dt_s;
        let dt4 = dt3 * dt_s;
        let q00 = 0.25 * dt4 * q_a;
        let q02 = 0.5 * dt3 * q_a;
        let q22 = dt2 * q_a;

        np[0][0] += q00;
        np[0][2] += q02;
        np[2][0] += q02;
        np[2][2] += q22;
        np[1][1] += q00;
        np[1][3] += q02;
        np[3][1] += q02;
        np[3][3] += q22;

        // Symmetrize & cap covariance to prevent runaway during long coasting
        for i in 0..4 {
            for j in 0..4 {
                let s = 0.5 * (np[i][j] + np[j][i]);
                np[i][j] = s.clamp(-1e8, 1e8);
            }
            np[i][i] = np[i][i].max(1e-4);
        }
        self.p = np;
        true
    }

    /// Computes 2-DOF Mahalanobis squared distance for a Cartesian (x, y) measurement.
    pub fn mahalanobis_pos_sq(&self, mx: f64, my: f64, meas_std_m: f64) -> Option<f64> {
        if !mx.is_finite() || !my.is_finite() || !meas_std_m.is_finite() || meas_std_m <= 0.0 {
            return None;
        }
        let r = meas_std_m * meas_std_m;
        let s00 = self.p[0][0] + r;
        let s01 = self.p[0][1];
        let s11 = self.p[1][1] + r;
        let det = s00 * s11 - s01 * s01;
        if det <= 1e-12 || !det.is_finite() {
            return None;
        }
        let dx = mx - self.x[0];
        let dy = my - self.x[1];
        let d2 = (dx * (s11 * dx - s01 * dy) + dy * (-s01 * dx + s00 * dy)) / det;
        if d2.is_finite() && d2 >= 0.0 {
            Some(d2)
        } else {
            None
        }
    }

    /// Cartesian (x, y) measurement update using Joseph-form covariance preservation
    /// and adaptive maneuver process-noise scaling for sharp FPV turns.
    pub fn update_position(&mut self, mx: f64, my: f64, meas_std_m: f64) -> Option<f64> {
        let d2 = self.mahalanobis_pos_sq(mx, my, meas_std_m)?;
        let r = meas_std_m * meas_std_m;
        let s00 = self.p[0][0] + r;
        let s01 = self.p[0][1];
        let s11 = self.p[1][1] + r;
        let det = s00 * s11 - s01 * s01;
        let inv00 = s11 / det;
        let inv01 = -s01 / det;
        let inv11 = s00 / det;

        // K = P H^T S^-1 (4x2)
        let mut k = [[0.0; 2]; 4];
        for i in 0..4 {
            k[i][0] = self.p[i][0] * inv00 + self.p[i][1] * inv01;
            k[i][1] = self.p[i][0] * inv01 + self.p[i][1] * inv11;
        }

        let y0 = mx - self.x[0];
        let y1 = my - self.x[1];
        for i in 0..4 {
            self.x[i] += k[i][0] * y0 + k[i][1] * y1;
        }

        // Joseph form: P = (I - K H) P (I - K H)^T + K R K^T
        let mut ikh = [[0.0; 4]; 4];
        for i in 0..4 {
            ikh[i][i] = 1.0;
            ikh[i][0] -= k[i][0];
            ikh[i][1] -= k[i][1];
        }
        let tmp = mat4_mul(&ikh, &self.p);
        let ikh_t = mat4_transpose(&ikh);
        let mut np = mat4_mul(&tmp, &ikh_t);
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] += r * (k[i][0] * k[j][0] + k[i][1] * k[j][1]);
            }
        }
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] = 0.5 * (np[i][j] + np[j][i]);
            }
            np[i][i] = np[i][i].max(1e-4);
        }
        self.p = np;

        // Adaptive maneuver boost: high innovation indicates agile turn; smoothly decay back to baseline
        if d2 > 4.0 {
            self.process_accel_std = (self.process_accel_std * 1.35).min(Self::MAX_MANEUVER_ACCEL_STD);
        } else {
            self.process_accel_std = (self.process_accel_std * 0.92).max(Self::BASE_ACCEL_STD);
        }
        Some(d2)
    }

    /// Nonlinear bearing-only EKF update from a sensor node at (nx, ny) with bearing_deg and sigma_deg.
    /// Returns 1-DOF Mahalanobis squared distance if valid.
    pub fn update_bearing(&mut self, nx: f64, ny: f64, bearing_deg: f64, sigma_deg: f64) -> Option<f64> {
        if !nx.is_finite() || !ny.is_finite() || !bearing_deg.is_finite() || !sigma_deg.is_finite() || sigma_deg <= 1e-4 {
            return None;
        }
        let dx = self.x[0] - nx;
        let dy = self.x[1] - ny;
        let r2 = dx * dx + dy * dy;
        if r2 < 1.0 {
            return None;
        }
        let pred_rad = dy.atan2(dx);
        let meas_rad = bearing_deg.to_radians();
        let mut innov = meas_rad - pred_rad;
        while innov > std::f64::consts::PI {
            innov -= 2.0 * std::f64::consts::PI;
        }
        while innov < -std::f64::consts::PI {
            innov += 2.0 * std::f64::consts::PI;
        }

        // Jacobian H = [-dy/r^2, dx/r^2, 0, 0]
        let h = [-dy / r2, dx / r2, 0.0, 0.0];
        let r_var = sigma_deg.to_radians().powi(2);

        let mut ph = [0.0; 4];
        for i in 0..4 {
            for j in 0..4 {
                ph[i] += self.p[i][j] * h[j];
            }
        }
        let s = h[0] * ph[0] + h[1] * ph[1] + r_var;
        if s <= 1e-12 || !s.is_finite() {
            return None;
        }
        let d2 = (innov * innov) / s;
        // 1-DOF 99.7% chi-square gate (~9.0) to reject wild bearing outliers
        if d2 > 9.0 {
            return None;
        }

        let mut k = [0.0; 4];
        for i in 0..4 {
            k[i] = ph[i] / s;
            self.x[i] += k[i] * innov;
        }

        // Joseph form: (I - K H) P (I - K H)^T + K R K^T
        let mut ikh = [[0.0; 4]; 4];
        for i in 0..4 {
            ikh[i][i] = 1.0;
            for j in 0..4 {
                ikh[i][j] -= k[i] * h[j];
            }
        }
        let tmp = mat4_mul(&ikh, &self.p);
        let ikh_t = mat4_transpose(&ikh);
        let mut np = mat4_mul(&tmp, &ikh_t);
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] += r_var * k[i] * k[j];
            }
        }
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] = 0.5 * (np[i][j] + np[j][i]);
            }
            np[i][i] = np[i][i].max(1e-4);
        }
        self.p = np;
        Some(d2)
    }
}

fn mat4_mul(a: &[[f64; 4]; 4], b: &[[f64; 4]; 4]) -> [[f64; 4]; 4] {
    let mut c = [[0.0; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            let mut s = 0.0;
            for k in 0..4 {
                s += a[i][k] * b[k][j];
            }
            c[i][j] = s;
        }
    }
    c
}

fn mat4_transpose(a: &[[f64; 4]; 4]) -> [[f64; 4]; 4] {
    let mut t = [[0.0; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            t[j][i] = a[i][j];
        }
    }
    t
}

impl EkfTrack2D {
    /// Nonlinear Bistatic Passive LTE/5G Doppler Range-Rate update (arXiv:2509.25732).
    /// Measures radial bistatic velocity `v_bi = u_tx . v + u_rx . v` (m/s) from illuminator (tx_x, tx_y)
    /// to receiver (rx_x, rx_y) without any active transmitter. Uses Joseph-form SPD covariance update.
    pub fn update_bistatic_doppler(
        &mut self,
        tx_x: f64,
        tx_y: f64,
        rx_x: f64,
        rx_y: f64,
        doppler_mps: f64,
        sigma_mps: f64,
    ) -> Option<f64> {
        if !tx_x.is_finite()
            || !tx_y.is_finite()
            || !rx_x.is_finite()
            || !rx_y.is_finite()
            || !doppler_mps.is_finite()
            || !sigma_mps.is_finite()
            || sigma_mps <= 1e-4
        {
            return None;
        }
        let dtx_x = self.x[0] - tx_x;
        let dtx_y = self.x[1] - tx_y;
        let drx_x = self.x[0] - rx_x;
        let drx_y = self.x[1] - rx_y;
        let r_tx = (dtx_x * dtx_x + dtx_y * dtx_y).sqrt();
        let r_rx = (drx_x * drx_x + drx_y * drx_y).sqrt();
        if r_tx < 1.0 || r_rx < 1.0 {
            return None;
        }
        let ux = dtx_x / r_tx + drx_x / r_rx;
        let uy = dtx_y / r_tx + drx_y / r_rx;
        let pred_v_bi = ux * self.x[2] + uy * self.x[3];
        let innov = doppler_mps - pred_v_bi;

        // Velocity Jacobian H = [0, 0, ux, uy] (position cross-terms are O(v/R) << 1)
        let h = [0.0, 0.0, ux, uy];
        let r_var = sigma_mps * sigma_mps;
        let mut ph = [0.0; 4];
        for i in 0..4 {
            for j in 0..4 {
                ph[i] += self.p[i][j] * h[j];
            }
        }
        let s = h[2] * ph[2] + h[3] * ph[3] + r_var;
        if s <= 1e-12 || !s.is_finite() {
            return None;
        }
        let d2 = (innov * innov) / s;
        if d2 > 9.0 {
            return None;
        }

        let mut k = [0.0; 4];
        for i in 0..4 {
            k[i] = ph[i] / s;
            self.x[i] += k[i] * innov;
        }

        let mut ikh = [[0.0; 4]; 4];
        for i in 0..4 {
            ikh[i][i] = 1.0;
            for j in 0..4 {
                ikh[i][j] -= k[i] * h[j];
            }
        }
        let tmp = mat4_mul(&ikh, &self.p);
        let ikh_t = mat4_transpose(&ikh);
        let mut np = mat4_mul(&tmp, &ikh_t);
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] += r_var * k[i] * k[j];
            }
        }
        for i in 0..4 {
            for j in 0..4 {
                np[i][j] = 0.5 * (np[i][j] + np[j][i]);
            }
            np[i][i] = np[i][i].max(1e-4);
        }
        self.p = np;
        Some(d2)
    }
}
