//! F04: Mahalanobis GNN Track Association, Multi-Modality Lifecycle & Bounded-Memory DoS Defense.

use crate::f01_nrff_ingest::SensorModality;
use crate::f03_ekf_tracker::EkfTrack2D;
use crate::f05_threat_adjudicator::{adjudicate_threat, angular_diff_deg, ThreatClass};

pub const MAX_ACTIVE_TRACKS: usize = 1024;
pub const CHI2_GATE_2DOF_99: f64 = 9.21;
pub const STALE_PRUNE_US: u64 = 10_000_000; // 10 seconds

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackLifecycle {
    Tentative,
    Confirmed,
    Coasting,
}

#[derive(Debug, Clone, Copy)]
pub struct SensorContribution {
    pub modality: SensorModality,
    pub emitter_id: u32,
    pub flags: u32,
    pub node_x_m: f64,
    pub node_y_m: f64,
    pub bearing_deg: f64,
}

#[derive(Debug, Clone)]
pub struct FusedTrack {
    pub track_id: u32,
    pub ekf: EkfTrack2D,
    pub lifecycle: TrackLifecycle,
    pub hits: u32,
    pub rf_emitter_id: u32,
    pub rf_flags: u32,
    pub seen_rf: bool,
    pub seen_acoustic: bool,
    pub seen_passive_lte: bool,
    pub max_bearing_residual_deg: f64,
    pub last_update_us: u64,
    pub threat: ThreatClass,
}

pub struct TrackTable {
    tracks: Vec<FusedTrack>,
    next_track_id: u32,
    pub max_tracks: usize,
}

impl Default for TrackTable {
    fn default() -> Self {
        Self::new(MAX_ACTIVE_TRACKS)
    }
}

impl TrackTable {
    pub fn new(max_tracks: usize) -> Self {
        Self {
            tracks: Vec::new(),
            next_track_id: 1,
            max_tracks: max_tracks.max(1),
        }
    }

    pub fn active_count(&self) -> usize {
        self.tracks.len()
    }

    pub fn tracks(&self) -> &[FusedTrack] {
        &self.tracks
    }

    pub fn maintain(&mut self, now_us: u64) {
        self.tracks.retain(|t| now_us.saturating_sub(t.last_update_us) <= STALE_PRUNE_US);
        for t in &mut self.tracks {
            if t.lifecycle == TrackLifecycle::Confirmed
                && now_us.saturating_sub(t.last_update_us) > 2_000_000
            {
                t.lifecycle = TrackLifecycle::Coasting;
            }
        }
    }

    /// Associates a single triangulated (x, y) fix (with 1 or more contributing sensor observations)
    /// via Mahalanobis GNN without mutating unmatched tracks or double-updating covariance.
    pub fn ingest_fused_fix(
        &mut self,
        x_m: f64,
        y_m: f64,
        meas_std_m: f64,
        now_us: u64,
        contributions: &[SensorContribution],
    ) -> Option<u32> {
        if !x_m.is_finite() || !y_m.is_finite() || !meas_std_m.is_finite() || meas_std_m <= 0.0 {
            return None;
        }
        self.maintain(now_us);

        // Forensic fix: predict on a temporary copy during gating so unmatched tracks are never double-predicted!
        let mut best_match: Option<(usize, EkfTrack2D)> = None;
        let mut best_d2 = CHI2_GATE_2DOF_99;

        for (i, t) in self.tracks.iter().enumerate() {
            let mut pred = t.ekf;
            if now_us > t.last_update_us {
                let dt_s = ((now_us - t.last_update_us) as f64) * 1e-6;
                if !pred.predict(dt_s) {
                    continue;
                }
            }
            let dx = x_m - pred.x[0];
            let dy = y_m - pred.x[1];
            let euclid = dx.hypot(dy);
            if let Some(d2) = pred.mahalanobis_pos_sq(x_m, y_m, meas_std_m) {
                let dt_s = if now_us > t.last_update_us {
                    ((now_us - t.last_update_us) as f64) * 1e-6
                } else {
                    0.0
                };
                if d2 <= best_d2 || (dt_s <= 1.0 && euclid <= 25.0 && best_match.is_none()) {
                    best_d2 = d2.min(best_d2);
                    best_match = Some((i, pred));
                }
            }
        }

        if let Some((idx, mut predicted_ekf)) = best_match {
            let _ = predicted_ekf.update_position(x_m, y_m, meas_std_m);
            let t = &mut self.tracks[idx];
            t.ekf = predicted_ekf;
            t.hits = t.hits.saturating_add(1);
            t.last_update_us = t.last_update_us.max(now_us);

            for c in contributions {
                let dx = t.ekf.x[0] - c.node_x_m;
                let dy = t.ekf.x[1] - c.node_y_m;
                if dx * dx + dy * dy >= 1.0 {
                    let expected_deg = dy.atan2(dx).to_degrees();
                    let res = angular_diff_deg(c.bearing_deg, expected_deg);
                    if res > t.max_bearing_residual_deg {
                        t.max_bearing_residual_deg = res;
                    }
                }
                apply_modality(t, c.modality, c.emitter_id, c.flags);
            }

            let multi_modal =
                (t.seen_rf as u8) + (t.seen_acoustic as u8) + (t.seen_passive_lte as u8) >= 2;
            if t.hits >= 3 || multi_modal {
                t.lifecycle = TrackLifecycle::Confirmed;
            }
            t.threat = adjudicate_threat(
                t.seen_rf,
                t.seen_acoustic,
                t.seen_passive_lte,
                t.rf_emitter_id,
                t.rf_flags,
                t.max_bearing_residual_deg,
            );
            return Some(t.track_id);
        }

        if self.tracks.len() >= self.max_tracks {
            if let Some((evict_idx, _)) = self
                .tracks
                .iter()
                .enumerate()
                .min_by_key(|(_, t)| (t.lifecycle == TrackLifecycle::Confirmed, t.hits, t.last_update_us))
            {
                self.tracks.swap_remove(evict_idx);
            }
        }

        let ekf = EkfTrack2D::new(x_m, y_m, meas_std_m.max(5.0), 35.0)?;
        let tid = self.next_track_id;
        self.next_track_id = self.next_track_id.checked_add(1).unwrap_or(1);

        let mut max_res = 0.0f64;
        let mut track = FusedTrack {
            track_id: tid,
            ekf,
            lifecycle: TrackLifecycle::Tentative,
            hits: 1,
            rf_emitter_id: 0,
            rf_flags: 0,
            seen_rf: false,
            seen_acoustic: false,
            seen_passive_lte: false,
            max_bearing_residual_deg: 0.0,
            last_update_us: now_us,
            threat: ThreatClass::UnknownHostileUas,
        };
        for c in contributions {
            let dx = x_m - c.node_x_m;
            let dy = y_m - c.node_y_m;
            if dx * dx + dy * dy >= 1.0 {
                let expected_deg = dy.atan2(dx).to_degrees();
                let res = angular_diff_deg(c.bearing_deg, expected_deg);
                if res > max_res {
                    max_res = res;
                }
            }
            apply_modality(&mut track, c.modality, c.emitter_id, c.flags);
        }
        track.max_bearing_residual_deg = max_res;
        let multi_modal =
            (track.seen_rf as u8) + (track.seen_acoustic as u8) + (track.seen_passive_lte as u8) >= 2;
        if multi_modal {
            track.lifecycle = TrackLifecycle::Confirmed;
        }
        track.threat = adjudicate_threat(
            track.seen_rf,
            track.seen_acoustic,
            track.seen_passive_lte,
            track.rf_emitter_id,
            track.rf_flags,
            track.max_bearing_residual_deg,
        );
        self.tracks.push(track);
        Some(tid)
    }

    /// Convenience single-contribution wrapper around `ingest_fused_fix`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_position_fix(
        &mut self,
        x_m: f64,
        y_m: f64,
        meas_std_m: f64,
        now_us: u64,
        modality: SensorModality,
        emitter_id: u32,
        flags: u32,
        node_x_m: f64,
        node_y_m: f64,
        bearing_deg: f64,
    ) -> Option<u32> {
        let contrib = SensorContribution {
            modality,
            emitter_id,
            flags,
            node_x_m,
            node_y_m,
            bearing_deg,
        };
        self.ingest_fused_fix(x_m, y_m, meas_std_m, now_us, &[contrib])
    }
}

fn apply_modality(t: &mut FusedTrack, modality: SensorModality, emitter_id: u32, flags: u32) {
    match modality {
        SensorModality::RfFingerprint => {
            t.seen_rf = true;
            if emitter_id != 0 {
                t.rf_emitter_id = emitter_id;
            }
            t.rf_flags |= flags;
        }
        SensorModality::AcousticArray => t.seen_acoustic = true,
        SensorModality::PassiveLte => t.seen_passive_lte = true,
    }
}
