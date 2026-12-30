//! F18: Multi-Site Mesh Federation ("NIBBLX AirGrid").
//! Merges tracks from multiple geographically distributed pods (POD-01, POD-02, ...)
//! into one unified Regional Air Picture using covariance-weighted track-to-track fusion
//! (Bar-Shalom simple convex combination) with bounded-memory DoS protection.

use crate::f05_threat_adjudicator::ThreatClass;

pub const MAX_FEDERATED_TRACKS: usize = 256;
pub const FUSION_GATE_RADIUS_M: f64 = 35.0;

#[derive(Debug, Clone, PartialEq)]
pub struct PodTrackReport {
    pub pod_id: String,
    pub local_track_id: u32,
    pub timestamp_us: u64,
    pub x_m: f64,
    pub y_m: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub sigma_pos_m: f64,
    pub threat: ThreatClass,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FederatedTrack {
    pub global_id: u32,
    pub x_m: f64,
    pub y_m: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub sigma_pos_m: f64,
    pub threat: ThreatClass,
    pub last_update_us: u64,
    pub reporting_pods: Vec<String>,
}

pub struct AirGridFederation {
    tracks: Vec<FederatedTrack>,
    next_global_id: u32,
    pub max_tracks: usize,
}

impl Default for AirGridFederation {
    fn default() -> Self {
        Self::new(MAX_FEDERATED_TRACKS)
    }
}

impl AirGridFederation {
    pub fn new(max_tracks: usize) -> Self {
        Self {
            tracks: Vec::new(),
            next_global_id: 1,
            max_tracks: max_tracks.max(1),
        }
    }

    pub fn tracks(&self) -> &[FederatedTrack] {
        &self.tracks
    }

    /// Merges a remote pod's track report into the regional federated picture.
    /// Deduplicates overlapping tracks across pods via inverse-variance weighting.
    pub fn ingest_pod_report(&mut self, rep: &PodTrackReport) -> Option<u32> {
        if !rep.x_m.is_finite()
            || !rep.y_m.is_finite()
            || !rep.vx_mps.is_finite()
            || !rep.vy_mps.is_finite()
            || !rep.sigma_pos_m.is_finite()
            || rep.sigma_pos_m <= 0.1
        {
            return None;
        }

        // Prune stale regional tracks (> 15 seconds)
        self.tracks
            .retain(|t| rep.timestamp_us.saturating_sub(t.last_update_us) <= 15_000_000);

        // Find closest existing global track within FUSION_GATE_RADIUS_M
        let mut best_idx: Option<usize> = None;
        let mut best_dist = FUSION_GATE_RADIUS_M;
        for (i, t) in self.tracks.iter().enumerate() {
            let d = ((t.x_m - rep.x_m).powi(2) + (t.y_m - rep.y_m).powi(2)).sqrt();
            if d <= best_dist {
                best_dist = d;
                best_idx = Some(i);
            }
        }

        if let Some(idx) = best_idx {
            let t = &mut self.tracks[idx];
            // Inverse-variance (Bar-Shalom) track-to-track convex fusion
            let w_old = 1.0 / (t.sigma_pos_m * t.sigma_pos_m);
            let w_new = 1.0 / (rep.sigma_pos_m * rep.sigma_pos_m);
            let w_sum = w_old + w_new;
            t.x_m = (w_old * t.x_m + w_new * rep.x_m) / w_sum;
            t.y_m = (w_old * t.y_m + w_new * rep.y_m) / w_sum;
            t.vx_mps = (w_old * t.vx_mps + w_new * rep.vx_mps) / w_sum;
            t.vy_mps = (w_old * t.vy_mps + w_new * rep.vy_mps) / w_sum;
            t.sigma_pos_m = (1.0 / w_sum).sqrt().max(0.5);
            t.last_update_us = t.last_update_us.max(rep.timestamp_us);
            // Escalate threat conservatively (higher threat code wins)
            if rep.threat.as_code() > t.threat.as_code() {
                t.threat = rep.threat;
            }
            if !t.reporting_pods.iter().any(|p| p == &rep.pod_id) && t.reporting_pods.len() < 16 {
                t.reporting_pods.push(rep.pod_id.clone());
            }
            return Some(t.global_id);
        }

        if self.tracks.len() >= self.max_tracks {
            if let Some((evict_idx, _)) = self
                .tracks
                .iter()
                .enumerate()
                .min_by_key(|(_, t)| t.last_update_us)
            {
                self.tracks.swap_remove(evict_idx);
            }
        }

        let gid = self.next_global_id;
        self.next_global_id = self.next_global_id.checked_add(1).unwrap_or(1);
        self.tracks.push(FederatedTrack {
            global_id: gid,
            x_m: rep.x_m,
            y_m: rep.y_m,
            vx_mps: rep.vx_mps,
            vy_mps: rep.vy_mps,
            sigma_pos_m: rep.sigma_pos_m,
            threat: rep.threat,
            last_update_us: rep.timestamp_us,
            reporting_pods: vec![rep.pod_id.clone()],
        });
        Some(gid)
    }
}
