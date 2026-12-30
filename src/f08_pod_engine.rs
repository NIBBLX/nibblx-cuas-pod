//! F08: Unified CuasPodEngine Orchestrator (F01 -> F02 -> F03 -> F04 -> F05 -> F06 + F10 SIV + F11 ROE Audit).

use crate::f01_nrff_ingest::{IngestError, SensorModality, SensorObservation};
use crate::f02_triangulation::{triangulate_rays, SensorRay, TriangulatedFix};
use crate::f04_track_assoc::{SensorContribution, TrackTable};
use crate::f05_threat_adjudicator::ThreatClass;
use crate::f06_sapient_proto::{
    encode_sapient_detection_report, encode_sapient_registration, encode_sapient_status_report,
};
use crate::f10_siv_c2_crypto::seal_siv_c2;
use crate::f11_audit_chain::RoeAuditChain;

#[derive(Debug, Clone)]
pub struct SensorNodeConfig {
    pub node_id: u32,
    pub x_m: f64,
    pub y_m: f64,
    pub bearing_sigma_deg: f64,
    pub mac_key: [u8; 32],
    last_seq: u32,
}

#[derive(Debug, Clone)]
struct PendingRay {
    node_id: u32,
    obs: SensorObservation,
    ray: SensorRay,
}

#[derive(Debug, Clone, PartialEq)]
pub enum IngestOutcome {
    Rejected(IngestError),
    BufferedSingleRay { node_id: u32, modality: SensorModality },
    FusedTrack {
        track_id: u32,
        x_m: f64,
        y_m: f64,
        threat: ThreatClass,
        sapient_report: Vec<u8>,
        encrypted_c2_envelope: Option<Vec<u8>>,
        audit_seq: u64,
    },
}

pub struct CuasPodEngine {
    pub fusion_node_id: String,
    nodes: Vec<SensorNodeConfig>,
    pending_rays: Vec<PendingRay>,
    pub track_table: TrackTable,
    pub ray_coincidence_window_us: u64,
    pub audit_chain: RoeAuditChain,
    c2_siv_key: Option<[u8; 32]>,
    c2_epoch: u32,
}

impl CuasPodEngine {
    pub fn new(fusion_node_id: &str) -> Self {
        Self {
            fusion_node_id: fusion_node_id.to_string(),
            nodes: Vec::new(),
            pending_rays: Vec::new(),
            track_table: TrackTable::default(),
            ray_coincidence_window_us: 500_000,
            audit_chain: RoeAuditChain::default(),
            c2_siv_key: None,
            c2_epoch: 1,
        }
    }

    /// Enables F10 2-Pass SIV Nonce-Misuse-Resistant Encryption for all emitted SAPIENT C2 reports.
    pub fn enable_siv_c2_encryption(&mut self, master_key: [u8; 32], epoch: u32) {
        self.c2_siv_key = Some(master_key);
        self.c2_epoch = epoch;
    }

    /// Seals any SAPIENT message using F10 SIV encryption if enabled, else returns plaintext.
    pub fn wrap_c2_payload(&self, sapient_msg: &[u8]) -> Vec<u8> {
        match self.c2_siv_key.as_ref() {
            Some(k) => seal_siv_c2(k, self.c2_epoch, self.fusion_node_id.as_bytes(), sapient_msg),
            None => sapient_msg.to_vec(),
        }
    }

    /// Generates a BSI Flex 335 v2.0 Registration message for this Fusion Pod.
    pub fn registration_report(&self, timestamp_us: u64) -> Vec<u8> {
        encode_sapient_registration(&self.fusion_node_id, timestamp_us, self.nodes.len() as u32)
    }

    /// Generates a BSI Flex 335 v2.0 StatusReport (Heartbeat) for this Fusion Pod.
    pub fn status_report(&self, timestamp_us: u64) -> Vec<u8> {
        let system_ok = !self.nodes.is_empty() && self.audit_chain.verify_chain();
        encode_sapient_status_report(
            &self.fusion_node_id,
            timestamp_us,
            system_ok,
            self.track_table.active_count() as u32,
            self.audit_chain.entries().len() as u64,
        )
    }

    pub fn register_node(
        &mut self,
        node_id: u32,
        x_m: f64,
        y_m: f64,
        bearing_sigma_deg: f64,
        mac_key: [u8; 32],
    ) -> bool {
        if !x_m.is_finite() || !y_m.is_finite() || !bearing_sigma_deg.is_finite() || bearing_sigma_deg <= 1e-4 {
            return false;
        }
        if let Some(n) = self.nodes.iter_mut().find(|n| n.node_id == node_id) {
            n.x_m = x_m;
            n.y_m = y_m;
            n.bearing_sigma_deg = bearing_sigma_deg;
            n.mac_key = mac_key;
        } else {
            self.nodes.push(SensorNodeConfig {
                node_id,
                x_m,
                y_m,
                bearing_sigma_deg,
                mac_key,
                last_seq: 0,
            });
        }
        true
    }

    pub fn ingest_signed_frame(&mut self, node_id: u32, raw: &[u8]) -> IngestOutcome {
        let (node_x, node_y, sigma_deg, obs) = {
            let node = match self.nodes.iter_mut().find(|n| n.node_id == node_id) {
                Some(n) => n,
                None => return IngestOutcome::Rejected(IngestError::BadMac),
            };
            let obs = match SensorObservation::open(raw, node_id, &node.mac_key, &mut node.last_seq) {
                Ok(o) => o,
                Err(e) => return IngestOutcome::Rejected(e),
            };
            (node.x_m, node.y_m, node.bearing_sigma_deg, obs)
        };

        let cur_ray = SensorRay {
            node_x_m: node_x,
            node_y_m: node_y,
            bearing_deg: obs.bearing_deg,
            sigma_deg,
        };

        self.pending_rays.retain(|p| {
            obs.timestamp_us.abs_diff(p.obs.timestamp_us) <= self.ray_coincidence_window_us
        });

        // Forensic multi-target deghosting:
        // 1. Prefer partner ray whose fix matches an existing track (< 65 m),
        // 2. Then closest-in-time coincident ray (prevents cross-target ghost intersections),
        // 3. Tie-break by best crossing geometry (highest crossing_angle_deg -> lowest GDOP),
        // 4. Consume matched partner ray so it is never reused to spawn ghost tracks.
        let mut best_fix: Option<(usize, bool, f64, u64, TriangulatedFix, SensorObservation, SensorRay)> = None;
        for (idx, p) in self.pending_rays.iter().enumerate() {
            if p.node_id == node_id {
                continue;
            }
            if let Ok(fix) = triangulate_rays(&[p.ray, cur_ray]) {
                // Reject far-field shallow-angle ghost intersections
                if fix.crossing_angle_deg < 8.0 && fix.x_m.hypot(fix.y_m) > 2000.0 {
                    continue;
                }
                let dt_us = obs.timestamp_us.abs_diff(p.obs.timestamp_us);
                let min_track_dist = self
                    .track_table
                    .tracks()
                    .iter()
                    .map(|t| (t.ekf.x[0] - fix.x_m).hypot(t.ekf.x[1] - fix.y_m))
                    .fold(f64::INFINITY, f64::min);
                let matches_track = min_track_dist <= 65.0;
                if !matches_track && dt_us > 50_000 {
                    continue;
                }
                let replace = match best_fix {
                    None => true,
                    Some((_, prev_match, prev_dist, prev_dt, prev_fix, _, _)) => {
                        if matches_track != prev_match {
                            matches_track
                        } else if matches_track {
                            min_track_dist < prev_dist
                        } else if dt_us != prev_dt {
                            dt_us < prev_dt
                        } else {
                            fix.crossing_angle_deg > prev_fix.crossing_angle_deg
                        }
                    }
                };
                if replace {
                    best_fix = Some((idx, matches_track, min_track_dist, dt_us, fix, p.obs, p.ray));
                }
            }
        }

        if let Some((best_idx, _, _, _, fix, partner_obs, partner_ray)) = best_fix {
            self.pending_rays.remove(best_idx);
            self.track_table.maintain(obs.timestamp_us.max(partner_obs.timestamp_us));
            let meas_std_m = (fix.rms_residual_m + 5.0).max(5.0);
            let fix_ts = obs.timestamp_us.max(partner_obs.timestamp_us);
            let contribs = [
                SensorContribution {
                    modality: partner_obs.modality,
                    emitter_id: partner_obs.emitter_id,
                    flags: partner_obs.flags,
                    node_x_m: partner_ray.node_x_m,
                    node_y_m: partner_ray.node_y_m,
                    bearing_deg: partner_obs.bearing_deg,
                },
                SensorContribution {
                    modality: obs.modality,
                    emitter_id: obs.emitter_id,
                    flags: obs.flags,
                    node_x_m: node_x,
                    node_y_m: node_y,
                    bearing_deg: obs.bearing_deg,
                },
            ];
            // Forensic fix: single EKF position update per triangulated fix (no double-hits or covariance collapse)
            let tid = match self
                .track_table
                .ingest_fused_fix(fix.x_m, fix.y_m, meas_std_m, fix_ts, &contribs)
            {
                Some(id) => id,
                None => return IngestOutcome::Rejected(IngestError::NonFiniteField),
            };
            if let Some(track) = self.track_table.tracks().iter().find(|t| t.track_id == tid) {
                let report = match encode_sapient_detection_report(&self.fusion_node_id, track) {
                    Some(r) => r,
                    None => return IngestOutcome::Rejected(IngestError::NonFiniteField),
                };
                // F11: Record into tamper-evident SHA-256 ROE audit chain
                let audit_seq = self
                    .audit_chain
                    .record(
                        fix_ts,
                        tid,
                        track.threat,
                        track.ekf.x[0],
                        track.ekf.x[1],
                        &report,
                    )
                    .seq;
                // F10: Optional SIV nonce-misuse-resistant encrypted C2 envelope
                let encrypted_c2_envelope = self.c2_siv_key.as_ref().map(|k| {
                    seal_siv_c2(k, self.c2_epoch, self.fusion_node_id.as_bytes(), &report)
                });
                return IngestOutcome::FusedTrack {
                    track_id: tid,
                    x_m: track.ekf.x[0],
                    y_m: track.ekf.x[1],
                    threat: track.threat,
                    sapient_report: report,
                    encrypted_c2_envelope,
                    audit_seq,
                };
            }
        }

        if self.pending_rays.len() < 64 {
            self.pending_rays.push(PendingRay {
                node_id,
                obs,
                ray: cur_ray,
            });
        }
        IngestOutcome::BufferedSingleRay {
            node_id,
            modality: obs.modality,
        }
    }
}
