//! F14: Swarm Clustering, Real-Time Kinematic Intent Recognition (arXiv:2409.15633v2)
//! and 0-100 Autonomous Threat Prioritization for saturation / swarm attacks.

use crate::f04_track_assoc::FusedTrack;
use crate::f05_threat_adjudicator::{angular_diff_deg, ThreatClass};
use crate::f13_geofence_tti::{assess_geofence, GeofenceAssessment, GeofenceZone, ProtectedAsset};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KinematicIntent {
    TransitPassby,
    ReconLoiter,
    ApproachProbing,
    TerminalAttackDive,
}

impl KinematicIntent {
    pub fn as_label(self) -> &'static str {
        match self {
            KinematicIntent::TransitPassby => "TRANSIT_PASSBY",
            KinematicIntent::ReconLoiter => "RECON_LOITER",
            KinematicIntent::ApproachProbing => "APPROACH_PROBING",
            KinematicIntent::TerminalAttackDive => "TERMINAL_ATTACK_DIVE",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrioritizedTarget {
    pub track_id: u32,
    pub threat: ThreatClass,
    pub intent: KinematicIntent,
    pub geofence: GeofenceAssessment,
    pub swarm_id: u32,
    pub swarm_size: usize,
    pub priority_score: u8, // 0..=100
}

/// Classifies real-time motion-level intent in microseconds from velocity & asset geometry.
pub fn classify_kinematic_intent(
    vx_mps: f64,
    vy_mps: f64,
    geo: &GeofenceAssessment,
) -> KinematicIntent {
    let speed = (vx_mps * vx_mps + vy_mps * vy_mps).sqrt();
    if !speed.is_finite() {
        return KinematicIntent::TerminalAttackDive; // fail-closed
    }
    if geo.closing_speed_mps >= 8.0
        && (geo.zone == GeofenceZone::RedRestricted
            || geo.time_to_red_breach_s.map(|t| t <= 25.0).unwrap_or(false))
    {
        return KinematicIntent::TerminalAttackDive;
    }
    if geo.closing_speed_mps >= 2.0 && geo.cpa_distance_m <= geo.range_to_asset_m * 0.6 {
        return KinematicIntent::ApproachProbing;
    }
    if speed < 3.5 && geo.zone != GeofenceZone::GreenOuter {
        return KinematicIntent::ReconLoiter;
    }
    KinematicIntent::TransitPassby
}

/// Clusters tracks into coordinated swarms (within 150 m & 60 deg heading coherence, or
/// proximity-only when hovering < 1.5 m/s) and ranks all tracks from highest (100) to lowest (0).
pub fn prioritize_and_cluster_tracks(
    tracks: &[FusedTrack],
    asset: &ProtectedAsset,
) -> Vec<PrioritizedTarget> {
    let n = tracks.len();
    if n == 0 {
        return Vec::new();
    }

    let mut comp = vec![0usize; n];
    let mut next_swarm_id = 1usize;
    for i in 0..n {
        if comp[i] != 0 {
            continue;
        }
        let sid = next_swarm_id;
        next_swarm_id += 1;
        let mut stack = vec![i];
        comp[i] = sid;
        while let Some(u) = stack.pop() {
            let ux = tracks[u].ekf.x[0];
            let uy = tracks[u].ekf.x[1];
            let uspd = tracks[u].ekf.x[2].hypot(tracks[u].ekf.x[3]);
            let uh = tracks[u].ekf.x[3].atan2(tracks[u].ekf.x[2]).to_degrees();
            for v in 0..n {
                if comp[v] != 0 {
                    continue;
                }
                let dx = tracks[v].ekf.x[0] - ux;
                let dy = tracks[v].ekf.x[1] - uy;
                let dist = dx.hypot(dy);
                if dist > 150.0 {
                    continue;
                }
                let vspd = tracks[v].ekf.x[2].hypot(tracks[v].ekf.x[3]);
                let heading_coherent = if uspd < 1.5 && vspd < 1.5 {
                    true // Hovering/loitering swarm members cluster by spatial proximity
                } else {
                    let vh = tracks[v].ekf.x[3].atan2(tracks[v].ekf.x[2]).to_degrees();
                    angular_diff_deg(uh, vh) <= 60.0
                };
                if heading_coherent {
                    comp[v] = sid;
                    stack.push(v);
                }
            }
        }
    }

    let mut sizes = vec![0usize; next_swarm_id];
    for &c in &comp {
        sizes[c] += 1;
    }

    let mut ranked = Vec::with_capacity(n);
    for (i, t) in tracks.iter().enumerate() {
        let geo = assess_geofence(asset, t.ekf.x[0], t.ekf.x[1], t.ekf.x[2], t.ekf.x[3]);
        let intent = classify_kinematic_intent(t.ekf.x[2], t.ekf.x[3], &geo);
        let swarm_size = sizes[comp[i]];

        let mut score: i32 = match t.threat {
            ThreatClass::VerifiedFriendly => 0,
            ThreatClass::UnknownHostileUas => 40,
            ThreatClass::SpoofOrReplayAttack => 55,
            ThreatClass::RfSilentAutonomousHostile => 60,
        };

        if t.threat != ThreatClass::VerifiedFriendly {
            score += match geo.zone {
                GeofenceZone::RedRestricted => 25,
                GeofenceZone::AmberWarning => 15,
                GeofenceZone::GreenOuter => 0,
            };
            score += match intent {
                KinematicIntent::TerminalAttackDive => 20,
                KinematicIntent::ApproachProbing => 12,
                KinematicIntent::ReconLoiter => 8,
                KinematicIntent::TransitPassby => 0,
            };
            if swarm_size >= 3 {
                score += 10;
            }
        }

        ranked.push(PrioritizedTarget {
            track_id: t.track_id,
            threat: t.threat,
            intent,
            geofence: geo,
            swarm_id: comp[i] as u32,
            swarm_size,
            priority_score: score.clamp(0, 100) as u8,
        });
    }

    ranked.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| a.track_id.cmp(&b.track_id))
    });
    ranked
}
