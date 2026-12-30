//! F15: Smart Effector-Tier Cueing Engine (100% Passive Advisory Cueing).
//! Routes RF-controlled drones to Soft-Kill RF Jamming and RF-Silent/Fiber-Optic drones
//! directly to Optical/HPM/Kinetic Hard-Kill cueing (since RF jamming fails against fiber-optic drones).

use crate::f04_track_assoc::FusedTrack;
use crate::f05_threat_adjudicator::ThreatClass;
use crate::f13_geofence_tti::{GeofenceZone, ProtectedAsset};
use crate::f14_swarm_intent::{KinematicIntent, PrioritizedTarget};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectorTier {
    MonitorOnly,
    SoftKillRfJam,
    HardKillOpticalOrHpmCue,
    VerifyAntiSpoofCue,
}

impl EffectorTier {
    pub fn as_label(self) -> &'static str {
        match self {
            EffectorTier::MonitorOnly => "MONITOR_ONLY",
            EffectorTier::SoftKillRfJam => "SOFT_KILL_RF_JAM",
            EffectorTier::HardKillOpticalOrHpmCue => "HARD_KILL_OPTICAL_OR_HPM_CUE",
            EffectorTier::VerifyAntiSpoofCue => "VERIFY_ANTI_SPOOF_CUE",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EffectorCue {
    pub track_id: u32,
    pub tier: EffectorTier,
    pub azimuth_from_asset_deg: f64,
    pub range_from_asset_m: f64,
    pub time_to_red_breach_s: Option<f64>,
    pub priority_score: u8,
}

/// Computes an ROE-safe effector cue from a prioritized target and its track kinematics.
pub fn recommend_effector_cue(
    target: &PrioritizedTarget,
    track: &FusedTrack,
    asset: &ProtectedAsset,
) -> EffectorCue {
    let dx = track.ekf.x[0] - asset.center_x_m;
    let dy = track.ekf.x[1] - asset.center_y_m;
    let az = (dx.atan2(dy).to_degrees() + 360.0) % 360.0; // Compass azimuth: 0 = North, 90 = East

    let tier = match target.threat {
        ThreatClass::VerifiedFriendly => EffectorTier::MonitorOnly,
        ThreatClass::SpoofOrReplayAttack => EffectorTier::VerifyAntiSpoofCue,
        ThreatClass::RfSilentAutonomousHostile => {
            if target.geofence.zone != GeofenceZone::GreenOuter
                || target.intent == KinematicIntent::TerminalAttackDive
                || target.intent == KinematicIntent::ApproachProbing
            {
                EffectorTier::HardKillOpticalOrHpmCue
            } else {
                EffectorTier::MonitorOnly
            }
        }
        ThreatClass::UnknownHostileUas => {
            if target.geofence.zone == GeofenceZone::RedRestricted
                || target.intent == KinematicIntent::TerminalAttackDive
                || target.swarm_size >= 3
            {
                EffectorTier::SoftKillRfJam
            } else if target.geofence.zone == GeofenceZone::AmberWarning {
                EffectorTier::SoftKillRfJam
            } else {
                EffectorTier::MonitorOnly
            }
        }
    };

    EffectorCue {
        track_id: target.track_id,
        tier,
        azimuth_from_asset_deg: az,
        range_from_asset_m: target.geofence.range_to_asset_m,
        time_to_red_breach_s: target.geofence.time_to_red_breach_s,
        priority_score: target.priority_score,
    }
}
