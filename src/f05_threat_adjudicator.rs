//! F05: Multi-Sensor Spoof, SDR Replay & RF-Silent/Fiber-Optic Autonomous Drone Adjudicator.

use crate::f01_nrff_ingest::{FLAG_REPLAY_OR_CLONE, FLAG_UNKNOWN_THREAT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatClass {
    VerifiedFriendly,
    UnknownHostileUas,
    RfSilentAutonomousHostile, // Acoustic or Passive LTE track with ZERO RF emission (autonomous/fiber-optic)
    SpoofOrReplayAttack,       // R10 replay flag OR bearing residual vs fused track > 25 deg
}

impl ThreatClass {
    pub fn as_code(self) -> u32 {
        match self {
            ThreatClass::VerifiedFriendly => 1,
            ThreatClass::UnknownHostileUas => 2,
            ThreatClass::RfSilentAutonomousHostile => 3,
            ThreatClass::SpoofOrReplayAttack => 4,
        }
    }

    pub fn as_label(self) -> &'static str {
        match self {
            ThreatClass::VerifiedFriendly => "VERIFIED_FRIENDLY",
            ThreatClass::UnknownHostileUas => "UNKNOWN_HOSTILE_UAS",
            ThreatClass::RfSilentAutonomousHostile => "RF_SILENT_AUTONOMOUS_HOSTILE",
            ThreatClass::SpoofOrReplayAttack => "SPOOF_OR_REPLAY_ATTACK",
        }
    }
}

/// Shortest angular difference in degrees in [0, 180]. Fail-closed to 180.0 on non-finite input.
pub fn angular_diff_deg(a: f64, b: f64) -> f64 {
    if !a.is_finite() || !b.is_finite() {
        return 180.0;
    }
    let mut d = (a - b) % 360.0;
    if d > 180.0 {
        d -= 360.0;
    }
    if d < -180.0 {
        d += 360.0;
    }
    d.abs()
}

/// Adjudicates multi-modality tracks using per-node bearing consistency residuals (geometrically valid
/// across both co-located and geographically separated nodes). Fail-closed on NaN residuals.
pub fn adjudicate_threat(
    seen_rf: bool,
    seen_acoustic: bool,
    seen_passive_lte: bool,
    rf_emitter_id: u32,
    rf_flags: u32,
    max_bearing_residual_deg: f64,
) -> ThreatClass {
    if (rf_flags & FLAG_REPLAY_OR_CLONE) != 0
        || !max_bearing_residual_deg.is_finite()
        || max_bearing_residual_deg > 25.0
    {
        return ThreatClass::SpoofOrReplayAttack;
    }
    if !seen_rf && (seen_acoustic || seen_passive_lte) {
        return ThreatClass::RfSilentAutonomousHostile;
    }
    if (rf_flags & FLAG_UNKNOWN_THREAT) != 0 || rf_emitter_id == 0 {
        return ThreatClass::UnknownHostileUas;
    }
    ThreatClass::VerifiedFriendly
}

/// Bird-vs-Drone kinematic & acoustic false-alarm discriminator (AIP Advances Dec 2025).
/// Returns `true` when an unconfirmed non-RF target exhibits low-speed erratic avian profile
/// with no steady multi-rotor harmonic acoustic signature (reduces airport/border false alarms).
pub fn is_probable_bird_false_alarm(
    speed_mps: f64,
    seen_rf: bool,
    seen_acoustic: bool,
    acoustic_harmonic_snr_db: f64,
) -> bool {
    if seen_rf {
        return false; // Birds never emit 2.4/5.8 GHz UAV RF control links
    }
    if !speed_mps.is_finite() || !acoustic_harmonic_snr_db.is_finite() {
        return false; // Fail-closed: never suppress non-finite targets as birds
    }
    // Multi-rotor drones produce steady 60-90 dB harmonic blade-pass SNR (>= 8 dB);
    // slow biological scatterers without RF or blade-pass harmonics are flagged as probable birds.
    if seen_acoustic && acoustic_harmonic_snr_db >= 8.0 {
        return false;
    }
    speed_mps < 6.0 && acoustic_harmonic_snr_db < 6.0
}
