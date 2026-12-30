//! F12: Multi-Protocol C2 Gateway — ATAK Cursor-on-Target (CoT XML) & EUROCONTROL ASTERIX CAT-062 Binary.
//! Enables plug-and-play integration with military ATAK tablets, border forces, and airport/AF ATC radars.

use crate::f04_track_assoc::FusedTrack;
use crate::f05_threat_adjudicator::ThreatClass;

/// Escapes XML metacharacters to prevent XML injection in CoT fields.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Converts local ENU (x_east_m, y_north_m) to WGS-84 (lat_deg, lon_deg) around a reference origin.
pub fn enu_to_wgs84(origin_lat_deg: f64, origin_lon_deg: f64, x_east_m: f64, y_north_m: f64) -> Option<(f64, f64)> {
    if !origin_lat_deg.is_finite()
        || !origin_lon_deg.is_finite()
        || !x_east_m.is_finite()
        || !y_north_m.is_finite()
        || origin_lat_deg.abs() > 89.5
    {
        return None;
    }
    const EARTH_R_M: f64 = 6_378_137.0;
    let lat = origin_lat_deg + (y_north_m / EARTH_R_M).to_degrees();
    let cos_lat = origin_lat_deg.to_radians().cos().max(1e-4);
    let lon = origin_lon_deg + (x_east_m / (EARTH_R_M * cos_lat)).to_degrees();
    Some((lat, lon))
}

/// Encodes a fused track into a standards-compliant ATAK Cursor-on-Target (CoT v2.0) XML event.
pub fn encode_atak_cot_xml(
    fusion_node_id: &str,
    origin_lat_deg: f64,
    origin_lon_deg: f64,
    track: &FusedTrack,
) -> Option<String> {
    let (lat, lon) = enu_to_wgs84(origin_lat_deg, origin_lon_deg, track.ekf.x[0], track.ekf.x[1])?;
    let vx = track.ekf.x[2];
    let vy = track.ekf.x[3];
    if !vx.is_finite() || !vy.is_finite() {
        return None;
    }
    let speed_mps = (vx * vx + vy * vy).sqrt();
    // Aviation course: 0 deg = North (+Y), 90 deg = East (+X)
    let course_deg = (vx.atan2(vy).to_degrees() + 360.0) % 360.0;
    let ce90 = (track.ekf.p[0][0].max(0.0) + track.ekf.p[1][1].max(0.0)).sqrt().max(1.0);

    let cot_type = match track.threat {
        ThreatClass::VerifiedFriendly => "a-f-A-M-H-Q",
        ThreatClass::UnknownHostileUas
        | ThreatClass::RfSilentAutonomousHostile
        | ThreatClass::SpoofOrReplayAttack => "a-h-A-M-H-Q",
    };
    let safe_node = xml_escape(fusion_node_id);
    let uid = format!("{}-TRK-{}", safe_node, track.track_id);
    let remarks = format!(
        "threat={} hits={} rf={} aco={} lte={}",
        track.threat.as_label(),
        track.hits,
        track.seen_rf as u8,
        track.seen_acoustic as u8,
        track.seen_passive_lte as u8
    );

    Some(format!(
        "<event version=\"2.0\" uid=\"{}\" type=\"{}\" how=\"m-g\" time_us=\"{}\" stale_us=\"{}\">\
         <point lat=\"{:.6}\" lon=\"{:.6}\" hae=\"50.0\" ce=\"{:.1}\" le=\"15.0\"/>\
         <detail><contact callsign=\"UAS-{}\"/><track speed=\"{:.2}\" course=\"{:.1}\"/><remarks>{}</remarks></detail>\
         </event>",
        uid,
        cot_type,
        track.last_update_us,
        track.last_update_us.saturating_add(15_000_000),
        lat,
        lon,
        ce90,
        track.track_id,
        speed_mps,
        course_deg,
        remarks
    ))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AsterixCat062Decoded {
    pub sac: u8,
    pub sic: u8,
    pub track_num: u16,
    pub x_m: f64,
    pub y_m: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
}

/// Encodes a fused track into a compact EUROCONTROL ASTERIX CAT-062 binary record (18 bytes).
/// Layout:
///   [0]     CAT = 62 (0x3E)
///   [1..3]  LEN = 18 (u16 BE)
///   [3]     FSPEC = 0xD8 (I062/010, I062/040, I062/100, I062/185)
///   [4..6]  I062/010 SAC (u8), SIC (u8)
///   [6..8]  I062/040 Track Number (u16 BE)
///   [8..14] I062/100 Cartesian X (i24 BE, 0.5 m LSB), Y (i24 BE, 0.5 m LSB)
///   [14..18] I062/185 Velocity Vx (i16 BE, 0.25 m/s LSB), Vy (i16 BE, 0.25 m/s LSB)
pub fn encode_asterix_cat062(sac: u8, sic: u8, track: &FusedTrack) -> Option<[u8; 18]> {
    if track.ekf.x.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let x_q = (track.ekf.x[0] * 2.0).round().clamp(-8_388_607.0, 8_388_607.0) as i32;
    let y_q = (track.ekf.x[1] * 2.0).round().clamp(-8_388_607.0, 8_388_607.0) as i32;
    let vx_q = (track.ekf.x[2] * 4.0).round().clamp(-32_767.0, 32_767.0) as i16;
    let vy_q = (track.ekf.x[3] * 4.0).round().clamp(-32_767.0, 32_767.0) as i16;

    let mut buf = [0u8; 18];
    buf[0] = 62;
    buf[1..3].copy_from_slice(&18u16.to_be_bytes());
    buf[3] = 0xD8;
    buf[4] = sac;
    buf[5] = sic;
    buf[6..8].copy_from_slice(&((track.track_id & 0xFFFF) as u16).to_be_bytes());
    let xb = x_q.to_be_bytes();
    let yb = y_q.to_be_bytes();
    buf[8..11].copy_from_slice(&xb[1..4]);
    buf[11..14].copy_from_slice(&yb[1..4]);
    buf[14..16].copy_from_slice(&vx_q.to_be_bytes());
    buf[16..18].copy_from_slice(&vy_q.to_be_bytes());
    Some(buf)
}

/// Decodes and validates an 18-byte ASTERIX CAT-062 record.
pub fn decode_asterix_cat062(buf: &[u8]) -> Option<AsterixCat062Decoded> {
    if buf.len() != 18 || buf[0] != 62 || u16::from_be_bytes([buf[1], buf[2]]) != 18 || buf[3] != 0xD8 {
        return None;
    }
    let sac = buf[4];
    let sic = buf[5];
    let track_num = u16::from_be_bytes([buf[6], buf[7]]);
    let x_sign = if (buf[8] & 0x80) != 0 { 0xFF } else { 0x00 };
    let y_sign = if (buf[11] & 0x80) != 0 { 0xFF } else { 0x00 };
    let x_q = i32::from_be_bytes([x_sign, buf[8], buf[9], buf[10]]);
    let y_q = i32::from_be_bytes([y_sign, buf[11], buf[12], buf[13]]);
    let vx_q = i16::from_be_bytes([buf[14], buf[15]]);
    let vy_q = i16::from_be_bytes([buf[16], buf[17]]);
    Some(AsterixCat062Decoded {
        sac,
        sic,
        track_num,
        x_m: (x_q as f64) * 0.5,
        y_m: (y_q as f64) * 0.5,
        vx_mps: (vx_q as f64) * 0.25,
        vy_mps: (vy_q as f64) * 0.25,
    })
}
