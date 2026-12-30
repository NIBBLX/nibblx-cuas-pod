//! F06: Zero-Dependency BSI Flex 335 v2.0 (SAPIENT / NATO STANREC 4869) Binary Protobuf Wire Encoder.
//! Supports Registration, StatusReport (Heartbeat), and DetectionReport with ENU accuracy & SHA-256 integrity.

use crate::crypto::{ct_eq, sha256};
use crate::f04_track_assoc::FusedTrack;

/// Pure-Rust Protobuf varint encoder (wire type 0).
fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            buf.push(byte);
        } else {
            buf.push(byte);
            break;
        }
    }
}

/// Protobuf field tag = (field_number << 3) | wire_type.
fn push_tag(buf: &mut Vec<u8>, field_num: u32, wire_type: u8) {
    push_varint(buf, ((field_num as u64) << 3) | (wire_type as u64));
}

fn push_u64_field(buf: &mut Vec<u8>, field_num: u32, v: u64) {
    push_tag(buf, field_num, 0);
    push_varint(buf, v);
}

fn push_f64_field(buf: &mut Vec<u8>, field_num: u32, v: f64) {
    push_tag(buf, field_num, 1); // wire type 1 = 64-bit IEEE-754 little-endian
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_bytes_field(buf: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    push_tag(buf, field_num, 2); // wire type 2 = length-delimited
    push_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

/// Appends field 8 (32-byte SHA-256 integrity digest of preceding protobuf bytes).
fn finalize_with_sha256(payload: &mut Vec<u8>) {
    let digest = sha256(payload);
    push_bytes_field(payload, 8, &digest);
}

/// Encodes a BSI Flex 335 v2.0 compatible binary Protobuf Registration message for the Fusion Pod.
pub fn encode_sapient_registration(
    fusion_node_id: &str,
    timestamp_us: u64,
    registered_sensors: u32,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96);
    push_u64_field(&mut payload, 1, timestamp_us);
    push_bytes_field(&mut payload, 2, fusion_node_id.as_bytes());
    push_bytes_field(&mut payload, 3, b"FUSION_NODE");
    push_bytes_field(&mut payload, 4, b"BSI_FLEX_335_V2.0");
    push_u64_field(&mut payload, 5, registered_sensors as u64);
    push_bytes_field(&mut payload, 6, b"PASSIVE_RF+ACOUSTIC+PASSIVE_LTE");
    finalize_with_sha256(&mut payload);
    payload
}

/// Encodes a BSI Flex 335 v2.0 compatible binary Protobuf StatusReport (Heartbeat).
pub fn encode_sapient_status_report(
    fusion_node_id: &str,
    timestamp_us: u64,
    system_ok: bool,
    active_tracks: u32,
    audit_chain_entries: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96);
    push_u64_field(&mut payload, 1, timestamp_us);
    push_bytes_field(&mut payload, 2, fusion_node_id.as_bytes());
    push_bytes_field(
        &mut payload,
        3,
        if system_ok { b"SYSTEM_OK" } else { b"SYSTEM_WARNING" },
    );
    push_u64_field(&mut payload, 4, active_tracks as u64);
    push_u64_field(&mut payload, 5, audit_chain_entries);
    finalize_with_sha256(&mut payload);
    payload
}

/// Encodes a fused track into a BSI Flex 335 v2.0 compatible binary Protobuf DetectionReport.
/// Field layout:
///   1: timestamp_us (varint uint64)
///   2: fusion_node_id (string)
///   3: track_id (varint uint32)
///   4: location_enu { 1: x_m, 2: y_m, 3: vx_mps, 4: vy_mps, 5: sigma_x_m, 6: sigma_y_m }
///   5: classification_label (string)
///   6: threat_code (varint uint32)
///   7: hits (varint uint32)
///   8: sha256_integrity (32-byte digest of fields 1..7)
pub fn encode_sapient_detection_report(fusion_node_id: &str, track: &FusedTrack) -> Option<Vec<u8>> {
    if track.ekf.x.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let sigma_x = track.ekf.p[0][0].max(0.0).sqrt();
    let sigma_y = track.ekf.p[1][1].max(0.0).sqrt();
    if !sigma_x.is_finite() || !sigma_y.is_finite() {
        return None;
    }

    // Submessage: ENU Location + Velocity + 1-sigma position accuracy
    let mut loc = Vec::with_capacity(60);
    push_f64_field(&mut loc, 1, track.ekf.x[0]);
    push_f64_field(&mut loc, 2, track.ekf.x[1]);
    push_f64_field(&mut loc, 3, track.ekf.x[2]);
    push_f64_field(&mut loc, 4, track.ekf.x[3]);
    push_f64_field(&mut loc, 5, sigma_x);
    push_f64_field(&mut loc, 6, sigma_y);

    let mut payload = Vec::with_capacity(144);
    push_u64_field(&mut payload, 1, track.last_update_us);
    push_bytes_field(&mut payload, 2, fusion_node_id.as_bytes());
    push_u64_field(&mut payload, 3, track.track_id as u64);
    push_bytes_field(&mut payload, 4, &loc);
    push_bytes_field(&mut payload, 5, track.threat.as_label().as_bytes());
    push_u64_field(&mut payload, 6, track.threat.as_code() as u64);
    push_u64_field(&mut payload, 7, track.hits as u64);

    finalize_with_sha256(&mut payload);
    Some(payload)
}

/// Verifies the trailing field-8 SHA-256 integrity digest of any SAPIENT binary message
/// (Registration, StatusReport, or DetectionReport).
pub fn verify_sapient_report_integrity(frame: &[u8]) -> bool {
    // Trailing field 8 = tag 0x42 (field 8, wire type 2) + len 0x20 (32) + 32 bytes = 34 bytes
    if frame.len() < 36 {
        return false;
    }
    let split = frame.len() - 34;
    if frame[split] != 0x42 || frame[split + 1] != 0x20 {
        return false;
    }
    let expected = sha256(&frame[..split]);
    ct_eq(&expected, &frame[split + 2..])
}
