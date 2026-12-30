//! F01: Authenticated Multi-Sensor Wire Ingest (76-byte NRFF from nibblx-rff + NACO Acoustic + NLTE Passive LTE).

use crate::crypto::{crc32_ieee, ct_eq, hmac_sha256};

pub const NRFF_MAGIC: [u8; 4] = *b"NRFF";
pub const NACO_MAGIC: [u8; 4] = *b"NACO";
pub const NLTE_MAGIC: [u8; 4] = *b"NLTE";

/// Exact wire-compatible 76-byte frame from nibblx-rff v1.0.1 (R06) and nibblx-pnt (M07/M08).
pub const SENSOR_FRAME_LEN: usize = 76;

pub const FLAG_UNKNOWN_THREAT: u32 = 1 << 0;
pub const FLAG_REPLAY_OR_CLONE: u32 = 1 << 1;
pub const FLAG_DRIFT_COMPENSATED: u32 = 1 << 2;
pub const FLAG_READY_FOR_ENROLLMENT: u32 = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorModality {
    RfFingerprint, // nibblx-rff NRFF
    AcousticArray, // nibblx-pnt M07 NACO
    PassiveLte,    // nibblx-pnt M08 NLTE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestError {
    BadLength,
    UnknownMagic,
    BadMac,
    BadCrc,
    InvalidSequence,
    ReplayDetected,
    NonFiniteField,
    OutOfRangeBearing,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensorObservation {
    pub modality: SensorModality,
    pub node_id: u32,
    pub seq: u32,
    pub emitter_id: u32, // 0 = unknown / non-RF
    pub flags: u32,
    pub timestamp_us: u64,
    pub bearing_deg: f64, // [-180, +180] deg
    pub aux_metric: f64,  // CFO Hz (NRFF) or SNR/Doppler (NACO/NLTE)
}

impl SensorObservation {
    /// Seals an observation into the exact 76-byte authenticated wire format (bit-identical to nibblx-rff v1.0.1 R06).
    pub fn seal(&self, mac_key: &[u8; 32]) -> Result<[u8; SENSOR_FRAME_LEN], IngestError> {
        if self.seq == 0 {
            return Err(IngestError::InvalidSequence);
        }
        if !self.bearing_deg.is_finite() || !self.aux_metric.is_finite() {
            return Err(IngestError::NonFiniteField);
        }
        if self.bearing_deg < -180.0 || self.bearing_deg > 180.0 {
            return Err(IngestError::OutOfRangeBearing);
        }
        let magic = match self.modality {
            SensorModality::RfFingerprint => NRFF_MAGIC,
            SensorModality::AcousticArray => NACO_MAGIC,
            SensorModality::PassiveLte => NLTE_MAGIC,
        };
        let mut buf = [0u8; SENSOR_FRAME_LEN];
        buf[0..4].copy_from_slice(&magic);
        buf[4..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..12].copy_from_slice(&self.emitter_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.timestamp_us.to_le_bytes());
        buf[24..32].copy_from_slice(&self.bearing_deg.to_le_bytes());
        buf[32..40].copy_from_slice(&self.aux_metric.to_le_bytes());
        let crc = crc32_ieee(&buf[0..40]);
        buf[40..44].copy_from_slice(&crc.to_le_bytes());
        let tag = hmac_sha256(mac_key, &buf[0..44]);
        buf[44..76].copy_from_slice(&tag);
        Ok(buf)
    }

    /// Verifies HMAC-SHA256 (constant-time), IEEE CRC32, finite bounds, and per-node monotonic anti-replay.
    pub fn open(
        raw: &[u8],
        node_id: u32,
        mac_key: &[u8; 32],
        last_seq: &mut u32,
    ) -> Result<Self, IngestError> {
        if raw.len() != SENSOR_FRAME_LEN {
            return Err(IngestError::BadLength);
        }
        let modality = if raw[0..4] == NRFF_MAGIC {
            SensorModality::RfFingerprint
        } else if raw[0..4] == NACO_MAGIC {
            SensorModality::AcousticArray
        } else if raw[0..4] == NLTE_MAGIC {
            SensorModality::PassiveLte
        } else {
            return Err(IngestError::UnknownMagic);
        };

        let expected_tag = hmac_sha256(mac_key, &raw[0..44]);
        if !ct_eq(&expected_tag, &raw[44..76]) {
            return Err(IngestError::BadMac);
        }
        let expected_crc = crc32_ieee(&raw[0..40]);
        let got_crc = u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]);
        if expected_crc != got_crc {
            return Err(IngestError::BadCrc);
        }
        let seq = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if seq == 0 {
            return Err(IngestError::InvalidSequence);
        }
        if seq <= *last_seq {
            return Err(IngestError::ReplayDetected);
        }
        let emitter_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let timestamp_us = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let bearing_deg = f64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        let aux_metric = f64::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);
        if !bearing_deg.is_finite() || !aux_metric.is_finite() {
            return Err(IngestError::NonFiniteField);
        }
        if bearing_deg < -180.0 || bearing_deg > 180.0 {
            return Err(IngestError::OutOfRangeBearing);
        }
        *last_seq = seq;
        Ok(Self {
            modality,
            node_id,
            seq,
            emitter_id,
            flags,
            timestamp_us,
            bearing_deg,
            aux_metric,
        })
    }
}
