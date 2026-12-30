//! F16: Black-Box Mission Recorder & Deterministic Replay Engine (.ncuas binary format).
//! Stores every signed sensor observation with per-record IEEE CRC32 integrity and bounded-file
//! OOM protection for agency demos, operator training, and post-incident forensics.

use crate::crypto::crc32_ieee;
use crate::f01_nrff_ingest::SENSOR_FRAME_LEN;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub const NCUAS_MAGIC: [u8; 4] = *b"NCUA";
pub const NCUAS_VERSION: u8 = 2;
pub const RECORD_LEN: usize = 8 + 4 + SENSOR_FRAME_LEN + 4; // 92 bytes per record
pub const MAX_MISSION_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB OOM cap

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPacket {
    pub record_time_us: u64,
    pub node_id: u32,
    pub frame: [u8; SENSOR_FRAME_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecorderError {
    IoError,
    FileTooLarge,
    BadHeader,
    CorruptRecordCrc,
    TruncatedRecord,
}

pub struct MissionRecorder {
    file: File,
    pub records_written: u64,
}

impl MissionRecorder {
    pub fn create(path: &Path) -> Result<Self, RecorderError> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|_| RecorderError::IoError)?;
        let header = [NCUAS_MAGIC[0], NCUAS_MAGIC[1], NCUAS_MAGIC[2], NCUAS_MAGIC[3], NCUAS_VERSION, 0, 0, 0];
        file.write_all(&header).map_err(|_| RecorderError::IoError)?;
        Ok(Self {
            file,
            records_written: 0,
        })
    }

    pub fn append_record(
        &mut self,
        record_time_us: u64,
        node_id: u32,
        frame: &[u8; SENSOR_FRAME_LEN],
    ) -> Result<(), RecorderError> {
        let mut rec = [0u8; RECORD_LEN];
        rec[0..8].copy_from_slice(&record_time_us.to_le_bytes());
        rec[8..12].copy_from_slice(&node_id.to_le_bytes());
        rec[12..12 + SENSOR_FRAME_LEN].copy_from_slice(frame);
        let crc = crc32_ieee(&rec[..12 + SENSOR_FRAME_LEN]);
        rec[12 + SENSOR_FRAME_LEN..].copy_from_slice(&crc.to_le_bytes());
        self.file.write_all(&rec).map_err(|_| RecorderError::IoError)?;
        self.records_written += 1;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), RecorderError> {
        self.file.flush().map_err(|_| RecorderError::IoError)
    }
}

/// Reads and CRC32-verifies every record in a `.ncuas` mission file (bounded 64 MiB OOM cap).
pub fn read_verified_mission(path: &Path) -> Result<Vec<RecordedPacket>, RecorderError> {
    let mut file = File::open(path).map_err(|_| RecorderError::IoError)?;
    let meta_len = file.metadata().map_err(|_| RecorderError::IoError)?.len();
    if meta_len > MAX_MISSION_FILE_BYTES {
        return Err(RecorderError::FileTooLarge);
    }
    let mut data = Vec::with_capacity(meta_len as usize);
    file.read_to_end(&mut data).map_err(|_| RecorderError::IoError)?;

    if data.len() < 8 || data[0..4] != NCUAS_MAGIC || data[4] != NCUAS_VERSION {
        return Err(RecorderError::BadHeader);
    }
    let body = &data[8..];
    if body.len() % RECORD_LEN != 0 {
        return Err(RecorderError::TruncatedRecord);
    }

    let mut out = Vec::with_capacity(body.len() / RECORD_LEN);
    for chunk in body.chunks_exact(RECORD_LEN) {
        let expected_crc = crc32_ieee(&chunk[..12 + SENSOR_FRAME_LEN]);
        let got_crc = u32::from_le_bytes([
            chunk[RECORD_LEN - 4],
            chunk[RECORD_LEN - 3],
            chunk[RECORD_LEN - 2],
            chunk[RECORD_LEN - 1],
        ]);
        if expected_crc != got_crc {
            return Err(RecorderError::CorruptRecordCrc);
        }
        let record_time_us = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let node_id = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
        let mut frame = [0u8; SENSOR_FRAME_LEN];
        frame.copy_from_slice(&chunk[12..12 + SENSOR_FRAME_LEN]);
        out.push(RecordedPacket {
            record_time_us,
            node_id,
            frame,
        });
    }
    Ok(out)
}
