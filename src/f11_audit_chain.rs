//! F11: Canonical Hash-Chained ROE Forensic Audit Log (from nibblx-tactical-node).
//! Records every threat adjudication in a bounded, tamper-evident SHA-256 hash chain.

use crate::crypto::sha256;
use crate::f05_threat_adjudicator::ThreatClass;

pub const DEFAULT_MAX_AUDIT_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_us: u64,
    pub track_id: u32,
    pub threat: ThreatClass,
    pub x_m: f64,
    pub y_m: f64,
    pub sapient_sha256: [u8; 32],
    pub chain_hash: [u8; 32],
}

pub struct RoeAuditChain {
    max_entries: usize,
    anchor_hash: [u8; 32],
    head_hash: [u8; 32],
    next_seq: u64,
    entries: Vec<AuditEntry>,
}

impl Default for RoeAuditChain {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AUDIT_ENTRIES)
    }
}

impl RoeAuditChain {
    pub fn new(max_entries: usize) -> Self {
        let genesis = sha256(b"NIBBLX-CUAS-POD-ROE-AUDIT-GENESIS-V1");
        Self {
            max_entries: max_entries.max(1),
            anchor_hash: genesis,
            head_hash: genesis,
            next_seq: 1,
            entries: Vec::new(),
        }
    }

    fn compute_entry_hash(
        prev_hash: &[u8; 32],
        seq: u64,
        timestamp_us: u64,
        track_id: u32,
        threat: ThreatClass,
        x_m: f64,
        y_m: f64,
        sapient_sha256: &[u8; 32],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 4 + 1 + 8 + 8 + 32);
        buf.extend_from_slice(prev_hash);
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&timestamp_us.to_le_bytes());
        buf.extend_from_slice(&track_id.to_le_bytes());
        buf.push(threat as u8);
        buf.extend_from_slice(&x_m.to_le_bytes());
        buf.extend_from_slice(&y_m.to_le_bytes());
        buf.extend_from_slice(sapient_sha256);
        sha256(&buf)
    }

    pub fn record(
        &mut self,
        timestamp_us: u64,
        track_id: u32,
        threat: ThreatClass,
        x_m: f64,
        y_m: f64,
        sapient_report: &[u8],
    ) -> &AuditEntry {
        let sapient_sha256 = sha256(sapient_report);
        let seq = self.next_seq;
        self.next_seq += 1;
        let chain_hash = Self::compute_entry_hash(
            &self.head_hash,
            seq,
            timestamp_us,
            track_id,
            threat,
            x_m,
            y_m,
            &sapient_sha256,
        );
        self.head_hash = chain_hash;

        if self.entries.len() == self.max_entries {
            let evicted = self.entries.remove(0);
            self.anchor_hash = evicted.chain_hash;
        }
        self.entries.push(AuditEntry {
            seq,
            timestamp_us,
            track_id,
            threat,
            x_m,
            y_m,
            sapient_sha256,
            chain_hash,
        });
        self.entries.last().expect("just pushed")
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn entries_mut(&mut self) -> &mut [AuditEntry] {
        &mut self.entries
    }

    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    /// Recomputes every SHA-256 link from `anchor_hash` to `head_hash`.
    /// Detects any 1-bit tamper, deletion, or reordering.
    pub fn verify_chain(&self) -> bool {
        let mut prev = self.anchor_hash;
        for (i, e) in self.entries.iter().enumerate() {
            if i > 0 && e.seq != self.entries[i - 1].seq + 1 {
                return false;
            }
            let expected = Self::compute_entry_hash(
                &prev,
                e.seq,
                e.timestamp_us,
                e.track_id,
                e.threat,
                e.x_m,
                e.y_m,
                &e.sapient_sha256,
            );
            if expected != e.chain_hash {
                return false;
            }
            prev = e.chain_hash;
        }
        prev == self.head_hash
    }
}
