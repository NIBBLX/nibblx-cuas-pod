//! F09: DDIL GF(256) Rateless RLNC + Authenticated Pollution Quarantine (from nibblx-ddil / nibblx-orbit).
//! Enables 100% lossless SAPIENT C2 recovery over jammed/lossy UDP or LoRa links with zero ARQ.

use crate::crypto::{ct_eq, hmac_sha256};

pub const RLNC_MAGIC: [u8; 4] = *b"NRLC";
pub const RLNC_MAX_K: usize = 16;
pub const RLNC_TAG_LEN: usize = 16;

/// Branchless GF(256) multiplication modulo irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
#[inline]
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1Bu8 & hi);
        b >>= 1;
    }
    p
}

/// Branchless GF(256) multiplicative inverse via Itoh-Tsujii chain (a^254 = 7 squarings + 4 muls).
/// Returns 0 for a == 0.
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_mul(a3, a3);
    let a12 = gf_mul(a6, a6);
    let a15 = gf_mul(a12, a3);
    let a30 = gf_mul(a15, a15);
    let a60 = gf_mul(a30, a30);
    let a120 = gf_mul(a60, a60);
    let a127 = gf_mul(a120, gf_mul(a6, a));
    gf_mul(a127, a127)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RlncError {
    InvalidK,
    EmptyPayload,
    BadMagic,
    BadLength,
    BadMac,
    GenerationMismatch,
}

/// Deterministic non-zero GF(256) coding coefficient derived from (gen_id, symbol_idx, src_idx).
fn deterministic_coeff(gen_id: u32, symbol_idx: u16, src_idx: usize) -> u8 {
    let mut x = (gen_id as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ ((symbol_idx as u64).wrapping_add(1).wrapping_mul(0xBF58_476D_1CE4_E5B9))
        ^ ((src_idx as u64).wrapping_add(1).wrapping_mul(0x94D0_49BB_1331_11EB));
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    let c = (x & 0xFF) as u8;
    if c == 0 { 1 } else { c }
}

/// Encodes `K` source payloads into `total_symbols` (>= K) authenticated GF(256) RLNC wire frames.
/// Wire layout:
/// [0..4]   magic "NRLC"
/// [4..8]   gen_id (u32 LE)
/// [8]      k (u8, 1..=16)
/// [9..11]  payload_len (u16 LE, uniform padded block length)
/// [11..11+k] coefficients in GF(256)
/// [11+k..11+k+payload_len] coded payload bytes
/// [..+16]  HMAC-SHA256 truncated to 16 bytes (pollution quarantine gate)
pub fn rlnc_encode_generation(
    gen_id: u32,
    sources: &[&[u8]],
    total_symbols: usize,
    mac_key: &[u8; 32],
) -> Result<Vec<Vec<u8>>, RlncError> {
    let k = sources.len();
    if k == 0 || k > RLNC_MAX_K || total_symbols < k {
        return Err(RlncError::InvalidK);
    }
    let payload_len = sources.iter().map(|s| s.len()).max().unwrap_or(0);
    if payload_len == 0 || payload_len > u16::MAX as usize {
        return Err(RlncError::EmptyPayload);
    }

    let mut out = Vec::with_capacity(total_symbols);
    for sym in 0..total_symbols {
        let mut coeffs = vec![0u8; k];
        if sym < k {
            // Systematic fast-path (from nibblx-orbit): first K symbols are unit vectors
            coeffs[sym] = 1;
        } else {
            for (j, c) in coeffs.iter_mut().enumerate() {
                *c = deterministic_coeff(gen_id, sym as u16, j);
            }
        }

        let mut coded = vec![0u8; payload_len];
        for (j, src) in sources.iter().enumerate() {
            let c = coeffs[j];
            if c == 0 {
                continue;
            }
            if c == 1 {
                for (dst, &b) in coded.iter_mut().zip(src.iter()) {
                    *dst ^= b;
                }
            } else {
                for (dst, &b) in coded.iter_mut().zip(src.iter()) {
                    *dst ^= gf_mul(c, b);
                }
            }
        }

        let mut frame = Vec::with_capacity(11 + k + payload_len + RLNC_TAG_LEN);
        frame.extend_from_slice(&RLNC_MAGIC);
        frame.extend_from_slice(&gen_id.to_le_bytes());
        frame.push(k as u8);
        frame.extend_from_slice(&(payload_len as u16).to_le_bytes());
        frame.extend_from_slice(&coeffs);
        frame.extend_from_slice(&coded);
        let mac = hmac_sha256(mac_key, &frame);
        frame.extend_from_slice(&mac[..RLNC_TAG_LEN]);
        out.push(frame);
    }
    Ok(out)
}

/// Incremental GF(256) Gaussian elimination decoder with MAC-before-insert pollution quarantine.
pub struct RlncDecoder {
    gen_id: u32,
    k: usize,
    payload_len: usize,
    pivots: Vec<Option<(Vec<u8>, Vec<u8>)>>,
    rank: usize,
    pub quarantined_packets: u64,
}

impl RlncDecoder {
    pub fn new(gen_id: u32, k: usize, payload_len: usize) -> Result<Self, RlncError> {
        if k == 0 || k > RLNC_MAX_K {
            return Err(RlncError::InvalidK);
        }
        if payload_len == 0 || payload_len > u16::MAX as usize {
            return Err(RlncError::EmptyPayload);
        }
        Ok(Self {
            gen_id,
            k,
            payload_len,
            pivots: vec![None; k],
            rank: 0,
            quarantined_packets: 0,
        })
    }

    pub fn rank(&self) -> usize {
        self.rank
    }

    pub fn is_complete(&self) -> bool {
        self.rank == self.k
    }

    /// Verifies MAC first (rejects polluted/Byzantine frames), then inserts into RREF basis.
    /// Returns `Ok(true)` if the symbol increased linear rank.
    pub fn absorb_frame(&mut self, frame: &[u8], mac_key: &[u8; 32]) -> Result<bool, RlncError> {
        if frame.len() < 11 + RLNC_TAG_LEN {
            self.quarantined_packets += 1;
            return Err(RlncError::BadLength);
        }
        if frame[0..4] != RLNC_MAGIC {
            self.quarantined_packets += 1;
            return Err(RlncError::BadMagic);
        }
        let body_len = frame.len() - RLNC_TAG_LEN;
        let expected_mac = hmac_sha256(mac_key, &frame[..body_len]);
        if !ct_eq(&expected_mac[..RLNC_TAG_LEN], &frame[body_len..]) {
            self.quarantined_packets += 1;
            return Err(RlncError::BadMac);
        }

        let gen_id = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let k = frame[8] as usize;
        let plen = u16::from_le_bytes([frame[9], frame[10]]) as usize;
        if gen_id != self.gen_id || k != self.k || plen != self.payload_len {
            return Err(RlncError::GenerationMismatch);
        }
        if body_len != 11 + k + plen {
            self.quarantined_packets += 1;
            return Err(RlncError::BadLength);
        }

        let mut coeffs = frame[11..11 + k].to_vec();
        let mut data = frame[11 + k..11 + k + plen].to_vec();

        // Forward elimination against existing pivots
        for col in 0..self.k {
            let factor = coeffs[col];
            if factor == 0 {
                continue;
            }
            if let Some((ref p_coeffs, ref p_data)) = self.pivots[col] {
                for j in col..self.k {
                    coeffs[j] ^= gf_mul(factor, p_coeffs[j]);
                }
                for (d, &pd) in data.iter_mut().zip(p_data.iter()) {
                    *d ^= gf_mul(factor, pd);
                }
            } else {
                // Found new pivot column: normalize row so coeffs[col] == 1
                let inv = gf_inv(factor);
                for j in col..self.k {
                    coeffs[j] = gf_mul(coeffs[j], inv);
                }
                for d in data.iter_mut() {
                    *d = gf_mul(*d, inv);
                }
                self.pivots[col] = Some((coeffs, data));
                self.rank += 1;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Back-substitutes once rank == k to recover all `k` original payloads bit-exact.
    pub fn decode_all(&self) -> Option<Vec<Vec<u8>>> {
        if !self.is_complete() {
            return None;
        }
        let mut coeffs: Vec<Vec<u8>> = Vec::with_capacity(self.k);
        let mut data: Vec<Vec<u8>> = Vec::with_capacity(self.k);
        for slot in &self.pivots {
            let (c, d) = slot.as_ref()?;
            coeffs.push(c.clone());
            data.push(d.clone());
        }
        for col in (0..self.k).rev() {
            for row in 0..col {
                let factor = coeffs[row][col];
                if factor != 0 {
                    coeffs[row][col] = 0;
                    for i in 0..self.payload_len {
                        let v = gf_mul(factor, data[col][i]);
                        data[row][i] ^= v;
                    }
                }
            }
        }
        Some(data)
    }
}
