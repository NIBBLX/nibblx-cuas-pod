//! F10: 2-Pass SIV Nonce-Misuse-Resistant Encrypted C2 Envelope (adapted from nibblx-crypto SIV design).
//! Protects SAPIENT C2 reports from passive EW interception (OPSEC) and remains safe even if
//! a field node reboots and reuses an epoch/counter.

use crate::crypto::{ct_eq, hmac_sha256, sha256};

pub const NC2E_MAGIC: [u8; 4] = *b"NC2E";
pub const NC2E_SIV_LEN: usize = 16;
pub const NC2E_HEADER_LEN: usize = 4 + 4 + NC2E_SIV_LEN; // 24 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SivError {
    BadMagic,
    Truncated,
    AuthenticationFailed,
}

fn derive_subkeys(master_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut m_in = Vec::with_capacity(64);
    m_in.extend_from_slice(b"NIBBLX-CUAS-SIV-MAC-V1");
    m_in.extend_from_slice(master_key);
    let k_mac = sha256(&m_in);

    let mut e_in = Vec::with_capacity(64);
    e_in.extend_from_slice(b"NIBBLX-CUAS-SIV-ENC-V1");
    e_in.extend_from_slice(master_key);
    let k_enc = sha256(&e_in);

    (k_mac, k_enc)
}

fn compute_siv(k_mac: &[u8; 32], epoch: u32, ad: &[u8], plaintext: &[u8]) -> [u8; NC2E_SIV_LEN] {
    let mut buf = Vec::with_capacity(20 + ad.len() + plaintext.len());
    buf.extend_from_slice(&NC2E_MAGIC);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&(ad.len() as u32).to_le_bytes());
    buf.extend_from_slice(ad);
    buf.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
    buf.extend_from_slice(plaintext);
    let full = hmac_sha256(k_mac, &buf);
    let mut siv = [0u8; NC2E_SIV_LEN];
    siv.copy_from_slice(&full[..NC2E_SIV_LEN]);
    siv
}

fn ctr_xor(k_enc: &[u8; 32], siv: &[u8; NC2E_SIV_LEN], data: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut block_in = [0u8; 32 + NC2E_SIV_LEN + 4];
    block_in[0..32].copy_from_slice(k_enc);
    block_in[32..32 + NC2E_SIV_LEN].copy_from_slice(siv);

    for chunk in data.chunks_mut(32) {
        block_in[32 + NC2E_SIV_LEN..].copy_from_slice(&counter.to_le_bytes());
        let ks = sha256(&block_in);
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Seals a SAPIENT C2 payload into a 2-pass SIV authenticated & encrypted `NC2E` envelope.
pub fn seal_siv_c2(master_key: &[u8; 32], epoch: u32, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (k_mac, k_enc) = derive_subkeys(master_key);
    let siv = compute_siv(&k_mac, epoch, ad, plaintext);
    let mut ct = plaintext.to_vec();
    ctr_xor(&k_enc, &siv, &mut ct);

    let mut out = Vec::with_capacity(NC2E_HEADER_LEN + ct.len());
    out.extend_from_slice(&NC2E_MAGIC);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&siv);
    out.extend_from_slice(&ct);
    out
}

/// Opens and verifies an `NC2E` SIV envelope in constant time, returning `(epoch, plaintext)`.
pub fn open_siv_c2(master_key: &[u8; 32], ad: &[u8], envelope: &[u8]) -> Result<(u32, Vec<u8>), SivError> {
    if envelope.len() < NC2E_HEADER_LEN {
        return Err(SivError::Truncated);
    }
    if envelope[0..4] != NC2E_MAGIC {
        return Err(SivError::BadMagic);
    }
    let epoch = u32::from_le_bytes([envelope[4], envelope[5], envelope[6], envelope[7]]);
    let mut siv = [0u8; NC2E_SIV_LEN];
    siv.copy_from_slice(&envelope[8..24]);

    let (k_mac, k_enc) = derive_subkeys(master_key);
    let mut pt = envelope[24..].to_vec();
    ctr_xor(&k_enc, &siv, &mut pt);

    let expected_siv = compute_siv(&k_mac, epoch, ad, &pt);
    if !ct_eq(&expected_siv, &siv) {
        for b in pt.iter_mut() {
            *b = 0;
        }
        return Err(SivError::AuthenticationFailed);
    }
    Ok((epoch, pt))
}
