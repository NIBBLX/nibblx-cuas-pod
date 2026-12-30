//! F07: Production UDP Ingest & SAPIENT/SIV/RLNC Egress Engine (std::net::UdpSocket, zero deps).

use crate::f01_nrff_ingest::SENSOR_FRAME_LEN;
use crate::f08_pod_engine::{CuasPodEngine, IngestOutcome};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

#[derive(Debug, Default, Clone, Copy)]
pub struct DaemonStats {
    pub rx_packets: u64,
    pub rx_valid_frames: u64,
    pub rx_rejected_frames: u64,
    pub tx_sapient_reports: u64,
    pub tx_encrypted_reports: u64,
}

/// Runs a bounded-iteration or continuous UDP sensor-fusion loop:
/// expects 80-byte datagrams: [4-byte LE node_id] + [76-byte signed NRFF/NACO/NLTE frame].
/// Emits SIV-encrypted `NC2E` envelopes whenever F10 encryption is enabled on `engine`
/// (fail-closed confidentiality), otherwise emits SHA-256 verified BSI Flex 335 SAPIENT binary reports.
pub fn run_udp_fusion_loop(
    bind_addr: &str,
    c2_dest: SocketAddr,
    engine: &mut CuasPodEngine,
    max_packets: Option<u64>,
    read_timeout_ms: u64,
) -> std::io::Result<DaemonStats> {
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(Duration::from_millis(read_timeout_ms.max(10))))?;

    let mut stats = DaemonStats::default();
    let mut buf = [0u8; 256];

    loop {
        if let Some(limit) = max_packets {
            if stats.rx_packets >= limit {
                break;
            }
        }
        match sock.recv_from(&mut buf) {
            Ok((n, _peer)) => {
                stats.rx_packets += 1;
                if n != 4 + SENSOR_FRAME_LEN {
                    stats.rx_rejected_frames += 1;
                    continue;
                }
                let node_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let frame = &buf[4..4 + SENSOR_FRAME_LEN];
                match engine.ingest_signed_frame(node_id, frame) {
                    IngestOutcome::FusedTrack {
                        sapient_report,
                        encrypted_c2_envelope,
                        ..
                    } => {
                        stats.rx_valid_frames += 1;
                        let wire_payload = match encrypted_c2_envelope.as_deref() {
                            Some(env) => {
                                stats.tx_encrypted_reports += 1;
                                env
                            }
                            None => sapient_report.as_slice(),
                        };
                        if sock.send_to(wire_payload, c2_dest).is_ok() {
                            stats.tx_sapient_reports += 1;
                        }
                    }
                    IngestOutcome::BufferedSingleRay { .. } => {
                        stats.rx_valid_frames += 1;
                    }
                    IngestOutcome::Rejected(_) => {
                        stats.rx_rejected_frames += 1;
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if max_packets.is_some() {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(stats)
}
