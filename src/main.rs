//! nibblx-cuas-pod v1.1.0 — Production UDP Sensor-Fusion Daemon & F01-F11 Self-Test CLI.

use nibblx_cuas_pod::f01_nrff_ingest::{SensorModality, SensorObservation, FLAG_UNKNOWN_THREAT};
use nibblx_cuas_pod::f06_sapient_proto::verify_sapient_report_integrity;
use nibblx_cuas_pod::f07_udp_daemon::run_udp_fusion_loop;
use nibblx_cuas_pod::f08_pod_engine::CuasPodEngine;
use nibblx_cuas_pod::f09_ddil_rlnc::{rlnc_encode_generation, RlncDecoder};
use nibblx_cuas_pod::f10_siv_c2_crypto::open_siv_c2;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

fn run_production_self_test() {
    println!("nibblx-cuas-pod v1.1.0 — Unified Passive C-UAS & DDIL Fusion Pod (F01-F11)");
    println!("==========================================================================");

    let key1 = [0x41u8; 32];
    let key2 = [0x42u8; 32];
    let siv_key = [0x5Au8; 32];
    let rlnc_key = [0x7Eu8; 32];

    let mut engine = CuasPodEngine::new("NIBBLX-POD-01");
    engine.enable_siv_c2_encryption(siv_key, 1);
    assert!(engine.register_node(1, 0.0, 0.0, 0.6, key1));
    assert!(engine.register_node(2, 400.0, 0.0, 0.6, key2));

    // Verify BSI Flex 335 v2.0 Registration & StatusReport (Heartbeat)
    let reg = engine.registration_report(1_000_000);
    assert!(verify_sapient_report_integrity(&reg));

    let c2_sock = UdpSocket::bind("127.0.0.1:0").expect("bind c2");
    let c2_addr = c2_sock.local_addr().expect("c2 local_addr");
    c2_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("c2 read timeout");

    let ingest_probe = UdpSocket::bind("127.0.0.1:0").expect("bind probe");
    let ingest_addr = ingest_probe.local_addr().expect("probe local_addr");
    drop(ingest_probe);

    let sender_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        for step in 1..=200u32 {
            let tx_x = 200.0 + (step as f64) * 0.5;
            let tx_y: f64 = 200.0;
            let b1 = tx_y.atan2(tx_x - 0.0).to_degrees();
            let b2 = tx_y.atan2(tx_x - 400.0).to_degrees();
            let ts = 1_000_000u64 + (step as u64) * 50_000;

            let o1 = SensorObservation {
                modality: SensorModality::RfFingerprint,
                node_id: 1,
                seq: step,
                emitter_id: 0,
                flags: FLAG_UNKNOWN_THREAT,
                timestamp_us: ts,
                bearing_deg: b1,
                aux_metric: -1450.0,
            };
            let o2 = SensorObservation {
                modality: SensorModality::AcousticArray,
                node_id: 2,
                seq: step,
                emitter_id: 0,
                flags: 0,
                timestamp_us: ts + 5_000,
                bearing_deg: b2,
                aux_metric: 18.0,
            };

            let mut p1 = [0u8; 80];
            p1[0..4].copy_from_slice(&1u32.to_le_bytes());
            p1[4..80].copy_from_slice(&o1.seal(&key1).expect("seal o1"));
            let _ = tx.send_to(&p1, ingest_addr);

            let mut p2 = [0u8; 80];
            p2[0..4].copy_from_slice(&2u32.to_le_bytes());
            p2[4..80].copy_from_slice(&o2.seal(&key2).expect("seal o2"));
            let _ = tx.send_to(&p2, ingest_addr);
        }
    });

    // C2 receiver decrypts live NC2E SIV envelopes over UDP AND verifies inner SAPIENT SHA-256!
    let c2_handle = thread::spawn(move || {
        let mut verified = 0u64;
        let mut captured_envelopes: Vec<Vec<u8>> = Vec::new();
        let mut rbuf = [0u8; 512];
        while let Ok((n, _)) = c2_sock.recv_from(&mut rbuf) {
            if let Ok((_ep, pt)) = open_siv_c2(&siv_key, b"NIBBLX-POD-01", &rbuf[..n]) {
                if verify_sapient_report_integrity(&pt) {
                    verified += 1;
                    if captured_envelopes.len() < 4 {
                        captured_envelopes.push(rbuf[..n].to_vec());
                    }
                }
            }
        }
        (verified, captured_envelopes)
    });

    let t0 = Instant::now();
    let stats = run_udp_fusion_loop(&ingest_addr.to_string(), c2_addr, &mut engine, Some(400), 400)
        .expect("udp fusion loop");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    sender_handle.join().expect("sender join");
    let (verified_reports, siv_envelopes) = c2_handle.join().expect("c2 join");

    let status_hb = engine.status_report(11_000_000);
    assert!(verify_sapient_report_integrity(&status_hb));

    // F09 DDIL RLNC Live Proof over captured live SIV-encrypted C2 envelopes:
    // Encode K=4 into N=6 GF(256) symbols, drop 2 (33% jamming loss) + inject 1 Byzantine corrupt packet
    if siv_envelopes.len() == 4 {
        let refs: Vec<&[u8]> = siv_envelopes.iter().map(|v| v.as_slice()).collect();
        let max_len = refs.iter().map(|r| r.len()).max().unwrap_or(0);
        let coded = rlnc_encode_generation(77, &refs, 6, &rlnc_key).expect("rlnc encode");
        let mut dec = RlncDecoder::new(77, 4, max_len).expect("rlnc dec");
        let mut polluted = coded[0].clone();
        polluted[15] ^= 0xFF;
        assert!(dec.absorb_frame(&polluted, &rlnc_key).is_err());
        for &idx in &[1usize, 3, 4, 5] {
            let _ = dec.absorb_frame(&coded[idx], &rlnc_key).expect("valid sym");
        }
        let recovered = dec.decode_all().expect("full rank recovery");
        let mut siv_ok = 0usize;
        for (i, rec) in recovered.iter().enumerate() {
            let orig_len = siv_envelopes[i].len();
            let (_ep, pt) = open_siv_c2(&siv_key, b"NIBBLX-POD-01", &rec[..orig_len]).expect("siv open");
            assert!(verify_sapient_report_integrity(&pt));
            siv_ok += 1;
        }
        println!(
            "[F09/F10 DDIL RLNC + SIV] 4/4 SAPIENT recovered under 33% jamming loss | {} Byzantine quarantined | {}/4 SIV decrypted",
            dec.quarantined_packets, siv_ok
        );
    }

    println!(
        "[F01-F11 Live UDP Loop] {} rx packets ({} valid, {} rejected) in {:.2} ms",
        stats.rx_packets, stats.rx_valid_frames, stats.rx_rejected_frames, elapsed_ms
    );
    println!(
        "[F06/F10 SAPIENT+SIV C2] {} encrypted reports emitted | {} decrypted & SHA-256 verified | Reg+Status OK",
        stats.tx_encrypted_reports, verified_reports
    );
    println!(
        "[F11 ROE Audit Chain] {} chained entries | verify_chain={}",
        engine.audit_chain.entries().len(),
        engine.audit_chain.verify_chain()
    );
    if let Some(tr) = engine.track_table.tracks().first() {
        println!(
            "[F02/F03/F05 Track #{}] pos=({:.1}m, {:.1}m) vel=({:.1}, {:.1}) m/s | threat={} | hits={}",
            tr.track_id,
            tr.ekf.x[0],
            tr.ekf.x[1],
            tr.ekf.x[2],
            tr.ekf.x[3],
            tr.threat.as_label(),
            tr.hits
        );
    }
    println!("Status: READY");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 5 && args[1] == "--listen" && args[3] == "--c2" {
        let bind_addr = &args[2];
        let c2_dest: SocketAddr = args[4].parse().expect("valid --c2 ip:port");
        let mut engine = CuasPodEngine::new("NIBBLX-POD-PROD");
        let _ = engine.register_node(1, 0.0, 0.0, 0.6, [0x41; 32]);
        let _ = engine.register_node(2, 400.0, 0.0, 0.6, [0x42; 32]);
        if args.iter().any(|a| a == "--siv-c2") {
            engine.enable_siv_c2_encryption([0x5Au8; 32], 1);
        }
        println!("nibblx-cuas-pod v1.1.0 listening on {} -> SAPIENT C2 {}", bind_addr, c2_dest);
        if let Err(e) = run_udp_fusion_loop(bind_addr, c2_dest, &mut engine, None, 1000) {
            eprintln!("Fatal UDP daemon error: {}", e);
            std::process::exit(1);
        }
    } else {
        run_production_self_test();
    }
}
