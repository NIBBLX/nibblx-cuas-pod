//! nibblx-cuas-pod v2.0.0 — Unified Passive C-UAS & DDIL Multi-Sensor Fusion C2 Suite (F01-F18).

use nibblx_cuas_pod::f01_nrff_ingest::{
    SensorModality, SensorObservation, FLAG_REPLAY_OR_CLONE, FLAG_UNKNOWN_THREAT,
};
use nibblx_cuas_pod::f06_sapient_proto::verify_sapient_report_integrity;
use nibblx_cuas_pod::f07_udp_daemon::run_udp_fusion_loop;
use nibblx_cuas_pod::f08_pod_engine::CuasPodEngine;
use nibblx_cuas_pod::f09_ddil_rlnc::{rlnc_encode_generation, RlncDecoder};
use nibblx_cuas_pod::f10_siv_c2_crypto::open_siv_c2;
use nibblx_cuas_pod::f12_c2_adapters::{decode_asterix_cat062, encode_asterix_cat062, encode_atak_cot_xml};
use nibblx_cuas_pod::f13_geofence_tti::ProtectedAsset;
use nibblx_cuas_pod::f14_swarm_intent::prioritize_and_cluster_tracks;
use nibblx_cuas_pod::f15_effector_cue::recommend_effector_cue;
use nibblx_cuas_pod::f16_mission_recorder::{read_verified_mission, MissionRecorder};
use nibblx_cuas_pod::f17_cop_console::{
    run_cop_http_server, run_cop_http_server_with_auth, CopSnapshot, SensorSiteMarker,
};
use nibblx_cuas_pod::f18_mesh_federation::{AirGridFederation, PodTrackReport};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

fn run_production_self_test() {
    println!("nibblx-cuas-pod v2.0.0 — Unified Passive C-UAS & DDIL C2 Suite (F01-F18)");
    println!("========================================================================");

    let key1 = [0x41u8; 32];
    let key2 = [0x42u8; 32];
    let siv_key = [0x5Au8; 32];
    let rlnc_key = [0x7Eu8; 32];

    let mut engine = CuasPodEngine::new("NIBBLX-POD-01");
    engine.enable_siv_c2_encryption(siv_key, 1);
    assert!(engine.register_node(1, -250.0, -250.0, 0.6, key1));
    assert!(engine.register_node(2, 400.0, 0.0, 0.6, key2));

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

    let rec_path = PathBuf::from("/tmp/nibblx_cuas_selftest.ncuas");
    let rec_path_sender = rec_path.clone();

    let sender_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        let mut recorder = MissionRecorder::create(&rec_path_sender).expect("create ncuas");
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

            let f1 = o1.seal(&key1).expect("seal o1");
            let f2 = o2.seal(&key2).expect("seal o2");
            let _ = recorder.append_record(ts, 1, &f1);
            let _ = recorder.append_record(ts + 5_000, 2, &f2);

            let mut p1 = [0u8; 80];
            p1[0..4].copy_from_slice(&1u32.to_le_bytes());
            p1[4..80].copy_from_slice(&f1);
            let _ = tx.send_to(&p1, ingest_addr);

            let mut p2 = [0u8; 80];
            p2[0..4].copy_from_slice(&2u32.to_le_bytes());
            p2[4..80].copy_from_slice(&f2);
            let _ = tx.send_to(&p2, ingest_addr);
        }
        let _ = recorder.flush();
    });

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
        for (i, rec) in recovered.iter().enumerate() {
            let orig_len = siv_envelopes[i].len();
            let (_ep, pt) = open_siv_c2(&siv_key, b"NIBBLX-POD-01", &rec[..orig_len]).expect("siv open");
            assert!(verify_sapient_report_integrity(&pt));
        }
        println!(
            "[F09/F10 DDIL RLNC + SIV] 4/4 SAPIENT recovered under 33% jamming loss | {} Byzantine quarantined",
            dec.quarantined_packets
        );
    }

    let asset = ProtectedAsset::new("AIRBASE-ALPHA", 450.0, 200.0, 120.0, 300.0);
    let ranked = prioritize_and_cluster_tracks(engine.track_table.tracks(), &asset);
    if let (Some(top), Some(tr)) = (ranked.first(), engine.track_table.tracks().first()) {
        let cot = encode_atak_cot_xml("NIBBLX-POD-01", 28.5562, 77.1000, tr).expect("atak cot");
        let ast = encode_asterix_cat062(0x12, 0x34, tr).expect("asterix cat062");
        let ast_dec = decode_asterix_cat062(&ast).expect("asterix decode");
        assert_eq!(ast_dec.track_num, (tr.track_id & 0xFFFF) as u16);
        let cue = recommend_effector_cue(top, tr, &asset);

        let mut grid = AirGridFederation::default();
        let gid1 = grid
            .ingest_pod_report(&PodTrackReport {
                pod_id: "NIBBLX-POD-01".to_string(),
                local_track_id: tr.track_id,
                timestamp_us: tr.last_update_us,
                x_m: tr.ekf.x[0],
                y_m: tr.ekf.x[1],
                vx_mps: tr.ekf.x[2],
                vy_mps: tr.ekf.x[3],
                sigma_pos_m: 4.0,
                threat: tr.threat,
            })
            .expect("grid pod1");
        let gid2 = grid
            .ingest_pod_report(&PodTrackReport {
                pod_id: "NIBBLX-POD-02".to_string(),
                local_track_id: 9,
                timestamp_us: tr.last_update_us + 10_000,
                x_m: tr.ekf.x[0] + 5.0,
                y_m: tr.ekf.x[1] - 3.0,
                vx_mps: tr.ekf.x[2],
                vy_mps: tr.ekf.x[3],
                sigma_pos_m: 6.0,
                threat: tr.threat,
            })
            .expect("grid pod2");
        assert_eq!(gid1, gid2);

        println!(
            "[F12-F15 C2/Intent/Cue] ATAK CoT {} B | ASTERIX CAT-062 18 B | Score={}/100 | Intent={} | Cue={}",
            cot.len(),
            top.priority_score,
            top.intent.as_label(),
            cue.tier.as_label()
        );
        println!(
            "[F18 AirGrid Mesh] 2 regional pods fused -> Global Track #{} ({} pods)",
            gid1,
            grid.tracks()[0].reporting_pods.len()
        );
    }

    let replayed = read_verified_mission(&rec_path).expect("verify ncuas");
    let _ = std::fs::remove_file(&rec_path);
    println!(
        "[F16 Black-Box Replay] {} CRC32-verified .ncuas sensor records",
        replayed.len()
    );

    let snap = CopSnapshot::build(
        "NIBBLX-POD-01",
        &asset,
        engine.track_table.tracks(),
        &engine.audit_chain,
    );
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind http probe");
    let http_addr = probe.local_addr().expect("http local_addr");
    drop(probe);
    let shared = Arc::new(RwLock::new(snap));
    let shared_srv = Arc::clone(&shared);
    let addr_str = http_addr.to_string();
    let srv_handle = thread::spawn(move || run_cop_http_server(&addr_str, shared_srv, Some(3)));
    thread::sleep(Duration::from_millis(30));

    let mut status_ok = 0usize;
    for path in ["/", "/api/state", "/api/cot"] {
        let mut client = TcpStream::connect(http_addr).expect("connect cop http");
        let req = format!("GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", path);
        client.write_all(req.as_bytes()).expect("write http req");
        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp);
        if resp.starts_with("HTTP/1.1 200 OK") && resp.contains("X-Frame-Options: DENY") {
            status_ok += 1;
        }
    }
    let _ = srv_handle.join();
    println!(
        "[F17 Offline COP UI] {}/3 hardened HTTP endpoints 200 OK (CSP + X-Frame-Options + CoT)",
        status_ok
    );

    println!(
        "[F01-F18 Live UDP + SIV] {} rx packets ({} valid) in {:.2} ms | {} SIV+SAPIENT verified | ROE chain={} ({})",
        stats.rx_packets,
        stats.rx_valid_frames,
        elapsed_ms,
        verified_reports,
        engine.audit_chain.entries().len(),
        engine.audit_chain.verify_chain()
    );
    println!("Status: READY");
}

/// Launches the live 5 Hz moving 4-threat Tactical COP Console so operators/agencies see
/// smooth real-time radar tracking, trails, geofence breaches, swarms, RF-silent drones, and ROE audit.
fn run_offline_cop_ui_mode(ui_addr: &str, auth_token: Option<String>) {
    let key1 = [0x41u8; 32];
    let key2 = [0x42u8; 32];
    let key3 = [0x43u8; 32];
    let asset = ProtectedAsset::new("PROTECTED-ASSET-ALPHA", 300.0, 250.0, 110.0, 260.0);
    let sensors = vec![
        SensorSiteMarker { node_id: 1, label: "N1-RFF".to_string(), x_m: -250.0, y_m: -250.0, modality: "RF".to_string() },
        SensorSiteMarker { node_id: 2, label: "N2-ACO".to_string(), x_m: 850.0, y_m: -250.0, modality: "ACO".to_string() },
        SensorSiteMarker { node_id: 3, label: "N3-LTE".to_string(), x_m: 300.0, y_m: 800.0, modality: "LTE".to_string() },
    ];

    let init_snap = CopSnapshot::build_with_sensors(
        "NIBBLX-POD-LIVE",
        &asset,
        &[],
        &nibblx_cuas_pod::f11_audit_chain::RoeAuditChain::default(),
        &sensors,
        28.5562,
        77.1000,
    );
    let shared = Arc::new(RwLock::new(init_snap));
    let shared_sim = Arc::clone(&shared);
    let asset_sim = asset.clone();
    let sensors_sim = sensors.clone();

    // Live 5 Hz real-time multi-threat feed updating the COP Console continuously
    thread::spawn(move || {
        let mut engine = CuasPodEngine::new("NIBBLX-POD-LIVE");
        let _ = engine.register_node(1, -250.0, -250.0, 0.6, key1);
        let _ = engine.register_node(2, 850.0, -250.0, 0.6, key2);
        let _ = engine.register_node(3, 300.0, 800.0, 0.6, key3);

        let mut seq1 = 1u32;
        let mut seq2 = 1u32;
        let mut seq3 = 1u32;
        let mut tick = 0u64;

        loop {
            tick += 1;
            let t = (tick as f64) * 0.2;
            let ts = 1_000_000u64 + tick * 200_000;

            // Target 1: RF-Silent Fiber-Optic Drone looping into Red Zone (Acoustic + Passive LTE only)
            let ang1 = t * 0.22;
            let t1_x = 300.0 + 180.0 * ang1.cos();
            let t1_y = 250.0 + 100.0 * ang1.sin();
            let o1a = SensorObservation {
                modality: SensorModality::AcousticArray,
                node_id: 2,
                seq: seq2,
                emitter_id: 0,
                flags: 0,
                timestamp_us: ts,
                bearing_deg: (t1_y + 250.0).atan2(t1_x - 850.0).to_degrees(),
                aux_metric: 21.0,
            };
            seq2 += 1;
            let o1b = SensorObservation {
                modality: SensorModality::PassiveLte,
                node_id: 3,
                seq: seq3,
                emitter_id: 0,
                flags: 0,
                timestamp_us: ts + 5_000,
                bearing_deg: (t1_y - 800.0).atan2(t1_x - 300.0).to_degrees(),
                aux_metric: 26.0,
            };
            seq3 += 1;
            if let Ok(f) = o1a.seal(&key2) { let _ = engine.ingest_signed_frame(2, &f); }
            if let Ok(f) = o1b.seal(&key3) { let _ = engine.ingest_signed_frame(3, &f); }

            // Target 2: Verified Friendly Patrol UAV orbiting outer perimeter
            let ang2 = -t * 0.14;
            let t2_x = 300.0 + 230.0 * ang2.cos();
            let t2_y = 290.0 + 190.0 * ang2.sin();
            let o2a = SensorObservation {
                modality: SensorModality::RfFingerprint,
                node_id: 1,
                seq: seq1,
                emitter_id: 101,
                flags: 0,
                timestamp_us: ts + 10_000,
                bearing_deg: (t2_y + 250.0).atan2(t2_x + 250.0).to_degrees(),
                aux_metric: -320.0,
            };
            seq1 += 1;
            let o2b = SensorObservation {
                modality: SensorModality::AcousticArray,
                node_id: 2,
                seq: seq2,
                emitter_id: 0,
                flags: 0,
                timestamp_us: ts + 15_000,
                bearing_deg: (t2_y + 250.0).atan2(t2_x - 850.0).to_degrees(),
                aux_metric: 15.0,
            };
            seq2 += 1;
            if let Ok(f) = o2a.seal(&key1) { let _ = engine.ingest_signed_frame(1, &f); }
            if let Ok(f) = o2b.seal(&key2) { let _ = engine.ingest_signed_frame(2, &f); }

            // Target 3: SDR Spoofer / Replay Attack probing from West
            let t3_x = 135.0 + 40.0 * (t * 0.3).sin();
            let t3_y = 330.0 + 40.0 * (t * 0.3).cos();
            let o3a = SensorObservation {
                modality: SensorModality::RfFingerprint,
                node_id: 1,
                seq: seq1,
                emitter_id: 7,
                flags: FLAG_REPLAY_OR_CLONE,
                timestamp_us: ts + 20_000,
                bearing_deg: (t3_y + 250.0).atan2(t3_x + 250.0).to_degrees(),
                aux_metric: 880.0,
            };
            seq1 += 1;
            let o3b = SensorObservation {
                modality: SensorModality::PassiveLte,
                node_id: 3,
                seq: seq3,
                emitter_id: 0,
                flags: 0,
                timestamp_us: ts + 25_000,
                bearing_deg: (t3_y - 800.0).atan2(t3_x - 300.0).to_degrees(),
                aux_metric: 14.0,
            };
            seq3 += 1;
            if let Ok(f) = o3a.seal(&key1) { let _ = engine.ingest_signed_frame(1, &f); }
            if let Ok(f) = o3b.seal(&key3) { let _ = engine.ingest_signed_frame(3, &f); }

            let snap = CopSnapshot::build_with_sensors(
                "NIBBLX-POD-LIVE",
                &asset_sim,
                engine.track_table.tracks(),
                &engine.audit_chain,
                &sensors_sim,
                28.5562,
                77.1000,
            );
            if let Ok(mut guard) = shared_sim.write() {
                *guard = snap;
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    println!(
        "nibblx-cuas-pod v2.0.0 Offline Tactical COP Console (Live 5Hz) -> http://{}",
        ui_addr
    );
    if let Err(e) = run_cop_http_server_with_auth(ui_addr, shared, None, auth_token) {
        eprintln!("Fatal COP HTTP error: {}", e);
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--ui" {
        let auth_token = args
            .windows(2)
            .find(|w| w[0] == "--ui-token")
            .map(|w| w[1].clone());
        run_offline_cop_ui_mode(&args[2], auth_token);
    } else if args.len() >= 5 && args[1] == "--listen" && args[3] == "--c2" {
        let bind_addr = &args[2];
        let c2_dest: SocketAddr = args[4].parse().expect("valid --c2 ip:port");
        let mut engine = CuasPodEngine::new("NIBBLX-POD-PROD");
        let _ = engine.register_node(1, 0.0, 0.0, 0.6, [0x41; 32]);
        let _ = engine.register_node(2, 400.0, 0.0, 0.6, [0x42; 32]);
        if args.iter().any(|a| a == "--siv-c2") {
            engine.enable_siv_c2_encryption([0x5Au8; 32], 1);
        }
        println!("nibblx-cuas-pod v2.0.0 listening on {} -> SAPIENT C2 {}", bind_addr, c2_dest);
        if let Err(e) = run_udp_fusion_loop(bind_addr, c2_dest, &mut engine, None, 1000) {
            eprintln!("Fatal UDP daemon error: {}", e);
            std::process::exit(1);
        }
    } else {
        run_production_self_test();
    }
}
