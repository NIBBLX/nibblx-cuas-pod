use nibblx_cuas_pod::crypto::{crc32_ieee, hmac_sha256, sha256};
use nibblx_cuas_pod::f01_nrff_ingest::{
    IngestError, SensorModality, SensorObservation, FLAG_REPLAY_OR_CLONE, FLAG_UNKNOWN_THREAT,
};
use nibblx_cuas_pod::f02_triangulation::{triangulate_rays, SensorRay, TriangulationError};
use nibblx_cuas_pod::f03_ekf_tracker::EkfTrack2D;
use nibblx_cuas_pod::f04_track_assoc::{TrackLifecycle, TrackTable};
use nibblx_cuas_pod::f05_threat_adjudicator::ThreatClass;
use nibblx_cuas_pod::f06_sapient_proto::verify_sapient_report_integrity;
use nibblx_cuas_pod::f08_pod_engine::{CuasPodEngine, IngestOutcome};

#[test]
fn test_f01_crypto_kats_and_76byte_bitflip_replay() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF43926);
    assert_eq!(sha256(b"abc")[0], 0xba);
    assert_eq!(hmac_sha256(b"Jefe", b"what do ya want for nothing?")[0], 0x5b);

    let key = [0x22u8; 32];
    let obs = SensorObservation {
        modality: SensorModality::RfFingerprint,
        node_id: 1,
        seq: 1,
        emitter_id: 42,
        flags: 0,
        timestamp_us: 1_000_000,
        bearing_deg: 45.0,
        aux_metric: -1200.0,
    };
    let frame = obs.seal(&key).unwrap();
    let mut last_seq = 0u32;
    assert_eq!(SensorObservation::open(&frame, 1, &key, &mut last_seq).unwrap(), obs);
    assert_eq!(
        SensorObservation::open(&frame, 1, &key, &mut last_seq).unwrap_err(),
        IngestError::ReplayDetected
    );
    // Exhaustive single-bit flip across all 76 bytes
    for idx in 0..frame.len() {
        let mut t = frame;
        t[idx] ^= 0x01;
        let mut s = 0u32;
        assert!(SensorObservation::open(&t, 1, &key, &mut s).is_err());
    }
}

#[test]
fn test_f02_triangulation_exact_parallel_ghost_and_range() {
    // Exact 90-deg crossing at (200, 200)
    let r1 = SensorRay { node_x_m: 0.0, node_y_m: 0.0, bearing_deg: 45.0, sigma_deg: 0.5 };
    let r2 = SensorRay { node_x_m: 400.0, node_y_m: 0.0, bearing_deg: 135.0, sigma_deg: 0.5 };
    let fix = triangulate_rays(&[r1, r2]).unwrap();
    assert!((fix.x_m - 200.0).abs() < 1e-6);
    assert!((fix.y_m - 200.0).abs() < 1e-6);
    assert!((fix.crossing_angle_deg - 90.0).abs() < 1e-6);

    // Parallel rays (<5 deg) rejected
    let p1 = SensorRay { node_x_m: 0.0, node_y_m: 0.0, bearing_deg: 45.0, sigma_deg: 0.5 };
    let p2 = SensorRay { node_x_m: 400.0, node_y_m: 0.0, bearing_deg: 46.0, sigma_deg: 0.5 };
    assert_eq!(triangulate_rays(&[p1, p2]).unwrap_err(), TriangulationError::DegenerateGeometry);

    // Behind-sensor ghost intersection rejected
    let g1 = SensorRay { node_x_m: 0.0, node_y_m: 0.0, bearing_deg: -135.0, sigma_deg: 0.5 };
    let g2 = SensorRay { node_x_m: 400.0, node_y_m: 0.0, bearing_deg: -45.0, sigma_deg: 0.5 };
    assert_eq!(triangulate_rays(&[g1, g2]).unwrap_err(), TriangulationError::BehindSensorGhost);
}

#[test]
fn test_f03_ekf_spd_covariance_and_bearing_update() {
    let mut ekf = EkfTrack2D::new(200.0, 200.0, 10.0, 10.0).unwrap();
    for step in 1..=20 {
        assert!(ekf.predict(0.1));
        let tx = 200.0 + (step as f64) * 1.0; // 10 m/s East
        let ty = 200.0;
        assert!(ekf.update_position(tx, ty, 3.0).is_some());
        let bearing = ty.atan2(tx).to_degrees();
        assert!(ekf.update_bearing(0.0, 0.0, bearing, 0.6).is_some());
        // Verify SPD diagonal & symmetry
        for i in 0..4 {
            assert!(ekf.p[i][i] > 0.0 && ekf.p[i][i].is_finite());
            for j in 0..4 {
                assert!((ekf.p[i][j] - ekf.p[j][i]).abs() < 1e-12);
            }
        }
    }
    assert!((ekf.x[0] - 220.0).abs() < 3.0);
    assert!(ekf.x[2] > 5.0);
}

#[test]
fn test_f04_f05_rf_silent_autonomous_and_bounded_dos_cap() {
    // 1. Acoustic + Passive LTE with ZERO RF -> RfSilentAutonomousHostile (fiber-optic/autonomous drone!)
    let key1 = [0x11; 32];
    let key2 = [0x22; 32];
    let mut eng = CuasPodEngine::new("POD-SILENT-TEST");
    eng.register_node(1, 0.0, 0.0, 1.0, key1);
    eng.register_node(2, 300.0, 0.0, 1.0, key2);

    let f1 = SensorObservation {
        modality: SensorModality::AcousticArray,
        node_id: 1,
        seq: 1,
        emitter_id: 0,
        flags: 0,
        timestamp_us: 1_000_000,
        bearing_deg: 45.0,
        aux_metric: 15.0,
    }
    .seal(&key1)
    .unwrap();
    let f2 = SensorObservation {
        modality: SensorModality::PassiveLte,
        node_id: 2,
        seq: 1,
        emitter_id: 0,
        flags: 0,
        timestamp_us: 1_010_000,
        bearing_deg: 135.0,
        aux_metric: 22.0,
    }
    .seal(&key2)
    .unwrap();

    assert!(matches!(eng.ingest_signed_frame(1, &f1), IngestOutcome::BufferedSingleRay { .. }));
    match eng.ingest_signed_frame(2, &f2) {
        IngestOutcome::FusedTrack { x_m, y_m, threat, sapient_report, .. } => {
            assert!((x_m - 150.0).abs() < 1.0);
            assert!((y_m - 150.0).abs() < 1.0);
            assert_eq!(threat, ThreatClass::RfSilentAutonomousHostile);
            assert!(verify_sapient_report_integrity(&sapient_report));
        }
        other => panic!("Expected FusedTrack RfSilentAutonomousHostile, got {:?}", other),
    }

    // 2. Bounded-memory DoS flood: 300 scattered targets must stay capped at max_tracks=16
    let mut table = TrackTable::new(16);
    for k in 0..300u64 {
        let _ = table.ingest_position_fix(
            (k as f64) * 500.0,
            100.0,
            5.0,
            1_000_000 + k * 1000,
            SensorModality::RfFingerprint,
            0,
            FLAG_UNKNOWN_THREAT,
            0.0,
            0.0,
            10.0,
        );
    }
    assert!(table.active_count() <= 16);
}

#[test]
fn test_f05_f06_replay_adjudication_and_sapient_tamper_reject() {
    let key1 = [0x33; 32];
    let key2 = [0x44; 32];
    let mut eng = CuasPodEngine::new("POD-REPLAY-TEST");
    eng.register_node(1, -250.0, -250.0, 0.6, key1);
    eng.register_node(2, 400.0, 0.0, 0.6, key2);

    let rf = SensorObservation {
        modality: SensorModality::RfFingerprint,
        node_id: 1,
        seq: 1,
        emitter_id: 7,
        flags: FLAG_REPLAY_OR_CLONE,
        timestamp_us: 2_000_000,
        bearing_deg: 45.0,
        aux_metric: 100.0,
    }
    .seal(&key1)
    .unwrap();
    let aco = SensorObservation {
        modality: SensorModality::AcousticArray,
        node_id: 2,
        seq: 1,
        emitter_id: 0,
        flags: 0,
        timestamp_us: 2_005_000,
        bearing_deg: 135.0,
        aux_metric: 12.0,
    }
    .seal(&key2)
    .unwrap();

    let _ = eng.ingest_signed_frame(1, &rf);
    match eng.ingest_signed_frame(2, &aco) {
        IngestOutcome::FusedTrack { threat, mut sapient_report, .. } => {
            assert_eq!(threat, ThreatClass::SpoofOrReplayAttack);
            assert!(verify_sapient_report_integrity(&sapient_report));
            // Single-bit flip in SAPIENT binary report must fail SHA-256 verification
            sapient_report[5] ^= 0x01;
            assert!(!verify_sapient_report_integrity(&sapient_report));
        }
        other => panic!("Expected SpoofOrReplayAttack, got {:?}", other),
    }

    // Confirm multi-modal track reached Confirmed lifecycle
    assert_eq!(eng.track_table.tracks()[0].lifecycle, TrackLifecycle::Confirmed);
}

#[test]
fn test_f09_ddil_rlnc_33pct_loss_and_byzantine_quarantine() {
    use nibblx_cuas_pod::f09_ddil_rlnc::{gf_inv, gf_mul, rlnc_encode_generation, RlncDecoder, RlncError};

    // Exhaustive GF(256) multiplicative inverse proof for all 255 non-zero elements
    assert_eq!(gf_inv(0), 0);
    for a in 1..=255u8 {
        assert_eq!(gf_mul(a, gf_inv(a)), 1, "GF(256) inverse failed for {}", a);
    }

    let mac_key = [0x99u8; 32];
    let p0 = b"SAPIENT-REPORT-TRACK-01-POS-200-200-HOSTILE".as_slice();
    let p1 = b"SAPIENT-REPORT-TRACK-02-POS-310-180-SILENT!".as_slice();
    let p2 = b"SAPIENT-REPORT-TRACK-03-POS-415-225-SPOOF!!".as_slice();
    let p3 = b"SAPIENT-REPORT-TRACK-04-POS-520-190-UNKNOWN".as_slice();

    // Encode K=4 into N=6 symbols (33% redundancy, zero ARQ)
    let coded = rlnc_encode_generation(101, &[p0, p1, p2, p3], 6, &mac_key).unwrap();
    let mut dec = RlncDecoder::new(101, 4, p0.len()).unwrap();

    // Inject 2 Byzantine polluted packets -> must be quarantined before Gaussian elimination
    let mut bad1 = coded[1].clone();
    bad1[20] ^= 0x40;
    assert_eq!(dec.absorb_frame(&bad1, &mac_key).unwrap_err(), RlncError::BadMac);
    let mut bad2 = coded[4].clone();
    bad2[0] ^= 0x01;
    assert_eq!(dec.absorb_frame(&bad2, &mac_key).unwrap_err(), RlncError::BadMagic);
    assert_eq!(dec.quarantined_packets, 2);
    assert_eq!(dec.rank(), 0);

    // Drop symbols 0 and 3 (33% jamming packet loss); feed symbols 1, 2, 4, 5
    for &idx in &[1usize, 2, 4, 5] {
        assert!(dec.absorb_frame(&coded[idx], &mac_key).unwrap());
    }
    assert!(dec.is_complete());
    let rec = dec.decode_all().unwrap();
    assert_eq!(rec[0].as_slice(), p0);
    assert_eq!(rec[1].as_slice(), p1);
    assert_eq!(rec[2].as_slice(), p2);
    assert_eq!(rec[3].as_slice(), p3);
}

#[test]
fn test_f10_siv_c2_nonce_misuse_and_tamper_reject() {
    use nibblx_cuas_pod::f10_siv_c2_crypto::{open_siv_c2, seal_siv_c2, SivError};

    let key = [0xA5u8; 32];
    let ad = b"NIBBLX-POD-01";
    let pt1 = b"SAPIENT-BINARY-REPORT-ALPHA";
    let pt2 = b"SAPIENT-BINARY-REPORT-BRAVO";

    // Nonce-misuse resistance: same epoch=1, different plaintexts -> distinct SIVs and ciphertexts
    let env1 = seal_siv_c2(&key, 1, ad, pt1);
    let env2 = seal_siv_c2(&key, 1, ad, pt2);
    assert_ne!(&env1[8..24], &env2[8..24]);

    let (ep, dec1) = open_siv_c2(&key, ad, &env1).unwrap();
    assert_eq!(ep, 1);
    assert_eq!(dec1.as_slice(), pt1);

    // Wrong AD rejected
    assert_eq!(open_siv_c2(&key, b"WRONG-POD", &env1).unwrap_err(), SivError::AuthenticationFailed);

    // Exhaustive single-bit flip across entire envelope rejected
    for i in 0..env1.len() {
        let mut t = env1.clone();
        t[i] ^= 0x01;
        assert!(open_siv_c2(&key, ad, &t).is_err());
    }
}

#[test]
fn test_f11_roe_audit_chain_tamper_and_ring_eviction() {
    use nibblx_cuas_pod::f11_audit_chain::RoeAuditChain;

    let mut chain = RoeAuditChain::new(4);
    for i in 1..=6u64 {
        chain.record(
            1_000_000 + i * 1000,
            i as u32,
            ThreatClass::RfSilentAutonomousHostile,
            150.0 + i as f64,
            200.0,
            &[i as u8; 32],
        );
    }
    // Bounded ring cap=4 retained last 4 entries with updated anchor hash -> still verifies!
    assert_eq!(chain.entries().len(), 4);
    assert_eq!(chain.entries()[0].seq, 3);
    assert!(chain.verify_chain());

    // 1-bit tamper in historical entry breaks verification immediately
    chain.entries_mut()[1].x_m += 0.001;
    assert!(!chain.verify_chain());
}

#[test]
fn test_forensic_fixes_unmatched_track_isolation_nan_guard_and_sapient_lifecycle() {
    use nibblx_cuas_pod::f05_threat_adjudicator::{adjudicate_threat, angular_diff_deg};

    // 1. F04 Regression: unmatched track A must NOT be double-predicted when track B receives updates
    let mut table = TrackTable::new(16);
    let tid_a = table
        .ingest_position_fix(100.0, 100.0, 5.0, 1_000_000, SensorModality::AcousticArray, 0, 0, 0.0, 0.0, 45.0)
        .unwrap();
    let tid_b = table
        .ingest_position_fix(900.0, 900.0, 5.0, 1_000_000, SensorModality::RfFingerprint, 0, FLAG_UNKNOWN_THREAT, 0.0, 0.0, 45.0)
        .unwrap();
    assert_ne!(tid_a, tid_b);
    let p_a_before = table.tracks().iter().find(|t| t.track_id == tid_a).unwrap().ekf.p[0][0];
    // Feed 10 updates only to track B
    for step in 1..=10u64 {
        let _ = table.ingest_position_fix(
            900.0 + step as f64,
            900.0,
            5.0,
            1_000_000 + step * 100_000,
            SensorModality::RfFingerprint,
            0,
            FLAG_UNKNOWN_THREAT,
            0.0,
            0.0,
            45.0,
        );
    }
    let p_a_after = table.tracks().iter().find(|t| t.track_id == tid_a).unwrap().ekf.p[0][0];
    assert_eq!(p_a_before, p_a_after, "Unmatched track covariance must not be mutated during gating!");

    // 2. F05 Regression: NaN bearing residual must fail-closed to SpoofOrReplayAttack
    assert_eq!(angular_diff_deg(f64::NAN, 45.0), 180.0);
    assert_eq!(
        adjudicate_threat(true, true, false, 7, 0, f64::NAN),
        ThreatClass::SpoofOrReplayAttack
    );

    // 3. F06 Regression: SAPIENT Registration & StatusReport integrity + 1-bit tamper rejection
    let mut eng = CuasPodEngine::new("POD-FORENSIC");
    eng.register_node(1, 0.0, 0.0, 0.6, [0x11; 32]);
    let mut reg = eng.registration_report(1_000_000);
    assert!(verify_sapient_report_integrity(&reg));
    reg[4] ^= 0x01;
    assert!(!verify_sapient_report_integrity(&reg));

    let mut hb = eng.status_report(2_000_000);
    assert!(verify_sapient_report_integrity(&hb));
    hb[4] ^= 0x01;
    assert!(!verify_sapient_report_integrity(&hb));

    // 4. F03 Advance: Adaptive maneuver boost activates on sharp turn
    let mut ekf = EkfTrack2D::new(200.0, 200.0, 2.0, 2.0).unwrap();
    let base_q = ekf.process_accel_std;
    assert!(ekf.predict(0.1));
    // Sharp sudden displacement triggers d2 > 4.0 -> process_accel_std boosts above baseline
    let _ = ekf.update_position(212.0, 212.0, 2.0).unwrap();
    assert!(ekf.process_accel_std > base_q);
}

#[test]
fn test_f03_bistatic_doppler_and_f05_bird_discriminator() {
    use nibblx_cuas_pod::f05_threat_adjudicator::is_probable_bird_false_alarm;

    let mut ekf = EkfTrack2D::new(200.0, 200.0, 5.0, 15.0).unwrap();
    // True drone moving East at vx=12 m/s, vy=0; LTE tower at (0,0), receiver at (400,0)
    // TX at (0, 200), RX at (50, 200), target at (200, 200) -> pure X-axis bistatic sensitivity (ux=2.0, uy=0.0)
    let true_v_bi = 2.0 * 12.0;
    for _ in 0..8 {
        assert!(ekf.update_bistatic_doppler(0.0, 200.0, 50.0, 200.0, true_v_bi, 0.25).is_some());
    }
    assert!((ekf.x[2] - 12.0).abs() < 0.5 && ekf.x[2].is_finite());

    // Bird vs Drone discriminator
    assert!(is_probable_bird_false_alarm(3.5, false, false, 2.0));
    assert!(!is_probable_bird_false_alarm(3.5, true, false, 2.0)); // RF emitter is never a bird
    assert!(!is_probable_bird_false_alarm(3.5, false, true, 12.0)); // Strong rotor harmonics -> drone
    assert!(!is_probable_bird_false_alarm(f64::NAN, false, false, 1.0)); // Fail-closed on NaN
}

#[test]
fn test_f12_atak_cot_xml_escape_and_asterix_cat062_roundtrip() {
    use nibblx_cuas_pod::f12_c2_adapters::{decode_asterix_cat062, encode_asterix_cat062, encode_atak_cot_xml};

    let mut table = TrackTable::new(8);
    let _ = table.ingest_position_fix(
        250.5,
        -120.0,
        4.0,
        5_000_000,
        SensorModality::RfFingerprint,
        0,
        FLAG_UNKNOWN_THREAT,
        0.0,
        0.0,
        -25.0,
    );
    let tr = &table.tracks()[0];
    let xml = encode_atak_cot_xml("POD-<1>&\"A\"", 28.5562, 77.1000, tr).unwrap();
    assert!(xml.contains("type=\"a-h-A-M-H-Q\""));
    assert!(xml.contains("POD-&lt;1&gt;&amp;&quot;A&quot;"));

    let ast = encode_asterix_cat062(0x10, 0x22, tr).unwrap();
    let dec = decode_asterix_cat062(&ast).unwrap();
    assert_eq!(dec.sac, 0x10);
    assert_eq!(dec.sic, 0x22);
    assert!((dec.x_m - 250.5).abs() <= 0.5);
    assert!((dec.y_m - (-120.0)).abs() <= 0.5);
}

#[test]
fn test_f13_f14_f15_geofence_polygon_swarm_intent_and_fiber_optic_cue() {
    use nibblx_cuas_pod::f13_geofence_tti::{assess_geofence, point_in_polygon, GeofenceZone, ProtectedAsset};
    use nibblx_cuas_pod::f14_swarm_intent::{prioritize_and_cluster_tracks, KinematicIntent};
    use nibblx_cuas_pod::f15_effector_cue::{recommend_effector_cue, EffectorTier};

    let mut asset = ProtectedAsset::new("HQ", 500.0, 500.0, 100.0, 250.0);
    asset.red_polygon = vec![(450.0, 450.0), (550.0, 450.0), (550.0, 550.0), (450.0, 550.0)];
    assert!(point_in_polygon(500.0, 500.0, &asset.red_polygon));
    assert!(!point_in_polygon(100.0, 100.0, &asset.red_polygon));

    let geo = assess_geofence(&asset, 300.0, 500.0, 20.0, 0.0);
    assert_eq!(geo.zone, GeofenceZone::AmberWarning);
    assert!((geo.time_to_red_breach_s.unwrap() - 5.0).abs() < 0.2);

    // 3 coordinated RF-silent fiber-optic drones diving toward HQ -> swarm_size=3, HardKillOpticalOrHpmCue
    let mut table = TrackTable::new(16);
    for (i, &(x, y)) in [(300.0, 440.0), (300.0, 500.0), (300.0, 560.0)].iter().enumerate() {
        let _ = table.ingest_position_fix(
            x,
            y,
            5.0,
            1_000_000 + (i as u64) * 100,
            SensorModality::AcousticArray,
            0,
            0,
            0.0,
            0.0,
            45.0,
        );
    }
    let ranked = prioritize_and_cluster_tracks(table.tracks(), &asset);
    assert_eq!(ranked.len(), 3);
    assert_eq!(ranked[0].swarm_size, 3);
    assert_eq!(ranked[0].threat, ThreatClass::RfSilentAutonomousHostile);
    let tr = table.tracks().iter().find(|t| t.track_id == ranked[0].track_id).unwrap();
    let cue = recommend_effector_cue(&ranked[0], tr, &asset);
    assert_eq!(cue.tier, EffectorTier::HardKillOpticalOrHpmCue);
    assert!(matches!(ranked[0].intent, KinematicIntent::ReconLoiter | KinematicIntent::TransitPassby));
}

#[test]
fn test_f16_black_box_mission_recorder_and_tamper_reject() {
    use nibblx_cuas_pod::f16_mission_recorder::{read_verified_mission, MissionRecorder, RecorderError};
    use std::path::PathBuf;

    let path = PathBuf::from("/tmp/nibblx_test_f16_unit.ncuas");
    let key = [0x66u8; 32];
    let frame = SensorObservation {
        modality: SensorModality::PassiveLte,
        node_id: 1,
        seq: 1,
        emitter_id: 0,
        flags: 0,
        timestamp_us: 1_000_000,
        bearing_deg: 30.0,
        aux_metric: 15.0,
    }
    .seal(&key)
    .unwrap();

    let mut rec = MissionRecorder::create(&path).unwrap();
    rec.append_record(1_000_000, 1, &frame).unwrap();
    rec.flush().unwrap();

    let pkts = read_verified_mission(&path).unwrap();
    assert_eq!(pkts.len(), 1);
    assert_eq!(pkts[0].frame, frame);

    // Flip 1 byte in recorded file -> must fail closed with CorruptRecordCrc
    let mut raw = std::fs::read(&path).unwrap();
    raw[20] ^= 0x80;
    std::fs::write(&path, &raw).unwrap();
    assert_eq!(read_verified_mission(&path).unwrap_err(), RecorderError::CorruptRecordCrc);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_f17_offline_cop_console_http_200_404_405() {
    use nibblx_cuas_pod::f11_audit_chain::RoeAuditChain;
    use nibblx_cuas_pod::f13_geofence_tti::ProtectedAsset;
    use nibblx_cuas_pod::f17_cop_console::{run_cop_http_server, CopSnapshot};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, RwLock};
    use std::thread;

    let asset = ProtectedAsset::new("SITE-1", 0.0, 0.0, 100.0, 250.0);
    let audit = RoeAuditChain::default();
    let snap = CopSnapshot::build("POD-HTTP", &asset, &[], &audit);
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let shared = Arc::new(RwLock::new(snap));
    let addr_s = addr.to_string();
    let srv = thread::spawn(move || run_cop_http_server(&addr_s, shared, Some(3)).unwrap());
    thread::sleep(std::time::Duration::from_millis(30));

    let checks = [
        ("GET /api/audit HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200 OK"),
        ("GET /nope HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 404 Not Found"),
        ("POST /api/state HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 405 Method Not Allowed"),
    ];
    for (req, expected_prefix) in checks {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(resp.starts_with(expected_prefix), "Got: {}", resp);
    }
    assert_eq!(srv.join().unwrap(), 3);
}

#[test]
fn test_f18_airgrid_mesh_bar_shalom_fusion_and_cap() {
    use nibblx_cuas_pod::f18_mesh_federation::{AirGridFederation, PodTrackReport};

    let mut grid = AirGridFederation::new(8);
    let g1 = grid
        .ingest_pod_report(&PodTrackReport {
            pod_id: "POD-A".to_string(),
            local_track_id: 1,
            timestamp_us: 1_000_000,
            x_m: 100.0,
            y_m: 200.0,
            vx_mps: 10.0,
            vy_mps: 0.0,
            sigma_pos_m: 2.0,
            threat: ThreatClass::UnknownHostileUas,
        })
        .unwrap();
    let g2 = grid
        .ingest_pod_report(&PodTrackReport {
            pod_id: "POD-B".to_string(),
            local_track_id: 4,
            timestamp_us: 1_050_000,
            x_m: 110.0,
            y_m: 200.0,
            vx_mps: 10.0,
            vy_mps: 0.0,
            sigma_pos_m: 4.0,
            threat: ThreatClass::RfSilentAutonomousHostile,
        })
        .unwrap();
    // Same target within 35 m fused into 1 global track; higher-precision POD-A dominates weight (4:1)
    assert_eq!(g1, g2);
    assert_eq!(grid.tracks().len(), 1);
    assert!((grid.tracks()[0].x_m - 102.0).abs() < 1e-6);
    assert_eq!(grid.tracks()[0].threat, ThreatClass::RfSilentAutonomousHostile);
    assert_eq!(grid.tracks()[0].reporting_pods.len(), 2);
}

#[test]
fn test_forensic_hardening_hover_swarm_cot_headers_and_bearer_auth() {
    use nibblx_cuas_pod::f03_ekf_tracker::EkfTrack2D;
    use nibblx_cuas_pod::f04_track_assoc::{FusedTrack, TrackLifecycle};
    use nibblx_cuas_pod::f11_audit_chain::RoeAuditChain;
    use nibblx_cuas_pod::f13_geofence_tti::{point_in_polygon, ProtectedAsset};
    use nibblx_cuas_pod::f14_swarm_intent::prioritize_and_cluster_tracks;
    use nibblx_cuas_pod::f17_cop_console::{
        run_cop_http_server_with_auth, CopSnapshot, SensorSiteMarker,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, RwLock};
    use std::thread;

    // 1. F13 polygon horizontal-edge / degenerate vertex check (no NaN/div0)
    let poly = vec![(0.0, 0.0), (100.0, 0.0), (100.0, 100.0), (0.0, 100.0)];
    assert!(point_in_polygon(50.0, 50.0, &poly));
    assert!(!point_in_polygon(150.0, 0.0, &poly));

    // 2. F14 hovering swarm: two drones 40 m apart hovering (< 1.5 m/s) with opposite noisy headings
    // must still cluster into the same swarm (swarm_size == 2).
    let mut ekf1 = EkfTrack2D::new(100.0, 100.0, 10.0, 5.0).unwrap();
    ekf1.x[2] = 0.4;
    ekf1.x[3] = 0.0;
    let mut ekf2 = EkfTrack2D::new(140.0, 100.0, 10.0, 5.0).unwrap();
    ekf2.x[2] = -0.4;
    ekf2.x[3] = 0.0;
    let mk = |id, ekf| FusedTrack {
        track_id: id,
        lifecycle: TrackLifecycle::Confirmed,
        ekf,
        last_update_us: 1_000_000,
        hits: 5,
        rf_emitter_id: 0,
        rf_flags: 0,
        seen_rf: false,
        seen_acoustic: true,
        seen_passive_lte: false,
        max_bearing_residual_deg: 1.0,
        threat: ThreatClass::RfSilentAutonomousHostile,
    };
    let tracks = vec![mk(1, ekf1), mk(2, ekf2)];
    let asset = ProtectedAsset::new("SITE-HOVER", 0.0, 0.0, 120.0, 300.0);
    let ranked = prioritize_and_cluster_tracks(&tracks, &asset);
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].swarm_id, ranked[1].swarm_id);
    assert_eq!(ranked[0].swarm_size, 2);

    // 3. F17 hardened HTTP: security headers + Bearer token 401 vs 200 on /api/state & /api/cot
    let audit = RoeAuditChain::default();
    let sensors = vec![SensorSiteMarker {
        node_id: 1,
        label: "N1-RFF".to_string(),
        x_m: -200.0,
        y_m: 0.0,
        modality: "RF+ACO".to_string(),
    }];
    let snap = CopSnapshot::build_with_sensors(
        "POD-SEC",
        &asset,
        &tracks,
        &audit,
        &sensors,
        28.6139,
        77.2090,
    );
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let shared = Arc::new(RwLock::new(snap));
    let addr_s = addr.to_string();
    let srv = thread::spawn(move || {
        run_cop_http_server_with_auth(
            &addr_s,
            shared,
            Some(4),
            Some("top-secret-42".to_string()),
        )
        .unwrap()
    });
    thread::sleep(std::time::Duration::from_millis(30));

    let reqs = [
        ("GET / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200 OK", "X-Frame-Options: DENY"),
        ("GET /api/state HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 401 Unauthorized", "Unauthorized"),
        (
            "GET /api/state HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer top-secret-42\r\n\r\n",
            "HTTP/1.1 200 OK",
            "\"N1-RFF\"",
        ),
        (
            "GET /api/cot HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer top-secret-42\r\n\r\n",
            "HTTP/1.1 200 OK",
            "<events>",
        ),
    ];
    for (req, prefix, needle) in reqs {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(resp.starts_with(prefix), "Expected prefix {}, got: {}", prefix, resp);
        assert!(resp.contains(needle), "Expected needle {}, got: {}", needle, resp);
    }
    assert_eq!(srv.join().unwrap(), 4);
}

#[test]
fn test_f08_multi_target_deghosting_exact_3_tracks() {
    use nibblx_cuas_pod::f08_pod_engine::CuasPodEngine;

    let key1 = [0x41u8; 32];
    let key2 = [0x42u8; 32];
    let key3 = [0x43u8; 32];
    let mut engine = CuasPodEngine::new("POD-DEGHOST");
    assert!(engine.register_node(1, -250.0, -250.0, 0.6, key1));
    assert!(engine.register_node(2, 850.0, -250.0, 0.6, key2));
    assert!(engine.register_node(3, 300.0, 800.0, 0.6, key3));

    let (mut s1, mut s2, mut s3) = (1u32, 1u32, 1u32);
    for tick in 1..=40u64 {
        let t = (tick as f64) * 0.2;
        let ts = 1_000_000u64 + tick * 200_000;

        // Target 1: RF-Silent (N2 + N3)
        let (x1, y1) = (300.0 + 180.0 * (t * 0.22).cos(), 250.0 + 100.0 * (t * 0.22).sin());
        let o1a = SensorObservation {
            modality: SensorModality::AcousticArray, node_id: 2, seq: s2, emitter_id: 0, flags: 0,
            timestamp_us: ts, bearing_deg: (y1 + 250.0).atan2(x1 - 850.0).to_degrees(), aux_metric: 21.0,
        }; s2 += 1;
        let o1b = SensorObservation {
            modality: SensorModality::PassiveLte, node_id: 3, seq: s3, emitter_id: 0, flags: 0,
            timestamp_us: ts + 5_000, bearing_deg: (y1 - 800.0).atan2(x1 - 300.0).to_degrees(), aux_metric: 26.0,
        }; s3 += 1;
        engine.ingest_signed_frame(2, &o1a.seal(&key2).unwrap());
        engine.ingest_signed_frame(3, &o1b.seal(&key3).unwrap());

        // Target 2: Friendly (N1 + N2)
        let (x2, y2) = (300.0 + 230.0 * (-t * 0.14).cos(), 290.0 + 190.0 * (-t * 0.14).sin());
        let o2a = SensorObservation {
            modality: SensorModality::RfFingerprint, node_id: 1, seq: s1, emitter_id: 101, flags: 0,
            timestamp_us: ts + 10_000, bearing_deg: (y2 + 250.0).atan2(x2 + 250.0).to_degrees(), aux_metric: -320.0,
        }; s1 += 1;
        let o2b = SensorObservation {
            modality: SensorModality::AcousticArray, node_id: 2, seq: s2, emitter_id: 0, flags: 0,
            timestamp_us: ts + 15_000, bearing_deg: (y2 + 250.0).atan2(x2 - 850.0).to_degrees(), aux_metric: 15.0,
        }; s2 += 1;
        engine.ingest_signed_frame(1, &o2a.seal(&key1).unwrap());
        engine.ingest_signed_frame(2, &o2b.seal(&key2).unwrap());

        // Target 3: Spoofer (N1 + N3)
        let (x3, y3) = (135.0 + 40.0 * (t * 0.3).sin(), 330.0 + 40.0 * (t * 0.3).cos());
        let o3a = SensorObservation {
            modality: SensorModality::RfFingerprint, node_id: 1, seq: s1, emitter_id: 7, flags: FLAG_REPLAY_OR_CLONE,
            timestamp_us: ts + 20_000, bearing_deg: (y3 + 250.0).atan2(x3 + 250.0).to_degrees(), aux_metric: 880.0,
        }; s1 += 1;
        let o3b = SensorObservation {
            modality: SensorModality::PassiveLte, node_id: 3, seq: s3, emitter_id: 0, flags: 0,
            timestamp_us: ts + 25_000, bearing_deg: (y3 - 800.0).atan2(x3 - 300.0).to_degrees(), aux_metric: 14.0,
        }; s3 += 1;
        engine.ingest_signed_frame(1, &o3a.seal(&key1).unwrap());
        engine.ingest_signed_frame(3, &o3b.seal(&key3).unwrap());
    }

    // Must have EXACTLY 3 clean tracks — zero ghost cross-intersections!
    assert_eq!(
        engine.track_table.tracks().len(),
        3,
        "Expected exactly 3 deghosted tracks, got {}",
        engine.track_table.tracks().len()
    );
}

#[test]
fn test_f04_f17_1000_suspicious_drones_simultaneous_lock() {
    use nibblx_cuas_pod::f04_track_assoc::TrackTable;
    use nibblx_cuas_pod::f11_audit_chain::RoeAuditChain;
    use nibblx_cuas_pod::f13_geofence_tti::ProtectedAsset;
    use nibblx_cuas_pod::f17_cop_console::CopSnapshot;

    // Default TrackTable must support >= 1000 simultaneous locked suspicious targets (MAX_ACTIVE_TRACKS = 1024)
    let mut table = TrackTable::default();
    let ts = 1_000_000u64;

    // 1,000 distinct suspicious drones scattered on a 50 m grid
    for i in 0..1000usize {
        let gx = ((i % 40) as f64) * 50.0 + 100.0;
        let gy = ((i / 40) as f64) * 50.0 + 100.0;
        let (mod_type, flags) = match i % 3 {
            0 => (SensorModality::AcousticArray, 0u32), // RF-Silent
            1 => (SensorModality::RfFingerprint, FLAG_REPLAY_OR_CLONE), // SDR Spoof
            _ => (SensorModality::RfFingerprint, FLAG_UNKNOWN_THREAT), // Unknown Hostile
        };
        assert!(table
            .ingest_position_fix(gx, gy, 4.0, ts, mod_type, 0, flags, 0.0, 0.0, 45.0)
            .is_some());
    }
    // 10 verified friendly patrol drones (must NOT be locked)
    for j in 0..10usize {
        let fx = -200.0 - (j as f64) * 60.0;
        let fy = -200.0;
        assert!(table
            .ingest_position_fix(
                fx,
                fy,
                4.0,
                ts,
                SensorModality::RfFingerprint,
                100 + j as u32,
                0,
                0.0,
                0.0,
                fy.atan2(fx).to_degrees(),
            )
            .is_some());
    }

    assert_eq!(table.active_count(), 1010);
    let asset = ProtectedAsset::new("SITE-SWARM-1000", 500.0, 500.0, 150.0, 350.0);
    let audit = RoeAuditChain::default();
    let snap = CopSnapshot::build("POD-1000", &asset, table.tracks(), &audit);
    assert!(
        snap.state_json.contains("\"locked_count\":1000,"),
        "Expected locked_count:1000 in /api/state JSON"
    );
}
