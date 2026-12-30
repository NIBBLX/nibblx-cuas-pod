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
    eng.register_node(1, 0.0, 0.0, 0.6, key1);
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
