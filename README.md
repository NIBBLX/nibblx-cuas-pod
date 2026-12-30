# nibblx-cuas-pod v2.0.0

Zero-dependency, 100% passive **Unified Counter-UAS & DDIL Multi-Sensor Fusion C2 Suite (`F01–F18`)** built in pure `std`-only Rust (`#![forbid(unsafe_code)]`) and header-only C++20.

## Modules (`F01–F18`)
| Module | File | Responsibility |
| :--- | :--- | :--- |
| `F01` | `src/f01_nrff_ingest.rs` | Authenticated 76-byte `NRFF`/`NACO`/`NLTE` wire ingest (CRC32, HMAC-SHA256, anti-replay, NaN guard) |
| `F02` | `src/f02_triangulation.rs` | Weighted least-squares bearing triangulation (rejects `<5°` parallel rays, behind-sensor ghosts, `>15 km` outliers) |
| `F03` | `src/f03_ekf_tracker.rs` | 4-state EKF with Joseph-form SPD covariance, adaptive FPV maneuver Q-scaling & Bistatic LTE/5G Doppler update |
| `F04` | `src/f04_track_assoc.rs` | Mahalanobis GNN (`chi2 = 9.21`), isolated gating prediction, single-pass fusion, `max_tracks = 128` DoS cap |
| `F05` | `src/f05_threat_adjudicator.rs` | Node-relative `>25°` SDR spoof detection, `RF_SILENT_AUTONOMOUS_HOSTILE` & Bird-vs-Drone false-alarm filter |
| `F06` | `src/f06_sapient_proto.rs` | Zero-dependency BSI Flex 335 v2.0 (SAPIENT) Registration, StatusReport & DetectionReport + SHA-256 |
| `F07` | `src/f07_udp_daemon.rs` | Production `std::net::UdpSocket` sensor ingest + fail-closed SIV/SAPIENT C2 egress |
| `F08` | `src/f08_pod_engine.rs` | Unified `CuasPodEngine` orchestrator + `cpp/include/nibblx_cuas_core.hpp` |
| `F09` | `src/f09_ddil_rlnc.rs` | `GF(256)` Rateless RLNC + HMAC pollution quarantine (100% recovery under 33%+ jamming loss, zero ARQ) |
| `F10` | `src/f10_siv_c2_crypto.rs` | 2-Pass SIV Nonce-Misuse-Resistant Encrypted C2 Envelope (`NC2E`) |
| `F11` | `src/f11_audit_chain.rs` | Bounded (`4096`) SHA-256 Hash-Chained ROE Forensic Audit Log with `verify_chain()` |
| `F12` | `src/f12_c2_adapters.rs` | ATAK Cursor-on-Target (CoT XML, injection-safe) & EUROCONTROL ASTERIX CAT-062 binary codecs |
| `F13` | `src/f13_geofence_tti.rs` | Concentric + Polygon No-Fly Zone Geofencing, CPA & Time-to-Impact (`TTI`) |
| `F14` | `src/f14_swarm_intent.rs` | Spatial-velocity Swarm Clustering, Kinematic Intent Recognition & `0–100` Priority Ranking |
| `F15` | `src/f15_effector_cue.rs` | Smart Effector-Tier Cueing (`SOFT_KILL_RF_JAM` vs `HARD_KILL_OPTICAL_OR_HPM_CUE` for fiber-optic drones) |
| `F16` | `src/f16_mission_recorder.rs` | Black-Box `.ncuas` Mission Recorder & Deterministic CRC32 Replay |
| `F17` | `src/f17_cop_console.rs` | 100% Offline Embedded Tactical COP Web Console (`127.0.0.1:8080`, zero CDN/external JS) |
| `F18` | `src/f18_mesh_federation.rs` | Multi-Site Mesh Federation ("NIBBLX AirGrid") with Bar-Shalom covariance-weighted track fusion |

## Build, Verify & Run
```bash
make test && ./target/release/nibblx-cuas-pod
```

Launch 100% Offline Tactical COP Web Console:
```bash
./target/release/nibblx-cuas-pod --ui 127.0.0.1:8080
```

Launch Production Encrypted UDP Sensor-Fusion Daemon:
```bash
./target/release/nibblx-cuas-pod --listen 0.0.0.0:19400 --c2 127.0.0.1:19500 --siv-c2
```

## License
`NIBBLX Source-Available Evaluation License v1.0` (`LICENSE`).
