# nibblx-cuas-pod v1.1.0

Zero-dependency, 100% passive **Unified Counter-UAS & DDIL Multi-Sensor Fusion Pod (`F01–F11`)** built in pure `std`-only Rust (`#![forbid(unsafe_code)]`) and header-only C++20.

Integrates the full NIBBLX defense portfolio into one deployable fusion pod:
- **`nibblx-rff`** (`NRFF` 76-byte RF fingerprinting + AoA)
- **`nibblx-pnt`** (`M07` Acoustic `NACO` + `M08` Passive LTE `NLTE`)
- **`nibblx-ddil` / `nibblx-orbit`** (`F09` `GF(256)` Rateless RLNC + MAC pollution quarantine for jammed C2 links)
- **`nibblx-crypto`** (`F10` 2-Pass SIV Nonce-Misuse-Resistant Encrypted C2 Envelope `NC2E`)
- **`nibblx-tactical-node`** (`F11` Hash-Chained SHA-256 ROE Forensic Audit Log)

## Modules (`F01–F11`)
| Module | File | Responsibility |
| :--- | :--- | :--- |
| `F01` | `src/f01_nrff_ingest.rs` | Authenticated 76-byte `NRFF`/`NACO`/`NLTE` wire ingest (CRC32, HMAC-SHA256, anti-replay, NaN guard) |
| `F02` | `src/f02_triangulation.rs` | Weighted least-squares bearing triangulation (rejects `<5°` parallel rays, behind-sensor ghosts, `>15 km` outliers) |
| `F03` | `src/f03_ekf_tracker.rs` | 4-state `[x, y, vx, vy]` EKF with Joseph-form SPD covariance & nonlinear bearing Jacobian |
| `F04` | `src/f04_track_assoc.rs` | Mahalanobis GNN (`chi2 = 9.21`), `Tentative/Confirmed/Coasting` lifecycle, `max_tracks = 128` DoS cap |
| `F05` | `src/f05_threat_adjudicator.rs` | Node-relative bearing residual (`>25°`) SDR replay detection + `RF_SILENT_AUTONOMOUS_HOSTILE` |
| `F06` | `src/f06_sapient_proto.rs` | Zero-dependency BSI Flex 335 v2.0 (SAPIENT) binary Protobuf wire encoder + SHA-256 integrity |
| `F07` | `src/f07_udp_daemon.rs` | Production `std::net::UdpSocket` sensor ingest + SAPIENT C2 egress daemon |
| `F08` | `src/f08_pod_engine.rs` | Unified `CuasPodEngine` orchestrator + `cpp/include/nibblx_cuas_core.hpp` |
| `F09` | `src/f09_ddil_rlnc.rs` | `GF(256)` Rateless RLNC + MAC pollution quarantine (zero-ARQ recovery under 33%+ jamming loss) |
| `F10` | `src/f10_siv_c2_crypto.rs` | 2-Pass SIV Nonce-Misuse-Resistant Encrypted C2 Envelope (`NC2E`) |
| `F11` | `src/f11_audit_chain.rs` | Bounded SHA-256 Hash-Chained ROE Forensic Audit Log with `verify_chain()` |

## Build, Verify & Run
```bash
make test && ./target/release/nibblx-cuas-pod
```

Production UDP daemon mode:
```bash
./target/release/nibblx-cuas-pod --listen 0.0.0.0:9701 --c2 127.0.0.1:9702
```

## License
`NIBBLX Source-Available Evaluation License v1.0` (`LICENSE`).
