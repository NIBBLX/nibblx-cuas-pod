#![forbid(unsafe_code)]

//! nibblx-cuas-pod v1.1.0 — Unified Passive Counter-UAS & DDIL Multi-Sensor Fusion Pod (F01-F11).
//! Fuses signed 76-byte NRFF (nibblx-rff), Acoustic (M07), and Passive LTE (M08) streams from
//! nibblx-pnt into EKF-tracked 2D geolocations, BSI Flex 335 (SAPIENT) binary C2 reports,
//! SIV-encrypted C2 envelopes (nibblx-crypto), GF(256) Rateless RLNC DDIL transport (nibblx-ddil),
//! and hash-chained ROE forensic audit logs (nibblx-tactical-node).

pub mod crypto;
pub mod f01_nrff_ingest;
pub mod f02_triangulation;
pub mod f03_ekf_tracker;
pub mod f04_track_assoc;
pub mod f05_threat_adjudicator;
pub mod f06_sapient_proto;
pub mod f07_udp_daemon;
pub mod f08_pod_engine;
pub mod f09_ddil_rlnc;
pub mod f10_siv_c2_crypto;
pub mod f11_audit_chain;
