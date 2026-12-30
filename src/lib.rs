#![forbid(unsafe_code)]

//! nibblx-cuas-pod v2.0.0 — Unified Passive Counter-UAS & DDIL Multi-Sensor Fusion Suite (F01-F18).
//! Fuses signed 76-byte NRFF (nibblx-rff), Acoustic (M07), and Passive LTE/5G Doppler (M08) streams
//! into EKF-tracked geolocations, SAPIENT/ATAK/ASTERIX C2, SIV encryption, GF(256) DDIL RLNC,
//! Geofencing/TTI, Swarm/Intent Ranking, Effector Cueing, Black-Box Replay, Offline COP UI & AirGrid Mesh.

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
pub mod f12_c2_adapters;
pub mod f13_geofence_tti;
pub mod f14_swarm_intent;
pub mod f15_effector_cue;
pub mod f16_mission_recorder;
pub mod f17_cop_console;
pub mod f18_mesh_federation;
