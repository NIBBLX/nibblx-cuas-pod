//! F17: 100% Offline Hardened Tactical COP Web Console (std::net::TcpListener, zero external JS/CSS/CDN).
//! Features:
//! - 60 FPS requestAnimationFrame radar sweep, historical breadcrumb trails, velocity vectors & sensor nodes
//! - Click-to-inspect Target Inspector (ENU + WGS-84 + EKF 1-sigma + sensor provenance + TTI + Effector Cue)
//! - Interactive Zoom (+/- / wheel), Layer Toggles, Pause/Resume Freeze, Web-Audio Red-Zone Alert Beep
//! - Zero-XSS DOM escaping, CSP + X-Frame-Options: DENY + Referrer-Policy: no-referrer
//! - Bounded read/write timeouts (Slowloris defense), 16-connection cap (503), optional constant-time Bearer auth
//! - Endpoints: GET /, GET /api/state, GET /api/audit, GET /api/cot

use crate::crypto::ct_eq;
use crate::f04_track_assoc::FusedTrack;
use crate::f11_audit_chain::RoeAuditChain;
use crate::f12_c2_adapters::{encode_atak_cot_xml, enu_to_wgs84};
use crate::f13_geofence_tti::ProtectedAsset;
use crate::f14_swarm_intent::prioritize_and_cluster_tracks;
use crate::f15_effector_cue::recommend_effector_cue;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

pub const MAX_CONCURRENT_HTTP_CONNS: usize = 16;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[derive(Debug, Clone)]
pub struct SensorSiteMarker {
    pub node_id: u32,
    pub label: String,
    pub x_m: f64,
    pub y_m: f64,
    pub modality: String,
}

#[derive(Debug, Clone)]
pub struct CopSnapshot {
    pub fusion_node_id: String,
    pub state_json: String,
    pub audit_json: String,
    pub cot_xml: String,
}

impl CopSnapshot {
    /// Builds canonical, injection-safe JSON/XML snapshots for `/api/state`, `/api/audit`, and `/api/cot`.
    pub fn build(
        fusion_node_id: &str,
        asset: &ProtectedAsset,
        tracks: &[FusedTrack],
        audit: &RoeAuditChain,
    ) -> Self {
        Self::build_with_sensors(fusion_node_id, asset, tracks, audit, &[], 28.5562, 77.1000)
    }

    pub fn build_with_sensors(
        fusion_node_id: &str,
        asset: &ProtectedAsset,
        tracks: &[FusedTrack],
        audit: &RoeAuditChain,
        sensors: &[SensorSiteMarker],
        origin_lat: f64,
        origin_lon: f64,
    ) -> Self {
        let ranked = prioritize_and_cluster_tracks(tracks, asset);
        let mut tracks_json = String::from("[");
        let mut locked_count: usize = 0;
        let mut cot_xml = String::from("<events>");

        for (idx, pt) in ranked.iter().enumerate() {
            if let Some(tr) = tracks.iter().find(|t| t.track_id == pt.track_id) {
                let cue = recommend_effector_cue(pt, tr, asset);
                let (lat, lon) = enu_to_wgs84(origin_lat, origin_lon, tr.ekf.x[0], tr.ekf.x[1])
                    .unwrap_or((origin_lat, origin_lon));
                let sigma_m = (tr.ekf.p[0][0].max(0.0) + tr.ekf.p[1][1].max(0.0)).sqrt();
                if let Some(ev) = encode_atak_cot_xml(fusion_node_id, origin_lat, origin_lon, tr) {
                    cot_xml.push_str(&ev);
                }
                if idx > 0 {
                    tracks_json.push(',');
                }
                let tti_str = match pt.geofence.time_to_red_breach_s {
                    Some(t) => format!("{:.1}", t),
                    None => "null".to_string(),
                };
                let is_locked = pt.threat != crate::f05_threat_adjudicator::ThreatClass::VerifiedFriendly;
                if is_locked {
                    locked_count += 1;
                }
                tracks_json.push_str(&format!(
                    "{{\"track_id\":{},\"locked\":{},\"x_m\":{:.2},\"y_m\":{:.2},\"vx\":{:.2},\"vy\":{:.2},\
                     \"lat\":{:.6},\"lon\":{:.6},\"sigma_m\":{:.2},\"range_m\":{:.1},\"cpa_m\":{:.1},\
                     \"threat\":\"{}\",\"intent\":\"{}\",\"zone\":\"{}\",\"priority\":{},\
                     \"swarm_id\":{},\"swarm_size\":{},\"tti_s\":{},\"cue\":\"{}\",\"hits\":{},\
                     \"rf\":{},\"aco\":{},\"lte\":{}}}",
                    tr.track_id,
                    is_locked,
                    tr.ekf.x[0],
                    tr.ekf.x[1],
                    tr.ekf.x[2],
                    tr.ekf.x[3],
                    lat,
                    lon,
                    sigma_m,
                    pt.geofence.range_to_asset_m,
                    pt.geofence.cpa_distance_m,
                    pt.threat.as_label(),
                    pt.intent.as_label(),
                    pt.geofence.zone.as_label(),
                    pt.priority_score,
                    pt.swarm_id,
                    pt.swarm_size,
                    tti_str,
                    cue.tier.as_label(),
                    tr.hits,
                    tr.seen_rf,
                    tr.seen_acoustic,
                    tr.seen_passive_lte
                ));
            }
        }
        tracks_json.push(']');
        cot_xml.push_str("</events>");

        let mut sensors_json = String::from("[");
        for (i, s) in sensors.iter().enumerate() {
            if i > 0 {
                sensors_json.push(',');
            }
            sensors_json.push_str(&format!(
                "{{\"id\":{},\"label\":\"{}\",\"x_m\":{:.1},\"y_m\":{:.1},\"mod\":\"{}\"}}",
                s.node_id,
                json_escape(&s.label),
                s.x_m,
                s.y_m,
                json_escape(&s.modality)
            ));
        }
        sensors_json.push(']');

        let chain_ok = audit.verify_chain();
        let head_hex = hex_digest(&audit.head_hash());
        let state_json = format!(
            "{{\"pod\":\"{}\",\"version\":\"2.0.0\",\"asset\":{{\"name\":\"{}\",\"cx\":{:.1},\"cy\":{:.1},\"red_r\":{:.1},\"amber_r\":{:.1}}},\
             \"audit_ok\":{},\"audit_count\":{},\"audit_head\":\"{}\",\"locked_count\":{},\"sensors\":{},\"tracks\":{}}}",
            json_escape(fusion_node_id),
            json_escape(&asset.name),
            asset.center_x_m,
            asset.center_y_m,
            asset.red_radius_m,
            asset.amber_radius_m,
            chain_ok,
            audit.entries().len(),
            head_hex,
            locked_count,
            sensors_json,
            tracks_json
        );

        let mut audit_json = format!(
            "{{\"pod\":\"{}\",\"verify_chain\":{},\"head_hash\":\"{}\",\"entries\":[",
            json_escape(fusion_node_id),
            chain_ok,
            head_hex
        );
        let entries = audit.entries();
        let start = entries.len().saturating_sub(64);
        for (i, e) in entries[start..].iter().enumerate() {
            if i > 0 {
                audit_json.push(',');
            }
            audit_json.push_str(&format!(
                "{{\"seq\":{},\"ts_us\":{},\"track_id\":{},\"threat\":\"{}\",\"x_m\":{:.2},\"y_m\":{:.2},\"hash\":\"{}\"}}",
                e.seq,
                e.timestamp_us,
                e.track_id,
                e.threat.as_label(),
                e.x_m,
                e.y_m,
                hex_digest(&e.chain_hash)
            ));
        }
        audit_json.push_str("]}");

        Self {
            fusion_node_id: fusion_node_id.to_string(),
            state_json,
            audit_json,
            cot_xml,
        }
    }
}

pub const COP_HTML_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NIBBLX C-UAS Tactical COP Console v2.0.0</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
body{background:#050911;color:#dbe7f3;display:flex;flex-direction:column;height:100vh;overflow:hidden}
header{background:#0b1320;border-bottom:1px solid #1b2f4a;padding:8px 14px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.title{font-size:13px;letter-spacing:.6px;color:#e2f1ff}.title span{color:#38bdf8}
.bar{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.sep{width:1px;height:18px;background:#1d334f;margin:0 2px}
.badge{padding:3px 8px;border-radius:4px;font-size:11px;font-weight:700}
.ok{background:#0a3622;color:#4ade80;border:1px solid #16a34a}
.danger{background:#450a0a;color:#f87171;border:1px solid #dc2626}
.lockbadge{background:#4a044e;color:#f0abfc;border:1px solid #c026d3}
.btn{background:#122136;color:#cfe4fa;border:1px solid #243f61;border-radius:4px;padding:4px 8px;font-size:11px;cursor:pointer}
.btn:hover{background:#1b3150}.btn.active{background:#0284c7;border-color:#38bdf8;color:#fff}
.btn.alert-on{background:#991b1b;border-color:#f87171;color:#fff}
main{display:grid;grid-template-columns:1fr 395px;flex:1;min-height:0}
#radar-pane{position:relative;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at center,#0a1525 0%,#050911 72%);padding:10px;overflow:hidden}
canvas{background:#060c16;border:1px solid #1b314d;border-radius:10px;cursor:crosshair;max-width:100%;max-height:100%;box-shadow:0 0 36px rgba(2,132,199,0.08)}
#hud-tl{position:absolute;top:16px;left:18px;background:rgba(7,13,24,.88);border:1px solid #1c324e;border-radius:6px;padding:6px 10px;font-size:11px;line-height:1.5;pointer-events:none}
#hud-bl{position:absolute;bottom:16px;left:18px;background:rgba(7,13,24,.88);border:1px solid #1c324e;border-radius:6px;padding:6px 10px;font-size:11px;display:flex;gap:12px;align-items:center;pointer-events:none}
.sym{display:inline-block;margin-right:4px;font-weight:700}
aside{background:#09101c;border-left:1px solid #1b2f4a;display:flex;flex-direction:column;min-height:0}
.sec{padding:10px 12px;border-bottom:1px solid #16273e}
.sec h2{font-size:11px;color:#7dd3fc;letter-spacing:1px;margin-bottom:6px;display:flex;justify-content:space-between}
#queue{flex:1;overflow-y:auto;padding:10px 12px}
.card{background:#0e1828;border:1px solid #1b314d;border-radius:6px;padding:8px 10px;margin-bottom:8px;font-size:11.5px;line-height:1.45;cursor:pointer;transition:border-color .15s,background .15s}
.card:hover{border-color:#38bdf8}.card.sel{border-color:#38bdf8;background:#13253e}
.red{border-left:4px solid #ef4444}.amber{border-left:4px solid #f59e0b}.green{border-left:4px solid #22c55e}
.pill{display:inline-block;padding:1px 5px;border-radius:3px;font-size:10px;font-weight:700;margin-right:3px;background:#162840;color:#93c5fd}
.pill.sil{background:#4a044e;color:#f0abfc}.pill.spf{background:#422006;color:#fde047}.pill.lck{background:#7f1d1d;color:#fecaca}
#inspector{font-size:11.5px;line-height:1.5;color:#cbd5e1;min-height:112px}
</style>
</head>
<body>
<header>
  <div class="title"><strong>NIBBLX C-UAS COP</strong> <span>v2.0.0</span> | AUTO MULTI-TARGET LOCK</div>
  <div class="bar">
    <button class="btn active" id="f-all">All</button>
    <button class="btn" id="f-lck">Locked Only</button>
    <button class="btn" id="f-foc">Focus</button>
    <span class="sep"></span>
    <button class="btn" id="b-zin">Zoom +</button>
    <button class="btn" id="b-zout">Zoom -</button>
    <button class="btn" id="b-zrst">Reset</button>
    <button class="btn active" id="b-trails">Paths</button>
    <button class="btn active" id="b-sensors">Sensors</button>
    <button class="btn" id="b-pause">Pause</button>
    <button class="btn" id="b-audio">Threat Beep: OFF</button>
    <span class="sep"></span>
    <button class="btn" id="b-cot">ATAK CoT</button>
    <button class="btn" id="b-audit">ROE Audit</button>
    <span id="hdr-lock" class="badge lockbadge">LOCKED: 0</span>
    <span id="hdr-audit" class="badge ok">ROE AUDIT: INIT</span>
  </div>
</header>
<main>
  <div id="radar-pane">
    <canvas id="radar" width="720" height="720"></canvas>
    <div id="hud-tl">POD: -- | TRACKS: 0 | LOCKED: 0<br>ZOOM: 1.00x | 60 FPS AUTO-LOCK ENGINE</div>
    <div id="hud-bl">
      <span><i class="sym" style="color:#ef4444">[&#9650;]</i>Hostile (2x Beep)</span>
      <span><i class="sym" style="color:#e879f9">[&#9650;]</i>RF-Silent (3x High)</span>
      <span><i class="sym" style="color:#facc15">[&#9650;]</i>SDR Spoof (Warble)</span>
      <span><i class="sym" style="color:#22c55e">&#9650;</i>Friendly (Silent)</span>
    </div>
  </div>
  <aside>
    <div class="sec">
      <h2>TARGET INSPECTOR <span id="ins-id">AUTO-LOCK</span></h2>
      <div id="inspector">All suspicious drones (1 to 1,000+) are automatically target-locked with 4-corner lock reticles and distinct threat audio signatures.</div>
    </div>
    <div class="sec"><h2>PRIORITIZED THREAT QUEUE (0-100) <span id="q-cnt">0</span></h2></div>
    <div id="queue"></div>
  </aside>
</main>
<script>
const cv=document.getElementById('radar'),ctx=cv.getContext('2d');
let st=null,zoom=1.0,showTrails=true,showSensors=true,paused=false,audioOn=false,selId=null,filterMode='all',sweep=0,lastPollMs=performance.now();
const trails=new Map(),smoothPos=new Map(),lastToneByClass={};
let audioCtx=null;
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function ensureAudio(){
  if(!audioCtx){const AC=window.AudioContext||window.webkitAudioContext;if(AC)audioCtx=new AC();}
  if(audioCtx&&audioCtx.state==='suspended')audioCtx.resume();
  return audioCtx;
}
function playTone(freq,dur,delay,type,vol){
  const a=ensureAudio();if(!a)return;
  const t0=a.currentTime+delay;
  const o=a.createOscillator(),g=a.createGain();
  o.type=type;o.frequency.setValueAtTime(freq,t0);
  g.gain.setValueAtTime(vol,t0);g.gain.exponentialRampToValueAtTime(0.001,t0+dur);
  o.connect(g);g.connect(a.destination);o.start(t0);o.stop(t0+dur+0.01);
}
// Distinct per-threat radar lock audio alerts (Friendly = 100% silent)
function triggerThreatAudio(tracks){
  if(!audioOn)return;
  const now=Date.now();
  let hasSilent=false,hasSpoof=false,hasHostile=false;
  for(const t of tracks){
    if(t.threat==='RF_SILENT_AUTONOMOUS_HOSTILE')hasSilent=true;
    else if(t.threat==='SPOOF_OR_REPLAY_ATTACK')hasSpoof=true;
    else if(t.threat!=='VERIFIED_FRIENDLY')hasHostile=true;
  }
  if(hasSilent&&now-(lastToneByClass.sil||0)>1800){
    lastToneByClass.sil=now;
    playTone(1320,0.06,0.00,'square',0.045);
    playTone(1320,0.06,0.09,'square',0.045);
    playTone(1320,0.08,0.18,'square',0.05);
  }
  if(hasSpoof&&now-(lastToneByClass.spf||0)>2600){
    lastToneByClass.spf=now;
    playTone(620,0.09,0.00,'sawtooth',0.035);
    playTone(940,0.09,0.10,'sawtooth',0.035);
    playTone(620,0.09,0.20,'sawtooth',0.035);
  }
  if(hasHostile&&now-(lastToneByClass.hos||0)>2200){
    lastToneByClass.hos=now;
    playTone(880,0.08,0.00,'sine',0.05);
    playTone(880,0.08,0.12,'sine',0.05);
  }
}
function threatColor(t){
  if(t==='VERIFIED_FRIENDLY')return '#22c55e';
  if(t==='RF_SILENT_AUTONOMOUS_HOSTILE')return '#e879f9';
  if(t==='SPOOF_OR_REPLAY_ATTACK')return '#facc15';
  return '#ef4444';
}
function visibleTracks(){
  if(!st)return [];
  return st.tracks.filter(t=>{
    if(filterMode==='locked'&&!t.locked)return false;
    if(filterMode==='focus'&&selId!==null&&t.track_id!==selId)return false;
    return true;
  });
}
function toScreen(xm,ym){
  const cx=360,cy=360,scale=0.52*zoom,ax=st?st.asset.cx:300,ay=st?st.asset.cy:250;
  return [cx+(xm-ax)*scale,cy-(ym-ay)*scale,scale];
}
function drawArrow(x1,y1,x2,y2,col){
  const ang=Math.atan2(y2-y1,x2-x1),len=Math.hypot(x2-x1,y2-y1);
  if(len<10)return;
  ctx.save();ctx.strokeStyle=col;ctx.fillStyle=col;ctx.lineWidth=1.5;ctx.setLineDash([5,4]);ctx.globalAlpha=0.82;
  ctx.beginPath();ctx.moveTo(x1,y1);ctx.lineTo(x2,y2);ctx.stroke();ctx.setLineDash([]);
  ctx.beginPath();ctx.moveTo(x2,y2);
  ctx.lineTo(x2-7*Math.cos(ang-0.42),y2-7*Math.sin(ang-0.42));
  ctx.lineTo(x2-7*Math.cos(ang+0.42),y2-7*Math.sin(ang+0.42));
  ctx.closePath();ctx.fill();ctx.restore();
}
function drawLockBracket(px,py,col,isSel,compact,now){
  const r=compact?9:(14+1.5*Math.sin(now/180));
  const c=compact?4:5;
  ctx.save();ctx.strokeStyle=isSel?'#ffffff':col;ctx.lineWidth=isSel?2.0:1.5;
  ctx.beginPath();
  ctx.moveTo(px-r,py-r+c);ctx.lineTo(px-r,py-r);ctx.lineTo(px-r+c,py-r);
  ctx.moveTo(px+r-c,py-r);ctx.lineTo(px+r,py-r);ctx.lineTo(px+r,py-r+c);
  ctx.moveTo(px+r,py+r-c);ctx.lineTo(px+r,py+r);ctx.lineTo(px+r-c,py+r);
  ctx.moveTo(px-r+c,py+r);ctx.lineTo(px-r,py+r);ctx.lineTo(px-r,py+r-c);
  ctx.stroke();ctx.restore();
}
function drawUavChevron(px,py,headingRad,col,compact){
  const s=compact?0.62:1.0;
  ctx.save();ctx.translate(px,py);
  ctx.rotate(-headingRad+Math.PI/2);
  ctx.fillStyle=col;ctx.strokeStyle='#050911';ctx.lineWidth=1.2;
  ctx.beginPath();
  ctx.moveTo(0,-10*s);ctx.lineTo(7.5*s,7.5*s);ctx.lineTo(0,2.8*s);ctx.lineTo(-7.5*s,7.5*s);
  ctx.closePath();ctx.fill();ctx.stroke();
  ctx.restore();
}
function renderRadar(now){
  ctx.clearRect(0,0,720,720);
  const cx=360,cy=360,scale=0.52*zoom;
  ctx.strokeStyle='#112136';ctx.lineWidth=1;
  for(const r of [200,400,600]){
    ctx.beginPath();ctx.arc(cx,cy,r*scale,0,Math.PI*2);ctx.stroke();
    ctx.fillStyle='#4b6a88';ctx.font='10px monospace';ctx.fillText(r+'m',cx+5,cy-r*scale+12);
  }
  ctx.strokeStyle='#0e1c2e';
  ctx.beginPath();ctx.moveTo(cx,22);ctx.lineTo(cx,698);ctx.moveTo(22,cy);ctx.lineTo(698,cy);ctx.stroke();
  ctx.fillStyle='#6487a8';ctx.font='bold 11px monospace';
  ctx.fillText('N',cx-4,15);ctx.fillText('S',cx-4,714);ctx.fillText('W',7,cy+4);ctx.fillText('E',705,cy+4);

  if(!paused)sweep=(sweep+0.018)%(Math.PI*2);
  ctx.save();ctx.translate(cx,cy);ctx.rotate(sweep);
  const grad=ctx.createLinearGradient(0,0,340,0);grad.addColorStop(0,'rgba(56,189,248,0.12)');grad.addColorStop(1,'rgba(56,189,248,0)');
  ctx.fillStyle=grad;ctx.beginPath();ctx.moveTo(0,0);ctx.arc(0,0,340,-0.22,0);ctx.closePath();ctx.fill();
  ctx.restore();
  if(!st){requestAnimationFrame(renderRadar);return;}

  ctx.strokeStyle='rgba(245,158,11,0.55)';ctx.lineWidth=1.2;ctx.setLineDash([6,5]);
  ctx.beginPath();ctx.arc(cx,cy,st.asset.amber_r*scale,0,Math.PI*2);ctx.stroke();ctx.setLineDash([]);
  ctx.strokeStyle='rgba(239,68,68,0.85)';ctx.lineWidth=1.8;ctx.fillStyle='rgba(239,68,68,0.06)';
  ctx.beginPath();ctx.arc(cx,cy,st.asset.red_r*scale,0,Math.PI*2);ctx.fill();ctx.stroke();
  ctx.fillStyle='#38bdf8';ctx.fillRect(cx-4,cy-4,8,8);
  ctx.fillStyle='#93c5fd';ctx.font='10px monospace';ctx.fillText(st.asset.name,cx+8,cy+3);

  if(showSensors&&st.sensors){
    for(const s of st.sensors){
      const [sx,sy]=toScreen(s.x_m,s.y_m);
      ctx.fillStyle='#38bdf8';ctx.beginPath();
      ctx.moveTo(sx,sy-6);ctx.lineTo(sx+6,sy);ctx.lineTo(sx,sy+6);ctx.lineTo(sx-6,sy);ctx.closePath();ctx.fill();
      ctx.fillStyle='#7dd3fc';ctx.font='10px monospace';ctx.fillText(s.label,sx+9,sy+3);
    }
  }

  const vis=visibleTracks();
  const swarmFast=vis.length>60;
  const dt=paused?0:Math.min((now-lastPollMs)/1000,0.35);
  for(const t of vis){
    const col=threatColor(t.threat);
    const predX=t.x_m+t.vx*dt,predY=t.y_m+t.vy*dt;
    let sp=smoothPos.get(t.track_id);
    if(!sp){sp={x:predX,y:predY};smoothPos.set(t.track_id,sp);}
    else if(!paused){sp.x+=(predX-sp.x)*0.22;sp.y+=(predY-sp.y)*0.22;}

    const isSel=t.track_id===selId;
    if(showTrails&&(!swarmFast||isSel)&&trails.has(t.track_id)){
      const pts=trails.get(t.track_id);
      for(let i=1;i<pts.length;i++){
        const [x0,y0]=toScreen(pts[i-1][0],pts[i-1][1]);
        const [x1,y1]=toScreen(pts[i][0],pts[i][1]);
        const frac=i/pts.length;
        ctx.strokeStyle=col;ctx.globalAlpha=frac*0.65;ctx.lineWidth=1+frac*2.0;
        ctx.beginPath();ctx.moveTo(x0,y0);ctx.lineTo(x1,y1);ctx.stroke();
      }
      ctx.globalAlpha=1.0;
    }

    const [px,py]=toScreen(sp.x,sp.y);
    const spd=Math.hypot(t.vx,t.vy);
    const hdg=spd>0.5?Math.atan2(t.vy,t.vx):Math.PI/2;
    if((!swarmFast||isSel)&&spd>1.0){
      const [lx,ly]=toScreen(sp.x+t.vx*5.5,sp.y+t.vy*5.5);
      drawArrow(px,py,lx,ly,col);
    }
    if(t.locked||isSel){
      drawLockBracket(px,py,col,isSel,swarmFast&&!isSel,now);
    }
    drawUavChevron(px,py,hdg,col,swarmFast&&!isSel);
    if(!swarmFast||isSel){
      ctx.fillStyle=t.locked?'#fecaca':'#f8fafc';ctx.font='bold 10.5px monospace';
      ctx.fillText((t.locked?'LOCK ':'')+'T'+t.track_id+' · '+spd.toFixed(0)+'m/s',px+15,py-5);
    }
  }
  requestAnimationFrame(renderRadar);
}
function renderPanels(){
  if(!st)return;
  const vis=visibleTracks();
  const lockedCnt=st.locked_count||0;
  triggerThreatAudio(st.tracks);

  const lckBadge=document.getElementById('hdr-lock');
  lckBadge.textContent='LOCKED: '+lockedCnt;
  lckBadge.className='badge '+(lockedCnt>0?'danger':'ok');

  let qHtml='';
  const maxDom=100;
  if(vis.length>maxDom){
    qHtml+=`<div class="card red"><strong>SWARM SATURATION:</strong> Showing Top ${maxDom} of ${vis.length} active tracks (${lockedCnt} locked)</div>`;
  }
  for(const t of vis.slice(0,maxDom)){
    const zc=t.zone==='RED'?'red':(t.zone==='AMBER'?'amber':'green');
    const sc=t.track_id===selId?' sel':'';
    const spd=Math.hypot(t.vx,t.vy).toFixed(1);
    const hdg=((Math.atan2(t.vx,t.vy)*180/Math.PI)+360)%360;
    const badges=(t.locked?'<span class="pill lck">LOCKED</span>':'')
      +(t.rf?'<span class="pill">RF</span>':'')+(t.aco?'<span class="pill">ACO</span>':'')+(t.lte?'<span class="pill">LTE</span>':'')
      +(t.threat==='RF_SILENT_AUTONOMOUS_HOSTILE'?'<span class="pill sil">RF-SILENT</span>':'')
      +(t.threat==='SPOOF_OR_REPLAY_ATTACK'?'<span class="pill spf">SPOOF</span>':'');
    qHtml+=`<div class="card ${zc}${sc}" data-id="${t.track_id}"><strong>TRK-${t.track_id}</strong> | Priority <strong>${t.priority}/100</strong> | ${esc(t.zone)}<br>${badges}<br>Hdg: ${hdg.toFixed(0)}° · ${spd} m/s | ${esc(t.intent)}<br>TTI: ${t.tti_s===null?'N/A':esc(t.tti_s)+'s'} | Cue: <strong>${esc(t.cue)}</strong></div>`;
  }
  document.getElementById('q-cnt').textContent=vis.length+'/'+st.tracks.length;
  const qEl=document.getElementById('queue');
  qEl.innerHTML=qHtml||'<div class="card">No matching tracks</div>';
  qEl.querySelectorAll('.card[data-id]').forEach(el=>el.onclick=()=>{selId=Number(el.dataset.id);renderPanels();});
  document.getElementById('hud-tl').innerHTML=`POD: ${esc(st.pod)} | TRACKS: ${st.tracks.length} | LOCKED: ${lockedCnt}<br>ZOOM: ${zoom.toFixed(2)}x | AUDIT: ${esc(st.audit_head.slice(0,12))}...`;
  const ab=document.getElementById('hdr-audit');
  ab.className='badge '+(st.audit_ok?'ok':'danger');
  ab.textContent=`ROE AUDIT: ${st.audit_ok?'VERIFIED':'TAMPER'} (${st.audit_count})`;

  const sel=st.tracks.find(t=>t.track_id===selId)||st.tracks.find(t=>t.locked)||vis[0];
  if(sel){
    const spd=Math.hypot(sel.vx,sel.vy).toFixed(1);
    const hdg=((Math.atan2(sel.vx,sel.vy)*180/Math.PI)+360)%360;
    document.getElementById('ins-id').textContent=(sel.locked?'LOCKED TRK-':'TRK-')+sel.track_id;
    document.getElementById('inspector').innerHTML=
      `<strong>${esc(sel.threat)}</strong> (${esc(sel.intent)})<br>`+
      `Status: <strong>${sel.locked?'AUTO TARGET LOCKED':'FRIENDLY TRACK'}</strong> | 1σ: ±${sel.sigma_m.toFixed(1)}m<br>`+
      `Heading: <strong>${hdg.toFixed(0)}°</strong> | Speed: <strong>${spd} m/s</strong> | Range: ${sel.range_m.toFixed(1)}m<br>`+
      `WGS-84: ${sel.lat.toFixed(5)}, ${sel.lon.toFixed(5)} | CPA: ${sel.cpa_m.toFixed(1)}m | TTI: ${sel.tti_s===null?'N/A':sel.tti_s+'s'}<br>`+
      `Recommended Cue: <strong>${esc(sel.cue)}</strong>`;
  }
}
function setFilter(m){
  filterMode=m;
  ['all','lck','foc'].forEach(k=>document.getElementById('f-'+k).classList.toggle('active',(k==='all'&&m==='all')||(k==='lck'&&m==='locked')||(k==='foc'&&m==='focus')));
  renderPanels();
}
document.getElementById('f-all').onclick=()=>setFilter('all');
document.getElementById('f-lck').onclick=()=>setFilter('locked');
document.getElementById('f-foc').onclick=()=>setFilter('focus');
cv.onclick=e=>{
  if(!st)return;
  const r=cv.getBoundingClientRect(),mx=(e.clientX-r.left)*(720/r.width),my=(e.clientY-r.top)*(720/r.height);
  let best=null,bd=26;
  for(const t of visibleTracks()){
    const sp=smoothPos.get(t.track_id)||{x:t.x_m,y:t.y_m};
    const [px,py]=toScreen(sp.x,sp.y);
    const d=Math.hypot(px-mx,py-my);if(d<bd){bd=d;best=t.track_id;}
  }
  if(best!==null){selId=best;renderPanels();}
};
cv.onwheel=e=>{e.preventDefault();zoom=Math.max(0.4,Math.min(3.0,zoom*(e.deltaY<0?1.12:0.9)));renderPanels();};
document.getElementById('b-zin').onclick=()=>{zoom=Math.min(3.0,zoom*1.2);renderPanels();};
document.getElementById('b-zout').onclick=()=>{zoom=Math.max(0.4,zoom/1.2);renderPanels();};
document.getElementById('b-zrst').onclick=()=>{zoom=1.0;renderPanels();};
document.getElementById('b-trails').onclick=e=>{showTrails=!showTrails;e.target.classList.toggle('active',showTrails);};
document.getElementById('b-sensors').onclick=e=>{showSensors=!showSensors;e.target.classList.toggle('active',showSensors);};
document.getElementById('b-pause').onclick=e=>{paused=!paused;e.target.textContent=paused?'Resume':'Pause';e.target.classList.toggle('active',paused);};
document.getElementById('b-audio').onclick=e=>{
  audioOn=!audioOn;
  e.target.textContent='Threat Beep: '+(audioOn?'ON':'OFF');
  e.target.classList.toggle('alert-on',audioOn);
  if(audioOn){ensureAudio();playTone(1046,0.06,0,'sine',0.04);}
};
let apiToken=new URLSearchParams(location.hash.slice(1)).get('token')||'';
let authPrompted=false;
function authHdrs(){return apiToken?{'Authorization':'Bearer '+apiToken}:{};}
async function downloadApi(url,fname,mime){
  try{
    const r=await fetch(url,{headers:authHdrs()});
    if(!r.ok){alert('API error: HTTP '+r.status);return;}
    const txt=await r.text();
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([txt],{type:mime}));
    a.download=fname;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }catch(e){}
}
document.getElementById('b-cot').onclick=()=>downloadApi('/api/cot','nibblx_tracks.cot.xml','application/xml');
document.getElementById('b-audit').onclick=()=>downloadApi('/api/audit','nibblx_roe_audit.json','application/json');
async function poll(){
  if(paused)return;
  try{
    const r=await fetch('/api/state',{headers:authHdrs()});
    if(r.status===401){
      const hb=document.getElementById('hdr-audit');
      hb.className='badge danger';hb.textContent='AUTH REQUIRED (CLICK)';
      hb.style.cursor='pointer';
      hb.onclick=()=>{const t=prompt('Enter NIBBLX COP Bearer Token:');if(t){apiToken=t.trim();authPrompted=false;poll();}};
      if(!authPrompted){authPrompted=true;const t=prompt('Enter NIBBLX COP Bearer Token:');if(t){apiToken=t.trim();poll();}}
      return;
    }
    if(!r.ok)return;
    st=await r.json();
    lastPollMs=performance.now();
    const activeIds=new Set(st.tracks.map(t=>t.track_id));
    for(const k of trails.keys()){if(!activeIds.has(k)){trails.delete(k);smoothPos.delete(k);}}
    for(const t of st.tracks){
      const arr=trails.get(t.track_id)||[];
      arr.push([t.x_m,t.y_m]);if(arr.length>24)arr.shift();
      trails.set(t.track_id,arr);
    }
    renderPanels();
  }catch(e){}
}
poll();setInterval(poll,200);requestAnimationFrame(renderRadar);
</script>
</body>
</html>"#;

/// Verifies optional `Authorization: Bearer <token>` in constant time.
fn check_bearer_auth(req_str: &str, required_token: Option<&str>) -> bool {
    let expected = match required_token {
        None => return true,
        Some(t) => t,
    };
    for line in req_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                let val = v.trim();
                if let Some(tok) = val.strip_prefix("Bearer ") {
                    return ct_eq(tok.as_bytes(), expected.as_bytes());
                }
            }
        }
    }
    false
}

/// Handles a single bounded HTTP/1.1 request with hardened security headers & Slowloris timeouts.
pub fn handle_http_connection(mut stream: TcpStream, snapshot: &CopSnapshot, auth_token: Option<&str>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut req = [0u8; 4096];
    let n = match stream.read(&mut req) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req_str = String::from_utf8_lossy(&req[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let (status, content_type, body): (&str, &str, &[u8]) = if method != "GET" {
        ("405 Method Not Allowed", "text/plain", b"Method Not Allowed")
    } else if path.starts_with("/api/") && !check_bearer_auth(&req_str, auth_token) {
        ("401 Unauthorized", "text/plain", b"Unauthorized")
    } else {
        match path {
            "/" => ("200 OK", "text/html; charset=utf-8", COP_HTML_PAGE.as_bytes()),
            "/api/state" => ("200 OK", "application/json", snapshot.state_json.as_bytes()),
            "/api/audit" => ("200 OK", "application/json", snapshot.audit_json.as_bytes()),
            "/api/cot" => ("200 OK", "application/xml; charset=utf-8", snapshot.cot_xml.as_bytes()),
            _ => ("404 Not Found", "text/plain", b"Not Found"),
        }
    };

    let header = format!(
        "HTTP/1.1 {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self' 'unsafe-inline'\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

/// Runs the embedded offline COP HTTP server with a 16-connection cap (503 on overload)
/// and optional constant-time Bearer token auth on `/api/*`.
pub fn run_cop_http_server(
    bind_addr: &str,
    shared: Arc<RwLock<CopSnapshot>>,
    max_requests: Option<usize>,
) -> std::io::Result<usize> {
    run_cop_http_server_with_auth(bind_addr, shared, max_requests, None)
}

pub fn run_cop_http_server_with_auth(
    bind_addr: &str,
    shared: Arc<RwLock<CopSnapshot>>,
    max_requests: Option<usize>,
    auth_token: Option<String>,
) -> std::io::Result<usize> {
    let listener = TcpListener::bind(bind_addr)?;
    let active = Arc::new(AtomicUsize::new(0));
    let mut served = 0usize;
    let mut handles = Vec::new();

    for mut stream in listener.incoming().flatten() {
        if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_HTTP_CONNS {
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nBusy",
            );
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let shared_c = Arc::clone(&shared);
        let active_c = Arc::clone(&active);
        let tok_c = auth_token.clone();
        let h = thread::spawn(move || {
            if let Ok(snap) = shared_c.read() {
                handle_http_connection(stream, &snap, tok_c.as_deref());
            }
            active_c.fetch_sub(1, Ordering::Relaxed);
        });
        handles.push(h);
        served += 1;
        if let Some(lim) = max_requests {
            if served >= lim {
                break;
            }
        }
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(served)
}
