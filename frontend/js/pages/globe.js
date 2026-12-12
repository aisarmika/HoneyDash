// ══════════════════════════════════════════════════════════════
//  AUTH
// ══════════════════════════════════════════════════════════════
(function () {
'use strict';
if (!HD.auth.require()) return;
const { esc } = HD;
const apiFetch = (path) => HD.api(path);

// ══════════════════════════════════════════════════════════════
//  GLOBE
// ══════════════════════════════════════════════════════════════
const TARGET_LAT = 6.1, TARGET_LNG = 100.4;
let globeInstance, globeArcs = [], globePoints = [], globeRings = [];
let arcsFired = 0, autoRotate = true;
const ipGeoCache = {};

// globe.gl renders labels as HTML: every label below is built from escaped values.
const HOME_PT = [{ lat: TARGET_LAT, lng: TARGET_LNG, size: 0.6, color: '#00ff88', label: '🏠 Honeypot sensor' }];

function initGlobe() {
  const el = document.getElementById('globe-container');
  globeInstance = Globe({ animateIn: true })(el);

  globeInstance
    .globeImageUrl('vendor/globe/img/earth-night.jpg')
    .bumpImageUrl('vendor/globe/img/earth-topology.png')
    .backgroundImageUrl('vendor/globe/img/night-sky.png')
    .atmosphereColor('#00c8ff')
    .atmosphereAltitude(0.2)
    .pointsData(HOME_PT)
    .pointColor('color').pointAltitude(0.01).pointRadius('size').pointLabel('label')
    .arcsData([])
    .arcColor('color')
    .arcAltitude(d => d.alt || 0.35)
    .arcStroke(d => d.stroke || 0.7)
    .arcDashLength(0.38).arcDashGap(1.6).arcDashAnimateTime(1800)
    .arcLabel(d => d.tipLabel || '')
    .ringsData([])
    .ringColor(d => d.color)
    .ringMaxRadius(4).ringPropagationSpeed(2.2).ringRepeatPeriod(800);

  globeInstance.controls().autoRotate      = true;
  globeInstance.controls().autoRotateSpeed = 0.4;
  globeInstance.controls().enableDamping   = true;
  globeInstance.controls().dampingFactor   = 0.1;
  globeInstance.pointOfView({ lat: 20, lng: 60, altitude: 2.8 }, 0);

  // Pulse home ring every 2.5s
  setInterval(pulseHome, 2500);
  pulseHome();

  // Resize when window/sidebar changes
  window.addEventListener('resize', resizeGlobe);
  resizeGlobe();
}

function resizeGlobe() {
  if (!globeInstance) return;
  const el = document.getElementById('globe-container');
  globeInstance.width(el.offsetWidth);
  globeInstance.height(el.offsetHeight);
}

function pulseHome() {
  if (!globeInstance) return;
  const ring = { lat: TARGET_LAT, lng: TARGET_LNG, color: t => `rgba(0,255,136,${Math.max(0, 1-t*1.6)})` };
  globeRings = [...globeRings, ring];
  globeInstance.ringsData(globeRings);
  setTimeout(() => { globeRings = globeRings.filter(r => r !== ring); globeInstance.ringsData(globeRings); }, 1800);
}

// ── Severity → style maps ────────────────────────────────────
const SEV_COLOR  = { high:['rgba(255,68,68,0.95)','rgba(255,180,180,0.45)'], medium:['rgba(255,153,0,0.95)','rgba(255,210,120,0.45)'], low:['rgba(0,200,255,0.95)','rgba(140,220,255,0.45)'] };
const SEV_ALT    = { high:0.45, medium:0.35, low:0.25 };
const SEV_STROKE = { high:1.1,  medium:0.75, low:0.5  };
const SEV_DOT    = { high:'#ff4444', medium:'#ff9900', low:'#00ccff' };

function fireArc(srcLat, srcLng, severity, label) {
  if (!globeInstance) return;
  arcsFired++;
  document.getElementById('gArcCount').textContent        = arcsFired.toLocaleString();
  document.getElementById('gArcCountOverlay').textContent  = arcsFired.toLocaleString();

  const sev = SEV_COLOR[severity] ? severity : 'low';
  const arc = {
    startLat: srcLat, startLng: srcLng,
    endLat: TARGET_LAT, endLng: TARGET_LNG,
    color: SEV_COLOR[sev], alt: SEV_ALT[sev], stroke: SEV_STROKE[sev],
    tipLabel: label || '',
  };

  // Origin pulse ring
  const ring = {
    lat: srcLat, lng: srcLng,
    color: t => { const b = sev==='high'?'255,68,68':sev==='medium'?'255,153,0':'0,200,255'; return `rgba(${b},${Math.max(0,1-t*1.8)})`; },
  };
  globeRings = [...globeRings, ring];
  globeInstance.ringsData(globeRings);
  setTimeout(() => { globeRings = globeRings.filter(r=>r!==ring); globeInstance.ringsData(globeRings); }, 1800);

  globeArcs = [...globeArcs, arc];
  globeInstance.arcsData(globeArcs);
  setTimeout(() => { globeArcs = globeArcs.filter(a=>a!==arc); globeInstance.arcsData(globeArcs); }, 3500);

  addFeedItem(label || 'Unknown', sev);  // label is already escaped HTML
}

function addFeedItem(label, sev) {
  const feed = document.getElementById('globeFeed');
  const div  = document.createElement('div');
  div.className = 'gf-item';
  div.innerHTML = `<span class="gf-dot" style="background:${SEV_DOT[sev]||'#00ccff'}"></span>${label}`;
  feed.insertBefore(div, feed.firstChild);
  while (feed.children.length > 8) feed.removeChild(feed.lastChild);
}


// ── Controls ─────────────────────────────────────────────────
function toggleRotate() {
  autoRotate = !autoRotate;
  globeInstance.controls().autoRotate = autoRotate;
  const btn = document.getElementById('btnRotate');
  btn.classList.toggle('active', autoRotate);
  btn.innerHTML = `<i class="fas fa-sync-alt"></i> ${autoRotate ? 'Auto-rotate' : 'Paused'}`;
}
function resetView() { globeInstance.pointOfView({ lat: 20, lng: 60, altitude: 2.8 }, 1000); }

// ══════════════════════════════════════════════════════════════
//  DATA LOADING
// ══════════════════════════════════════════════════════════════
async function loadMapData() {
  try {
    const d = await apiFetch('/api/dashboard/map');
    const pts = d.markers.map(loc => ({
      lat: loc.lat, lng: loc.lng,
      size: Math.max(0.18, Math.min(0.65, Math.sqrt(loc.count) * 0.08)),
      color: '#ff4444',
      label: `🔴 ${esc(loc.country || '?')} · ${HD.num(loc.count).toLocaleString()} attacks`,
    }));
    globePoints = [...HOME_PT, ...pts];
    globeInstance.pointsData(globePoints);

    d.markers.forEach(loc => {
      if (loc.ips) loc.ips.forEach(ip => { ipGeoCache[ip] = { lat:loc.lat, lng:loc.lng, country:loc.country }; });
    });

    // Burst of arcs on load
    const sevs = ['high','high','medium','medium','medium','low','low','low','low','low'];
    d.markers.slice(0, 10).forEach((loc, i) => {
      setTimeout(() => fireArc(loc.lat, loc.lng, sevs[i]||'low', `${esc(loc.country||'?')} → Honeypot`), i * 420);
    });
  } catch(e) {}
}

async function loadStats() {
  try {
    const d = await apiFetch('/api/dashboard/stats');
    const set = (id, v) => { const el=document.getElementById(id); if(el && v!==undefined) el.textContent=Number(v).toLocaleString(); };
    set('gStatEvents',   d.total_attacks_24h);
    set('gStatIPs',      d.unique_sources_24h);
    set('gStatCountries',d.countries_24h);
    set('gStatHigh',     d.high_severity_24h);
    set('gStatMalware',  d.files_24h);
    set('gStatML',       d.ml_anomalies);
  } catch(e) {}
}

// ══════════════════════════════════════════════════════════════
//  WEBSOCKET
// ══════════════════════════════════════════════════════════════
function connectWS() {
  const el = document.getElementById('gWsStatus');
  HD.connectLive((msg) => {
    if (msg.type === 'new_event') onLiveEvent(msg.data);
    if (msg.type === 'enrichment_update') onEnrichment(msg.data);
  }, (state) => {
    el.className = 'badge ' + (state === 'live' ? 'badge-success' : 'badge-danger');
    el.textContent = state === 'live' ? 'WS Live' : 'WS Offline';
  });
}

function onLiveEvent(ev) {
  if (ev.lat && ev.lng) {
    fireArc(ev.lat, ev.lng, ev.severity||'low', `${esc(ev.country||ev.src_ip)} → Honeypot (${esc(ev.attack_type||'?')})`);
  } else if (ipGeoCache[ev.src_ip]) {
    const g = ipGeoCache[ev.src_ip];
    fireArc(g.lat, g.lng, ev.severity||'low', `${esc(g.country||ev.src_ip)} → Honeypot`);
  }
}

function onEnrichment(data) {
  if (!data.lat || !data.lng) return;
  const alreadyKnown = !!ipGeoCache[data.src_ip];
  ipGeoCache[data.src_ip] = { lat:data.lat, lng:data.lng, country:data.country };
  const exists = globePoints.some(p => p.lat===data.lat && p.lng===data.lng && p.color==='#ff4444');
  if (!exists) {
    globePoints = [...globePoints, { lat:data.lat, lng:data.lng, size:0.22, color:'#ff4444', label:`🔴 ${esc(data.country||data.src_ip)}` }];
    globeInstance.pointsData(globePoints);
  }
  // Only fire an arc when this is a newly enriched IP, not a cache refresh for an already-known attacker
  if (!alreadyKnown) {
    fireArc(data.lat, data.lng, data.severity||'low', `${esc(data.country||data.src_ip)} → Honeypot`);
  }
}

// ══════════════════════════════════════════════════════════════
//  INIT
// ══════════════════════════════════════════════════════════════
$(document).ready(function() {
  initGlobe();
  loadMapData();
  loadStats();
  connectWS();

  setInterval(() => { loadMapData(); loadStats(); }, 60000);
});

HD.actions.on('click', { 'globe-rotate': toggleRotate, 'globe-reset': resetView });
})();
