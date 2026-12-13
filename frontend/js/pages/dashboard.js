// ═══════════════════════ CONFIG & AUTH ═══════════════════════════════════
// Every value rendered below came from attackers (usernames, commands, URLs)
// or from enrichment providers (country, ISP): all of it goes through esc().
(function () {
'use strict';
if (!HD.auth.require()) return;
const esc = HD.esc;
const escHtml = HD.esc;
const apiFetch = (path) => HD.api(path);
// Credential statistics are analyst-only on the API; viewers never see them.
const isAnalyst = HD.auth.has('analyst');

// ═══════════════════════ PROTOCOL COLOURS ════════════════════════════════
const PROTO_COLOR = {
  SSH:'#17a2b8', TELNET:'#6c757d', HTTP:'#fd7e14', HTTPS:'#e83e8c',
  SMB:'#dc3545', FTP:'#6f42c1', MYSQL:'#28a745', MSSQL:'#007bff',
  SIP:'#20c997', MEMCACHED:'#ffc107', ELASTICSEARCH:'#17a2b8', UNKNOWN:'#495057'
};
function protoBadge(p) {
  const lbl = String(p || 'SSH').toUpperCase();
  const bg  = PROTO_COLOR[lbl] || '#495057';
  return `<span class="proto-badge" style="background:${bg}">${esc(lbl)}</span>`;
}

function sevBadge(severity) {
  const sev = HD.oneOf(String(severity || 'low').toLowerCase(), HD.SEVERITIES, 'low');
  return `<span class="badge badge-${sev}">${sev.charAt(0).toUpperCase()+sev.slice(1)}</span>`;
}

// ═══════════════════════ MITRE ATT&CK ════════════════════════════════════
const MITRE_MAP = {
  'SSH Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access',  color:'#e74c3c' },
  'SSH Login':               { id:'T1078',     name:'Valid Accounts',                      tactic:'Initial Access',     color:'#c0392b' },
  'Command Execution':       { id:'T1059',     name:'Command & Scripting Interpreter',     tactic:'Execution',          color:'#e67e22' },
  'Malware Download':        { id:'T1105',     name:'Ingress Tool Transfer',               tactic:'Command & Control',  color:'#8e44ad' },
  'SSH Connect':             { id:'T1021.004', name:'Remote Services: SSH',                tactic:'Lateral Movement',   color:'#2980b9' },
  'HTTP Exploit':            { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',     color:'#c0392b' },
  'HTTPS Exploit':           { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',     color:'#c0392b' },
  'SMB/EternalBlue Exploit': { id:'T1210',     name:'Exploitation of Remote Services',     tactic:'Lateral Movement',   color:'#e74c3c' },
  'FTP Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access',  color:'#e74c3c' },
  'MySQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access',  color:'#e74c3c' },
  'MSSQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access',  color:'#e74c3c' },
  'SIP Scanning':            { id:'T1046',     name:'Network Service Discovery',           tactic:'Discovery',          color:'#27ae60' },
  'Telnet Attack':           { id:'T1110',     name:'Brute Force',                         tactic:'Credential Access',  color:'#e74c3c' },
  'Memcached Abuse':         { id:'T1498.002', name:'Reflection Amplification',            tactic:'Impact',             color:'#d35400' },
  'Elasticsearch Probe':     { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',     color:'#c0392b' },
  'PPTP VPN Probe':          { id:'T1046',     name:'Network Service Discovery',           tactic:'Discovery',          color:'#27ae60' },
  // Internal decoys (OpenCanary)
  'LLMNR Poisoning':         { id:'T1557.001', name:'LLMNR/NBT-NS Poisoning',              tactic:'Credential Access',  color:'#e74c3c' },
  'SMB File Access':         { id:'T1039',     name:'Data from Network Shared Drive',      tactic:'Collection',         color:'#8e44ad' },
  'Git Repository Access':   { id:'T1213.003', name:'Data from Code Repositories',         tactic:'Collection',         color:'#8e44ad' },
  'Redis Command':           { id:'T1059',     name:'Command & Scripting Interpreter',     tactic:'Execution',          color:'#e67e22' },
};

// Keyword fallback so unmapped types (generic probes + the remote/friend
// honeypot's custom attack_type strings) still resolve to a sensible technique.
const MITRE_FALLBACK = [
  [/brute/i,                      { id:'T1110.001', name:'Brute Force: Password Guessing',      tactic:'Credential Access',  color:'#e74c3c' }],
  [/exploit/i,                    { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',     color:'#c0392b' }],
  [/malware|download/i,           { id:'T1105',     name:'Ingress Tool Transfer',              tactic:'Command & Control',  color:'#8e44ad' }],
  [/command|shell|exec/i,         { id:'T1059',     name:'Command & Scripting Interpreter',    tactic:'Execution',          color:'#e67e22' }],
  [/login|valid|credential/i,     { id:'T1078',     name:'Valid Accounts',                     tactic:'Initial Access',     color:'#c0392b' }],
  [/dos|flood|amplif|abuse/i,     { id:'T1498',     name:'Network Denial of Service',          tactic:'Impact',             color:'#d35400' }],
  [/scan|probe|discovery|recon/i, { id:'T1046',     name:'Network Service Discovery',          tactic:'Discovery',          color:'#27ae60' }],
];

function mitreInfo(attackType) {
  if (!attackType) return null;
  if (MITRE_MAP[attackType]) return MITRE_MAP[attackType];
  for (const [re, info] of MITRE_FALLBACK) { if (re.test(attackType)) return info; }
  return null;
}

function mitreBadge(attackType) {
  const m = mitreInfo(attackType);
  if (!m) return '';
  return `<span title="${m.id} · ${m.name} · Tactic: ${m.tactic}"
    style="display:inline-block;background:rgba(${hexToRgb(m.color)},0.15);
    color:${m.color};border:1px solid rgba(${hexToRgb(m.color)},0.4);
    border-radius:3px;padding:1px 5px;font-size:9px;font-weight:700;
    letter-spacing:0.3px;font-family:monospace;cursor:help;margin-left:3px;
    white-space:nowrap">${m.id}</span>`;
}

function hexToRgb(hex) {
  const r = parseInt(hex.slice(1,3),16), g = parseInt(hex.slice(3,5),16), b = parseInt(hex.slice(5,7),16);
  return `${r},${g},${b}`;
}

// ═══════════════════════ STATE ═══════════════════════════════════════════

const attackTimestamps = [];
let lastEventTime = null, notifQueue = [], feedRowCount = 0;

// ═══════════════════════ SENSOR FILTER ══════════════════════════════════
let _activeSensor = '';

function sensorParamFor(path) {
  if (!_activeSensor) return path;
  return path + (path.includes('?') ? '&' : '?') + 'sensor=' + encodeURIComponent(_activeSensor);
}

// Sensors are discovered from the data, so any honeypot that posts to the
// ingest API (e.g. a future web honeypot) gets its own filter button.
let knownSensors = [];
function sensorKind(name) {
  const n = String(name || '').toLowerCase();
  if (!n) return '';
  if (n.includes('cowrie')) return 'cowrie';
  if (n.includes('dionaea')) return 'dionaea';
  return 'remote';
}
const KIND_ICON = { cowrie: 'fa-terminal', dionaea: 'fa-spider', remote: 'fa-satellite-dish' };
// Internal decoys (zone "internal", from INTERNAL_SENSORS) get a shield.
let sensorZones = {}, knownSensorSig = '';
function sensorIcon(name) {
  return sensorZones[name] === 'internal' ? 'fa-shield-alt' : KIND_ICON[sensorKind(name)];
}
function decoyTag(zone) {
  return zone === 'internal'
    ? '<span class="badge badge-danger ml-1" style="font-size:9px" title="Internal decoy: any contact is suspicious">DECOY</span>'
    : '';
}
function renderSensorButtons() {
  const html = ['<button class="sensor-btn" data-action="sensor-filter" data-sensor="">All Sensors</button>']
    .concat(knownSensors.map((name) =>
      `<button class="sensor-btn" data-action="sensor-filter" data-sensor="${esc(name)}"><i class="fas ${sensorIcon(name)} mr-1"></i>${esc(name)}</button>`));
  document.getElementById('sensorButtons').innerHTML = html.join('');
  markActiveSensor();
}
function markActiveSensor() {
  const kind = sensorKind(_activeSensor);
  document.querySelectorAll('#sensorButtons .sensor-btn').forEach((b) => {
    b.classList.remove('active', 'active-cowrie', 'active-dionaea', 'active-remote');
    if (b.dataset.sensor === _activeSensor) b.classList.add(kind ? 'active-' + kind : 'active');
  });
}
function remoteSensorName() {
  if (sensorKind(_activeSensor) === 'remote') return _activeSensor;
  return knownSensors.find((n) => sensorKind(n) === 'remote') || 'remote';
}

function setSensorFilter(sensor) {
  _activeSensor = sensor;
  attackTimestamps.length = 0;
  activeArcs = [];
  lastEventTime = null;
  markActiveSensor();
  document.getElementById('sensorFilterLabel').textContent = sensor ? `Filtering: ${sensor}` : '';
  const kind = sensorKind(sensor);

  // Show/hide analyst workspaces based on sensor selection.
  const visiblePanels = {
    '':           ['overview', 'cowrie', 'dionaea', 'remote', 'credential', 'geo', 'network', 'ml'],
    cowrie:  ['overview', 'cowrie', 'credential', 'geo', 'network', 'ml'],
    dionaea: ['overview', 'dionaea', 'geo', 'network', 'ml'],
    remote:  ['overview', 'remote', 'credential', 'geo', 'network', 'ml'],
  };
  const visible = (visiblePanels[kind] || visiblePanels['']).filter((p) => isAnalyst || p !== 'credential');
  document.querySelectorAll('[data-panel]').forEach(el => {
    const tokens = (el.getAttribute('data-panel') || '').split(/\s+/);
    const show = tokens.some(t => visible.includes(t));
    el.style.display = show ? '' : 'none';
  });

  // Refresh data — KPIs first for instant feedback, then only the panels
  // relevant to the selected sensor (skips wasted calls for hidden panels).
  apiFetch(sensorParamFor('/api/dashboard/stats')).then(updateStatsBoxes).catch(()=>{});
  const showCred = isAnalyst && visible.includes('credential');
  loadTimelineData($('#timeRange').val());
  loadAttackTypes(); loadSeverityTrend(); loadProtocolStats();
  loadHourlyData(); loadTopPorts(); loadTopAttackers(); loadUniqueAttackers();
  loadGeographicIntel(); loadNetworkIntel();
  loadMapData(); loadHeatmap(); loadMlStats(); loadMlScatter(); loadRecentEvents(); loadHighSeverityNotifs();
  // Credential panels only when that workspace is visible
  if (showCred) { loadTopCredentials(); loadLoginBreakdown(); loadCredentialAnalysis(); }
  // Sensor-specific deep-dive panels only for the matching sensor (these are the heaviest queries)
  if (kind === '' || kind === 'cowrie')  loadCowrieDeep();
  if (kind === '' || kind === 'dionaea') { loadDionaeaDeep(); loadMalwareFeed(); }
  if (kind === '' || kind === 'remote')  loadRemoteDeep();
}

// ═══════════════════════ TOAST ═══════════════════════════════════════════
function showToast(title, body, cls) {
  const c = document.getElementById('toast-container');
  const d = document.createElement('div');
  d.className = 'hd-toast' + (cls ? ' ' + cls : '');
  d.innerHTML = `<div class="hd-toast-title">${title}</div><div class="hd-toast-body">${body}</div>`;
  c.appendChild(d);
  setTimeout(() => { d.style.animation = 'slideOut 0.3s ease forwards'; setTimeout(() => d.remove(), 300); }, 6000);
}

// ═══════════════════════ COUNTER ANIMATION ═══════════════════════════════
function animateCounter(id, newVal) {
  const el = document.getElementById(id);
  if (!el) return;
  const cur = parseInt((el.textContent || '0').replace(/,/g, '')) || 0;
  if (cur === newVal) return;
  let i = 0, steps = 20;
  const stepV = (newVal - cur) / steps;
  const t = setInterval(() => {
    i++;
    el.textContent = Math.round(cur + stepV * i).toLocaleString();
    if (i >= steps) { clearInterval(t); el.textContent = newVal.toLocaleString(); }
  }, 500 / steps);
}

// ═══════════════════════ THREAT LEVEL ════════════════════════════════════
function updateThreatLevel() {
  const rate    = attackTimestamps.length;
  const highSev = parseInt((document.getElementById('highSeverity').textContent || '0').replace(/,/g,'')) || 0;
  let level, bg, border, textColor = '#fff';
  if (rate > 15 || highSev > 100) { level='CRITICAL'; bg='#4a0e0e'; border='#dc3545'; }
  else if (rate > 5  || highSev > 30) { level='HIGH';     bg='#2d1b1b'; border='#fd7e14'; }
  else if (rate > 1  || highSev > 5)  { level='ELEVATED'; bg='#2d2b1b'; border='#ffc107'; textColor='#ffe'; }
  else                                 { level='LOW';      bg='#1a2d1b'; border='#28a745'; }
  const banner = document.getElementById('threatBanner');
  const pill   = document.getElementById('threatLevelPill');
  banner.style.background  = bg;
  banner.style.borderColor = border;
  pill.style.background    = border;
  pill.style.color         = textColor;
  pill.textContent         = level;
}

// ═══════════════════════ CLOCK & LAST EVENT ══════════════════════════════
function timeAgo(dt) {
  if (!dt) return '—';
  const s = Math.floor((Date.now() - dt.getTime()) / 1000);
  if (s < 5)    return 'just now';
  if (s < 60)   return s + 's ago';
  if (s < 3600) return Math.floor(s/60) + 'm ago';
  return Math.floor(s/3600) + 'h ago';
}
function refreshClock() {
  document.getElementById('currentTime').textContent = new Date().toUTCString().slice(0,25) + ' UTC';
  document.getElementById('lastEventAgo').textContent = timeAgo(lastEventTime);
}

// ═══════════════════════ WEBSOCKET ═══════════════════════════════════════
function connectWebSocket() {
  const setStatus = (online) => {
    document.getElementById('wsStatusDot').classList.toggle('online', online);
    document.getElementById('wsStatusText').textContent = online ? 'Live' : 'Reconnecting…';
    document.getElementById('sysWsStatus').className = online ? 'badge badge-success' : 'badge badge-danger';
    document.getElementById('sysWsStatus').textContent = online ? 'ONLINE' : 'OFFLINE';
  };
  HD.connectLive((msg) => {
    if (msg.type === 'new_event')         handleNewEvent(msg.data);
    if (msg.type === 'enrichment_update') handleEnrichmentUpdate(msg.data);
    if (msg.type === 'stats_update') {
      if (_activeSensor) {
        apiFetch(sensorParamFor('/api/dashboard/stats')).then(updateStatsBoxes).catch(()=>{});
      } else {
        updateStatsBoxes(msg.data);
      }
    }
    if (msg.type === 'new_malware')       handleNewMalware(msg.data);
  }, setStatus);
}

// ═══════════════════════ STATS UPDATE ════════════════════════════════════
function updateStatsBoxes(d) {
  if (d.total_attacks_24h   !== undefined) animateCounter('totalAttacks',      d.total_attacks_24h);
  if (d.unique_sources_24h  !== undefined) animateCounter('uniqueSources',     d.unique_sources_24h);
  if (d.high_severity_24h   !== undefined) animateCounter('highSeverity',      d.high_severity_24h);
  if (d.active_alerts       !== undefined) animateCounter('activeAlerts',      d.active_alerts);
  if (d.total_sessions      !== undefined) animateCounter('totalSessions',     d.total_sessions);
  if (d.commands_24h        !== undefined) animateCounter('commands24h',       d.commands_24h);
  if (d.files_24h           !== undefined) animateCounter('files24h',          d.files_24h);
  if (d.countries_24h       !== undefined) animateCounter('countries24h',      d.countries_24h);
  if (d.login_successes_24h !== undefined) animateCounter('loginSuccesses',    d.login_successes_24h);
  if (d.brute_force_24h     !== undefined) animateCounter('bruteForce24h',     d.brute_force_24h);
  if (d.ml_anomalies        !== undefined) {
    animateCounter('mlAnomalies', d.ml_anomalies);
    document.getElementById('sysMlStatus').textContent = d.ml_anomalies + ' flagged';
    document.getElementById('sysMlStatus').className  = d.ml_anomalies > 0 ? 'badge badge-danger' : 'badge badge-success';
  }
  if (d.active_sessions     !== undefined) animateCounter('miniActiveSessions', d.active_sessions);
  if (d.total_attacks_24h   !== undefined) document.getElementById('sysEventsToday').textContent = d.total_attacks_24h.toLocaleString();
  updateThreatLevel();
}

// ═══════════════════════ NEW EVENT (WS) ══════════════════════════════════
function handleNewEvent(ev) {
  if (_activeSensor && ev.sensor !== _activeSensor) return;
  lastEventTime = new Date();
  attackTimestamps.push(Date.now());
  const ph = document.getElementById('noDataRow');
  if (ph) ph.remove();

  const tbody = document.getElementById('attacksTableBody');
  const row = document.createElement('tr');
  row.className = 'feed-new';
  row.dataset.ip = ev.src_ip;
  row.innerHTML = buildFeedRow(ev);
  tbody.insertBefore(row, tbody.firstChild);
  feedRowCount++;
  document.getElementById('feedCount').textContent = feedRowCount + ' events';
  while (tbody.rows.length > 100) tbody.deleteRow(tbody.rows.length - 1);

  // Fire arc if we already have geo coords for this IP
  if (ipGeoCache[ev.src_ip]) {
    const geo = ipGeoCache[ev.src_ip];
    fireArc(geo.lat, geo.lng, ev.severity || 'low');
  }

  const dot = document.querySelector('.live-indicator');
  if (dot) { dot.style.background = '#dc3545'; setTimeout(() => { dot.style.background = '#28a745'; }, 300); }

  if (ev.severity === 'high') {
    showToast(
      `<i class="fas fa-exclamation-triangle text-danger mr-1"></i>${esc(ev.attack_type || 'High Severity')}`,
      esc(`${ev.src_ip}${ev.country ? ' — ' + ev.country : ''} via ${String(ev.protocol || 'ssh').toUpperCase()}`),
      ''
    );
    notifQueue.unshift(ev);
    if (notifQueue.length > 20) notifQueue.pop();
    refreshNotifDropdown();
  }

  const hour = new Date(ev.timestamp || Date.now()).getUTCHours();
  if (hourlyChart) {
    hourlyChart.data.datasets[0].data[hour] = (hourlyChart.data.datasets[0].data[hour]||0) + 1;
    hourlyChart.update('none');
  }
}

function handleNewMalware(data) {
  showToast(
    `<i class="fas fa-bug mr-1" style="color:#9c27b0"></i>Malware Captured`,
    esc(`${data.md5 || (data.sha256||'').slice(0,12)} from ${data.src_ip||'?'} via ${String(data.protocol||'?').toUpperCase()}`),
    'malware'
  );
  setTimeout(loadMalwareFeed, 1000);
}

function handleEnrichmentUpdate(data) {
  document.querySelectorAll('tr[data-ip]').forEach((row) => {
    if (row.dataset.ip !== data.src_ip) return;
    row.querySelectorAll('.country-cell, .ta-country').forEach((cell) => { cell.textContent = data.country || '-'; });
  });
  if (data.lat && data.lng) {
    ipGeoCache[data.src_ip] = { lat: data.lat, lng: data.lng };
    if (data.country && !mapMarkersByCountry[data.country]) {
      const c = L.circleMarker([data.lat, data.lng], { radius:5, color:'#dc3545', fillColor:'#f03', fillOpacity:0.5, weight:1 }).addTo(map);
      c.bindPopup('<b>' + esc(data.country) + '</b>');
      mapMarkersByCountry[data.country] = c;
    }
    fireArc(data.lat, data.lng, data.severity || 'low');
  }
}

function buildFeedRow(ev) {
  const ts   = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '—';
  const co   = ev.country ? esc(ev.country) : '<span class="text-muted">—</span>';
  return `
    <td style="white-space:nowrap;font-size:11px">${esc(ts)}</td>
    <td><code style="font-size:11px">${esc(ev.src_ip)}</code></td>
    <td class="country-cell" style="font-size:11px">${co}</td>
    <td>${protoBadge(ev.protocol||'ssh')}</td>
    <td style="font-size:11px">${esc(ev.attack_type || ev.event_id || '—')}${mitreBadge(ev.attack_type)}</td>
    <td style="font-size:11px">${esc(ev.dst_port || '—')}</td>
    <td>${sevBadge(ev.severity)}</td>
    <td style="font-size:10px;color:#6c757d">${esc(ev.sensor || '—')}${decoyTag(ev.zone)}</td>
    <td><button class="btn btn-xs btn-info py-0 px-1" data-action="view-event" data-id="${HD.num(ev.id)}"><i class="fas fa-eye"></i></button></td>`;
}

// ═══════════════════════ NOTIFICATIONS ═══════════════════════════════════
function refreshNotifDropdown() {
  const c = notifQueue.length;
  if (c > 0) { $('#alertCount').text(c).show(); $('#sidebarAlertBadge').text(c).show(); }
  else { $('#alertCount').hide(); $('#sidebarAlertBadge').hide(); }
  $('#notifTotalCount').text(c);
  if (!c) { $('#notifList').html('<div class="dropdown-item text-muted text-center py-2 small">No high-severity alerts</div>'); return; }
  $('#notifList').html(notifQueue.slice(0,8).map(ev => {
    const ts = new Date(ev.timestamp).toLocaleTimeString();
    return `<div class="notif-item" data-action="view-event" data-id="${HD.num(ev.id)}">
      <i class="fas fa-exclamation-triangle text-danger mr-1"></i>
      <strong>${esc(ev.attack_type||'Attack')}</strong> from <code>${esc(ev.src_ip)}</code> ${protoBadge(ev.protocol||'ssh')}
      <div class="notif-time">${esc(ts)}</div></div>`;
  }).join(''));
}
async function loadHighSeverityNotifs() {
  try { const d = await apiFetch(sensorParamFor('/api/events?limit=20&offset=0&severity=high')); notifQueue = d.items||[]; refreshNotifDropdown(); } catch(e) {}
}

// ═══════════════════════ MAP ══════════════════════════════════════════════
var map, mapMarkersByCountry = {};
// Arc animation state
var arcCanvas, arcCtx, activeArcs = [], ipGeoCache = {};
// Where the attack arcs land on the map (display only)
var TARGET_LAT = 6.1, TARGET_LNG = 100.4;

function initMap() {
  map = L.map('attack-map').setView([20,0], 2);
  // OpenStreetMap's tile policy needs a Referer and visible attribution. The page
  // itself sends no Referer (nginx), so only tile requests send the origin.
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 8,
    referrerPolicy: 'strict-origin-when-cross-origin',
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
  }).addTo(map);
  initArcCanvas();
  map.on('move zoom resize', resizeArcCanvas);
}

function initArcCanvas() {
  arcCanvas = document.getElementById('arc-canvas');
  arcCtx    = arcCanvas.getContext('2d');
  resizeArcCanvas();
  requestAnimationFrame(animateArcs);
}

function resizeArcCanvas() {
  const wrap = document.getElementById('map-wrap');
  arcCanvas.width  = wrap.offsetWidth;
  arcCanvas.height = wrap.offsetHeight;
}

/** Convert Leaflet lat/lng to canvas pixel coords */
function latLngToCanvas(lat, lng) {
  const pt = map.latLngToContainerPoint(L.latLng(lat, lng));
  return { x: pt.x, y: pt.y };
}

/** Fire an animated arc from attacker lat/lng toward the honeypot */
function fireArc(srcLat, srcLng, severity) {
  if (!arcCtx) return;
  const colorMap = { high:'#ff4444', medium:'#ff9900', low:'#00ccff' };
  const color = colorMap[severity] || '#00ccff';
  activeArcs.push({
    srcLat, srcLng,
    color,
    startTs: performance.now(),
    travelMs: 1800,
    fadeMs:   1000,
  });
}

function animateArcs(ts) {
  requestAnimationFrame(animateArcs);
  if (!arcCtx || !map) return;

  arcCtx.clearRect(0, 0, arcCanvas.width, arcCanvas.height);
  const now = ts;

  activeArcs = activeArcs.filter(arc => (now - arc.startTs) < arc.travelMs + arc.fadeMs);

  for (const arc of activeArcs) {
    // rAF timestamps can precede the performance.now() an arc was created with.
    const elapsed = Math.max(0, now - arc.startTs);
    const tPct    = Math.min(elapsed / arc.travelMs, 1.0);
    const fadePct = elapsed > arc.travelMs
      ? 1 - (elapsed - arc.travelMs) / arc.fadeMs
      : 1;

    let src, dst;
    try {
      src = latLngToCanvas(arc.srcLat, arc.srcLng);
      dst = latLngToCanvas(TARGET_LAT, TARGET_LNG);
    } catch(e) { continue; }

    const midX = (src.x + dst.x) / 2;
    const midY = (src.y + dst.y) / 2;
    const lift  = Math.abs(dst.x - src.x) * 0.35 + 40;
    const ctrl  = { x: midX, y: midY - lift };

    arcCtx.save();
    arcCtx.globalAlpha = 0.75 * fadePct;
    arcCtx.strokeStyle = arc.color;
    arcCtx.lineWidth   = 1.5;
    arcCtx.shadowColor = arc.color;
    arcCtx.shadowBlur  = 6;
    arcCtx.beginPath();
    arcCtx.moveTo(src.x, src.y);

    const steps = 40;
    for (let i = 1; i <= Math.floor(steps * tPct); i++) {
      const t  = i / steps;
      const bx = (1-t)*(1-t)*src.x + 2*(1-t)*t*ctrl.x + t*t*dst.x;
      const by = (1-t)*(1-t)*src.y + 2*(1-t)*t*ctrl.y + t*t*dst.y;
      arcCtx.lineTo(bx, by);
    }
    arcCtx.stroke();
    arcCtx.restore();

    const td = tPct;
    const dotX = (1-td)*(1-td)*src.x + 2*(1-td)*td*ctrl.x + td*td*dst.x;
    const dotY = (1-td)*(1-td)*src.y + 2*(1-td)*td*ctrl.y + td*td*dst.y;
    arcCtx.save();
    arcCtx.globalAlpha = fadePct;
    arcCtx.fillStyle   = '#ffffff';
    arcCtx.shadowColor = arc.color;
    arcCtx.shadowBlur  = 10;
    arcCtx.beginPath();
    arcCtx.arc(dotX, dotY, 2.5, 0, Math.PI*2);
    arcCtx.fill();
    arcCtx.restore();

    if (tPct < 0.3) {
      const ringR = (tPct / 0.3) * 12;
      arcCtx.save();
      arcCtx.globalAlpha = (1 - tPct/0.3) * 0.6 * fadePct;
      arcCtx.strokeStyle = arc.color;
      arcCtx.lineWidth   = 1.5;
      arcCtx.beginPath();
      arcCtx.arc(src.x, src.y, ringR, 0, Math.PI*2);
      arcCtx.stroke();
      arcCtx.restore();
    }
  }
}

async function loadMapData() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/map'));
    Object.values(mapMarkersByCountry).forEach(m => m.remove()); mapMarkersByCountry = {};
    d.markers.forEach(loc => {
      const r = Math.min(16, Math.max(4, Math.log2(loc.count + 1) * 3.2));
      const c = L.circleMarker([loc.lat, loc.lng], { radius:r, color:'#dc3545', fillColor:'#f03', fillOpacity:0.38, weight:1 }).addTo(map);
      c.bindPopup(`<b>${esc(loc.country)}</b><br>Sessions: ${HD.num(loc.count)}`);
      mapMarkersByCountry[loc.country] = c;
      if (loc.ips) loc.ips.forEach(ip => { ipGeoCache[ip] = { lat:loc.lat, lng:loc.lng }; });
    });
    d.markers.slice(0,5).forEach((loc, i) => {
      setTimeout(() => fireArc(loc.lat, loc.lng, i === 0 ? 'high' : i <= 2 ? 'medium' : 'low'), i * 400);
    });
  } catch(e) {}
}

// ═══════════════════════ CHARTS ══════════════════════════════════════════
var timelineChart, typesChart, hourlyChart, severityTrendChart, protocolChart, portsChart, uniqueAttackersChart, loginBreakdownChart, mlScatterChart;
const GRID_CLR = 'rgba(255,255,255,0.05)', TICK_CLR = '#6c757d', LEG_CLR = '#adb5bd';

function initCharts() {
  timelineChart = new Chart(document.getElementById('timelineChart').getContext('2d'), {
    type:'line',
    data:{ labels:[], datasets:[{ label:'Attacks', data:[], borderColor:'#17a2b8', backgroundColor:'rgba(23,162,184,0.12)', tension:0.4, fill:true, pointRadius:3 }] },
    options:{ responsive:true, maintainAspectRatio:false, plugins:{ legend:{display:false} },
      scales:{ x:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR}}, y:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR},beginAtZero:true} } }
  });
  typesChart = new Chart(document.getElementById('typesChart').getContext('2d'), {
    type:'doughnut',
    data:{ labels:[], datasets:[{ data:[], backgroundColor:['#dc3545','#fd7e14','#ffc107','#28a745','#17a2b8','#6f42c1','#e83e8c','#20c997'], borderWidth:1, borderColor:'rgba(0,0,0,0.3)' }] },
    options:{ responsive:true, maintainAspectRatio:false, plugins:{ legend:{ position:'bottom', labels:{color:LEG_CLR,font:{size:10},padding:8} } } }
  });
  hourlyChart = new Chart(document.getElementById('hourlyChart').getContext('2d'), {
    type:'bar',
    data:{ labels:Array.from({length:24},(_,i)=>('0'+i).slice(-2)+':00'), datasets:[{ label:'Events', data:Array(24).fill(0), backgroundColor:'rgba(220,53,69,0.7)', borderColor:'#dc3545', borderWidth:1 }] },
    options:{ responsive:true, maintainAspectRatio:false, plugins:{ legend:{display:false} },
      scales:{ x:{ticks:{color:TICK_CLR,maxRotation:0},grid:{color:GRID_CLR}}, y:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR},beginAtZero:true} } }
  });
  severityTrendChart = new Chart(document.getElementById('severityTrendChart').getContext('2d'), {
    type:'bar',
    data:{ labels:[], datasets:[
      { label:'High',   data:[], backgroundColor:'rgba(220,53,69,0.85)' },
      { label:'Medium', data:[], backgroundColor:'rgba(255,193,7,0.85)' },
      { label:'Low',    data:[], backgroundColor:'rgba(23,162,184,0.85)' },
    ]},
    options:{ responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{ position:'top', labels:{color:LEG_CLR,font:{size:11}} } },
      scales:{
        x:{ stacked:true, ticks:{color:TICK_CLR}, grid:{color:GRID_CLR} },
        y:{ stacked:true, ticks:{color:TICK_CLR}, grid:{color:GRID_CLR}, beginAtZero:true }
      }
    }
  });
  protocolChart = new Chart(document.getElementById('protocolChart').getContext('2d'), {
    type:'doughnut',
    data:{ labels:[], datasets:[{ data:[], backgroundColor:['#17a2b8','#fd7e14','#dc3545','#6f42c1','#28a745','#007bff','#e83e8c','#20c997','#6c757d'], borderWidth:1, borderColor:'rgba(0,0,0,0.3)' }] },
    options:{ responsive:true, maintainAspectRatio:false, plugins:{ legend:{ position:'bottom', labels:{color:LEG_CLR,font:{size:10},padding:8} } } }
  });
  portsChart = new Chart(document.getElementById('portsChart').getContext('2d'), {
    type:'bar', indexAxis:'y',
    data:{ labels:[], datasets:[{ label:'Hits', data:[], backgroundColor:'rgba(0,123,255,0.75)', borderColor:'#007bff', borderWidth:1 }] },
    options:{ responsive:true, maintainAspectRatio:false, plugins:{ legend:{display:false} },
      scales:{ x:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR},beginAtZero:true}, y:{ticks:{color:LEG_CLR},grid:{color:GRID_CLR}} } }
  });
  uniqueAttackersChart = new Chart(document.getElementById('uniqueAttackersChart').getContext('2d'), {
    type:'line',
    data:{ labels:[], datasets:[{ label:'Unique IPs', data:[], borderColor:'#28a745', backgroundColor:'rgba(40,167,69,0.12)', tension:0.4, fill:true, pointRadius:3, pointBackgroundColor:'#28a745' }] },
    options:{ responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{display:false}, tooltip:{ callbacks:{ label: ctx => ` ${ctx.parsed.y} unique attackers` } } },
      scales:{ x:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR}}, y:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR},beginAtZero:true} } }
  });
  loginBreakdownChart = new Chart(document.getElementById('loginBreakdownChart').getContext('2d'), {
    type:'bar',
    data:{ labels:[], datasets:[
      { label:'Attempts', data:[], backgroundColor:'rgba(255,193,7,0.75)',  borderColor:'#ffc107', borderWidth:1 },
      { label:'Successes',data:[], backgroundColor:'rgba(220,53,69,0.85)',  borderColor:'#dc3545', borderWidth:1 },
    ]},
    options:{ responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{ position:'top', labels:{color:LEG_CLR,font:{size:11}} } },
      scales:{ x:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR}}, y:{ticks:{color:TICK_CLR},grid:{color:GRID_CLR},beginAtZero:true} } }
  });

  mlScatterChart = new Chart(document.getElementById('mlScatterChart').getContext('2d'), {
    type:'scatter',
    data:{ datasets:[
      { label:'Normal sessions',      data:[], backgroundColor:'rgba(88,166,255,0.45)', pointRadius:4, pointHoverRadius:6 },
      { label:'ML-flagged anomalies', data:[], backgroundColor:'rgba(248,81,73,0.9)',  pointRadius:6, pointHoverRadius:8 },
    ]},
    options:{ responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{ position:'bottom', labels:{color:LEG_CLR,font:{size:10},padding:8} },
        tooltip:{ callbacks:{ label: ctx => ` ${ctx.dataset.label}: ${ctx.parsed.x} attempts, ${ctx.parsed.y} commands` } } },
      scales:{
        x:{ title:{display:true,text:'Login attempts',color:TICK_CLR}, ticks:{color:TICK_CLR}, grid:{color:GRID_CLR}, beginAtZero:true },
        y:{ title:{display:true,text:'Commands run',color:TICK_CLR}, ticks:{color:TICK_CLR}, grid:{color:GRID_CLR}, beginAtZero:true }
      }
    }
  });
}

async function loadMlScatter() {
  try {
    const d = await apiFetch(sensorParamFor('/api/sessions?limit=500'));
    const items = d.items || [];
    const normal = [], anomaly = [];
    items.forEach(s => {
      const pt = { x: Number(s.login_attempts) || 0, y: Number(s.commands_run) || 0 };
      (s.is_anomaly ? anomaly : normal).push(pt);
    });
    if (!mlScatterChart) return;
    mlScatterChart.data.datasets[0].data = normal;
    mlScatterChart.data.datasets[1].data = anomaly;
    mlScatterChart.update();
  } catch(e) {}
}

async function loadTimelineData(range) {
  try { const d = await apiFetch(sensorParamFor('/api/dashboard/timeline?range='+range)); timelineChart.data.labels=d.labels; timelineChart.data.datasets[0].data=d.data; timelineChart.update(); } catch(e) {}
}
async function loadAttackTypes() {
  try { const d = await apiFetch(sensorParamFor('/api/dashboard/attack-types')); typesChart.data.labels=d.labels; typesChart.data.datasets[0].data=d.data; typesChart.update(); } catch(e) {}
}
async function loadSeverityTrend() {
  try { const d = await apiFetch(sensorParamFor('/api/dashboard/severity-trend')); severityTrendChart.data.labels=d.labels; severityTrendChart.data.datasets[0].data=d.high; severityTrendChart.data.datasets[1].data=d.medium; severityTrendChart.data.datasets[2].data=d.low; severityTrendChart.update(); } catch(e) {}
}
async function loadProtocolStats() {
  try { const d = await apiFetch(sensorParamFor('/api/dashboard/protocol-stats')); protocolChart.data.labels=d.labels; protocolChart.data.datasets[0].data=d.data; protocolChart.update(); } catch(e) {}
}
async function loadHourlyData() {
  try { const d = await apiFetch(sensorParamFor('/api/dashboard/hourly')); hourlyChart.data.datasets[0].data=d.data; hourlyChart.update(); } catch(e) {}
}
async function loadTopPorts() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/top-ports'));
    const PNAMES = {'22':'22 SSH','23':'23 Telnet','80':'80 HTTP','443':'443 HTTPS','445':'445 SMB','1433':'1433 MSSQL','3306':'3306 MySQL','5060':'5060 SIP'};
    portsChart.data.labels = d.labels.map(p => PNAMES[p]||'Port '+p);
    portsChart.data.datasets[0].data = d.data;
    portsChart.update();
  } catch(e) {}
}

async function loadUniqueAttackers() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/unique-attackers'));
    uniqueAttackersChart.data.labels   = d.labels;
    uniqueAttackersChart.data.datasets[0].data = d.data;
    uniqueAttackersChart.update();
  } catch(e) {}
}
async function loadLoginBreakdown() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/login-breakdown'));
    loginBreakdownChart.data.labels = d.labels;
    loginBreakdownChart.data.datasets[0].data = d.attempts;
    loginBreakdownChart.data.datasets[1].data = d.successes;
    loginBreakdownChart.update();
  } catch(e) {}
}

// ═══════════════════════ TABLE LOADERS ═══════════════════════════════════
async function loadTopAttackers() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/top-attackers'));
    const tb = document.getElementById('topAttackersBody');
    if (!d.attackers || !d.attackers.length) { tb.innerHTML='<tr><td colspan="6" class="text-center text-muted py-2">No data yet</td></tr>'; return; }
    tb.innerHTML = d.attackers.map((a,i) => `<tr data-ip="${esc(a.ip)}">
      <td><strong>${i+1}</strong></td>
      <td><code style="font-size:11px">${esc(a.ip)}</code></td>
      <td class="ta-country" style="font-size:11px">${esc(a.country||'—')}</td>
      <td>${protoBadge(a.protocol||'ssh')}</td>
      <td><span class="badge badge-secondary">${HD.num(a.count)}</span></td>
      <td>${sevBadge(a.severity)}${mitreBadge(a.attack_type)}</td>
    </tr>`).join('');
  } catch(e) {}
}

async function loadTopCredentials() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/top-credentials'));
    const maxU = d.usernames.length ? d.usernames[0].count : 1;
    $('#credUsernameList').html(d.usernames.length
      ? d.usernames.map(u=>`<li class="list-group-item py-1 px-2" style="font-size:12px"><code>${escHtml(u.value)}</code><span class="cred-count">${HD.num(u.count)}</span><div class="progress mt-1" style="height:3px"><div class="progress-bar bg-danger" style="width:${Math.round(u.count/maxU*100)}%"></div></div></li>`).join('')
      : '<li class="list-group-item text-muted text-center py-1">No data yet</li>');
    const maxP = d.passwords.length ? d.passwords[0].count : 1;
    $('#credPasswordList').html(d.passwords.length
      ? d.passwords.map(p=>`<li class="list-group-item py-1 px-2" style="font-size:12px"><code>${escHtml(p.value)}</code><span class="cred-count">${HD.num(p.count)}</span><div class="progress mt-1" style="height:3px"><div class="progress-bar bg-warning" style="width:${Math.round(p.count/maxP*100)}%"></div></div></li>`).join('')
      : '<li class="list-group-item text-muted text-center py-1">No data yet</li>');
  } catch(e) {}
}

async function loadMalwareFeed() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/malware-recent'));
    document.getElementById('malwareTotalBadge').textContent = (d.total||0) + ' total';
    animateCounter('malwareCaptures', d.total||0);
    animateCounter('miniMalware', d.total||0);
    const tb = document.getElementById('malwareFeedBody');
    if (!d.samples || !d.samples.length) { tb.innerHTML='<tr><td colspan="5" class="text-center text-muted py-3">No malware captured yet — waiting for Dionaea</td></tr>'; return; }
    tb.innerHTML = d.samples.map(s => {
      const hash = s.md5 || (s.sha256 ? s.sha256.slice(0,12)+'…' : '—');
      const ts   = s.first_seen ? new Date(s.first_seen).toLocaleTimeString() : '—';
      let vt = s.vt_detections !== null && s.vt_detections !== undefined
        ? `<span class="${s.vt_detections>0?'vt-detected':'vt-clean'}">${HD.num(s.vt_detections)}/${HD.num(s.vt_total,'?')}</span>`
        : '<span class="vt-pending">—</span>';
      return `<tr><td><code style="font-size:10px">${escHtml(hash)}</code></td><td style="font-size:11px"><code>${esc(s.src_ip||'—')}</code></td><td>${protoBadge(s.protocol||'http')}</td><td>${vt}</td><td style="font-size:10px;color:#6c757d">${esc(ts)}</td></tr>`;
    }).join('');
  } catch(e) {}
}

async function loadSensorStatus() {
  try {
    const d = await apiFetch('/api/dashboard/sensors');
    animateCounter('miniSensorsOnline', d.online||0);
    const zones = {};
    (d.sensors || []).forEach((s) => { if (s.name) zones[String(s.name)] = s.zone; });
    const names = Object.keys(zones).sort();
    const sig = names.map((n) => n + ':' + zones[n]).join('|');
    if (sig !== knownSensorSig) { knownSensors = names; sensorZones = zones; knownSensorSig = sig; renderSensorButtons(); }
    document.getElementById('sensorsOnlineBadge').textContent = (d.online||0) + ' online';
    document.getElementById('sensorsList').innerHTML = d.sensors.map(s => `
      <div class="sensor-card">
        <div class="d-flex align-items-center justify-content-between">
          <strong style="font-size:12px">${esc(s.name)}${decoyTag(s.zone)}${s.registered ? ' <i class="fas fa-key text-muted" style="font-size:9px" title="Has its own key"></i>' : ''}</strong>
          <span class="${s.online?'dot-online':'dot-offline'}"></span>
        </div>
        <div style="font-size:10px;color:#6c757d;margin-top:2px">${esc(s.protocols)}</div>
        <div style="font-size:10px;margin-top:2px">
          <span class="${s.online?'text-success':'text-danger'}">${s.online?'ONLINE':'OFFLINE'}</span>
          &nbsp;·&nbsp;${HD.num(s.event_count_24h).toLocaleString()} events
          ${s.last_seen ? '&nbsp;·&nbsp;' + esc(timeAgo(new Date(s.last_seen))) : ''}
        </div>
      </div>`).join('') || '<p class="text-muted text-center mb-0" style="font-size:12px">No sensors detected yet</p>';
  } catch(e) {}
}

// ═══════════════════════ HEATMAP ═════════════════════════════════════════
async function loadHeatmap() {
  const days = HD.num(document.getElementById('heatmapDays').value, 7);
  const cont = document.getElementById('heatmapContainer');
  cont.innerHTML = '<p class="text-muted text-center py-3"><i class="fas fa-spinner fa-spin"></i> Loading…</p>';
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/heatmap?days=' + days));
    if (!d.countries.length) { cont.innerHTML='<p class="text-muted text-center py-3">No geo-enriched data yet. Enrichment runs in the background.</p>'; return; }
    let maxV = 1;
    d.countries.forEach(c => (d.matrix[c]||[]).forEach(v => { if(v>maxV) maxV=v; }));
    const cs = v => {
      if (!v) return 'background:#1a1a2e;color:#333;';
      const t = Math.max(0.1, v/maxV);
      return `background:rgba(220,53,69,${Math.max(0.15,t)});color:${t>0.5?'#fff':'#ccc'};font-weight:${t>0.4?'600':'400'};`;
    };
    let html = '<table class="table table-bordered table-sm mb-0" style="min-width:800px;font-size:10px"><thead><tr><th style="min-width:90px">Country</th>';
    d.hours.forEach(h => { html+=`<th style="text-align:center;padding:2px 1px">${('0'+HD.num(h)).slice(-2)}</th>`; });
    html += '<th style="text-align:center">Σ</th></tr></thead><tbody>';
    d.countries.forEach(co => {
      const row = d.matrix[co]||Array(24).fill(0), tot = row.reduce((a,b)=>a+b,0);
      html += `<tr><td style="font-weight:600;white-space:nowrap;font-size:11px">${esc(co)}</td>`;
      row.forEach(v => { v = HD.num(v); html+=`<td style="text-align:center;padding:2px 1px;${cs(v)}">${v||''}</td>`; });
      html += `<td style="text-align:center;font-weight:700;background:rgba(255,255,255,0.08)">${HD.num(tot)}</td></tr>`;
    });
    html += '</tbody></table><p class="text-muted mt-2 mb-0" style="font-size:10px"><i class="fas fa-info-circle mr-1"></i>Colour = relative frequency. Hours UTC.</p>';
    cont.innerHTML = html;
  } catch(e) { cont.innerHTML='<p class="text-muted text-center py-3">Could not load heatmap.</p>'; }
}

// ═══════════════════════ RECENT EVENTS (initial) ═════════════════════════
// ═══════════════════════ COWRIE DEEP ═════════════════════════════════════
let cowrieDurChart = null, cowrieAuthChart = null, cowrieIntensityChart = null, cowrieHourlyChart = null;
async function loadCowrieDeep() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/cowrie-deep'));
    const setText = (id, v) => { const el=document.getElementById(id); if(el) el.textContent=v; };
    const login = d.login || {};
    setText('csAttempts', (login.attempts || 0).toLocaleString());
    setText('csSuccesses', (login.successes || 0).toLocaleString());
    setText('csSuccessRate', (login.success_rate || 0).toFixed(1) + '%');
    setText('csAvgAttempts', (login.avg_attempts || 0).toFixed(1));
    setText('csCmdSessions', (login.command_sessions || 0).toLocaleString());
    setText('cowrieSessBadge', `${(login.total_sessions || 0).toLocaleString()} sessions`);

    const bar = document.getElementById('csSuccessBar');
    if (bar) bar.style.width = Math.min(100, Math.max(0, login.success_rate || 0)) + '%';

    const tbody = document.getElementById('cowrieCmdBody');
    if (tbody) {
      if (!d.commands || !d.commands.length) {
        tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-3">No Cowrie command activity yet</td></tr>';
      } else {
        const max = Math.max(...d.commands.map(c => c.count || 0), 1);
        tbody.innerHTML = d.commands.map((c, i) => `
          <tr>
            <td style="color:#6c757d">${i+1}</td>
            <td><code style="font-size:10px">${escHtml(c.command || '—')}</code></td>
            <td><strong>${(c.count || 0).toLocaleString()}</strong>
              <div class="progress mt-1" style="height:3px;background:rgba(255,255,255,0.08)">
                <div class="progress-bar bg-info" style="width:${Math.round((c.count || 0) / max * 100)}%"></div>
              </div>
            </td>
          </tr>`).join('');
      }
    }

    const durCtx = document.getElementById('cowrieDurChart');
    const duration = d.duration || { labels: [], data: [] };
    if (durCtx) {
      if (!cowrieDurChart) {
        cowrieDurChart = new Chart(durCtx, {
          type: 'bar',
          data: { labels: duration.labels, datasets: [{ label: 'Sessions', data: duration.data, backgroundColor:'#17a2b8', borderRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        cowrieDurChart.data.labels = duration.labels;
        cowrieDurChart.data.datasets[0].data = duration.data;
        cowrieDurChart.update();
      }
    }

    const authCtx = document.getElementById('cowrieAuthChart');
    if (authCtx) {
      const authData = [login.failures || Math.max((login.attempts || 0) - (login.successes || 0), 0), login.successes || 0];
      if (!cowrieAuthChart) {
        cowrieAuthChart = new Chart(authCtx, {
          type: 'doughnut',
          data: { labels:['Failed', 'Successful'], datasets:[{ data: authData, backgroundColor:['#dc3545','#28a745'], borderWidth:0 }] },
          options: { cutout:'65%', plugins:{legend:{position:'bottom',labels:{color:'#adb5bd',font:{size:10}}}}, animation:{duration:600} }
        });
      } else {
        cowrieAuthChart.data.datasets[0].data = authData;
        cowrieAuthChart.update();
      }
    }

    const intensityCtx = document.getElementById('cowrieIntensityChart');
    const intensity = d.intensity || { labels: [], data: [] };
    if (intensityCtx) {
      if (!cowrieIntensityChart) {
        cowrieIntensityChart = new Chart(intensityCtx, {
          type: 'bar',
          data: { labels:intensity.labels, datasets:[{ label:'Sessions', data:intensity.data, backgroundColor:['#17a2b8','#ffc107','#fd7e14','#dc3545'], borderRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        cowrieIntensityChart.data.labels = intensity.labels;
        cowrieIntensityChart.data.datasets[0].data = intensity.data;
        cowrieIntensityChart.update();
      }
    }

    const hourlyCtx = document.getElementById('cowrieHourlyChart');
    const hourly = d.hourly || { labels: [], data: [] };
    if (hourlyCtx) {
      if (!cowrieHourlyChart) {
        cowrieHourlyChart = new Chart(hourlyCtx, {
          type: 'line',
          data: { labels:hourly.labels, datasets:[{ label:'Events', data:hourly.data, borderColor:'#17a2b8', backgroundColor:'rgba(23,162,184,0.12)', fill:true, tension:.35, pointRadius:0 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:9},maxRotation:0},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        cowrieHourlyChart.data.labels = hourly.labels;
        cowrieHourlyChart.data.datasets[0].data = hourly.data;
        cowrieHourlyChart.update();
      }
    }
  } catch(e) {}
}

// ═══════════════════════ DIONAEA DEEP ════════════════════════════════════
let dioTimelineChart = null, dioVtBucketsChart = null, dioFamilyChart = null, dionaeaServiceChart = null, malwareTypeChart = null, dioHourlyChart = null, dioPortChart = null;
async function loadDionaeaDeep() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/dionaea-deep'));
    // Stat boxes
    const setText = (id, v) => { const el=document.getElementById(id); if(el) el.textContent=v; };
    setText('dioTotal', (d.total||0).toLocaleString());
    setText('dioUniqueFiles', (d.unique_files||0).toLocaleString());
    setText('dioVtDetected', (d.vt_detected||0).toLocaleString());
    setText('dioVtRate', (d.vt_rate||0).toFixed(1) + '% hit rate');
    setText('dioUniqueIps', (d.unique_ips||0).toLocaleString());
    setText('dionaeaTotalBadge', `${(d.total||0).toLocaleString()} malware samples`);

    // Timeline chart
    const tlCtx = document.getElementById('dioTimelineChart');
    if (tlCtx) {
      if (!dioTimelineChart) {
        dioTimelineChart = new Chart(tlCtx, {
          type: 'line',
          data: { labels: d.timeline.labels, datasets: [{ label: 'Captures', data: d.timeline.data, borderColor:'#dc3545', backgroundColor:'rgba(220,53,69,0.12)', fill:true, tension:0.3, pointRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else { dioTimelineChart.data.labels=d.timeline.labels; dioTimelineChart.data.datasets[0].data=d.timeline.data; dioTimelineChart.update(); }
    }

    // Service capture chart
    const svcCtx = document.getElementById('dionaeaServiceChart');
    const service = d.service || d.protocol || { labels: [], data: [] };
    if (svcCtx) {
      if (!dionaeaServiceChart) {
        dionaeaServiceChart = new Chart(svcCtx, {
          type: 'bar',
          data: { labels: service.labels, datasets: [{ label: 'Events', data: service.data, backgroundColor:'#fd7e14', borderRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        dionaeaServiceChart.data.labels = service.labels;
        dionaeaServiceChart.data.datasets[0].data = service.data;
        dionaeaServiceChart.update();
      }
    }

    // Captured file type chart
    const typeCtx = document.getElementById('malwareTypeChart');
    const fileTypes = d.file_types || { labels: [], data: [] };
    if (typeCtx) {
      const typeColors = ['#dc3545','#fd7e14','#ffc107','#20c997','#17a2b8','#6f42c1','#e83e8c','#28a745'];
      if (!malwareTypeChart) {
        malwareTypeChart = new Chart(typeCtx, {
          type: 'doughnut',
          data: { labels: fileTypes.labels, datasets: [{ data: fileTypes.data, backgroundColor: typeColors, borderWidth:0 }] },
          options: { cutout:'62%', plugins:{legend:{position:'bottom',labels:{color:'#adb5bd',font:{size:10}}}}, animation:{duration:600} }
        });
      } else {
        malwareTypeChart.data.labels = fileTypes.labels;
        malwareTypeChart.data.datasets[0].data = fileTypes.data;
        malwareTypeChart.update();
      }
    }

    // VT buckets chart
    const vtCtx = document.getElementById('dioVtBucketsChart');
    if (vtCtx) {
      const vtColors = ['#28a745','#ffc107','#fd7e14','#dc3545'];
      if (!dioVtBucketsChart) {
        dioVtBucketsChart = new Chart(vtCtx, {
          type: 'doughnut',
          data: { labels: d.vt_buckets.labels, datasets: [{ data: d.vt_buckets.data, backgroundColor: vtColors, borderWidth:0 }] },
          options: { cutout:'65%', plugins:{legend:{position:'bottom',labels:{color:'#adb5bd',font:{size:10}}}}, animation:{duration:600} }
        });
      } else { dioVtBucketsChart.data.datasets[0].data=d.vt_buckets.data; dioVtBucketsChart.update(); }
    }

    // Malware family chart
    const famCtx = document.getElementById('dioFamilyChart');
    if (famCtx && d.families.labels.length) {
      const famColors = ['#e83e8c','#fd7e14','#ffc107','#20c997','#17a2b8','#6f42c1','#dc3545','#28a745'];
      if (!dioFamilyChart) {
        dioFamilyChart = new Chart(famCtx, {
          type: 'bar',
          data: { labels: d.families.labels, datasets: [{ label: 'Samples', data: d.families.data, backgroundColor: famColors.slice(0, d.families.labels.length) }] },
          options: { indexAxis:'y', plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}}}, animation:{duration:600} }
        });
      } else { dioFamilyChart.data.labels=d.families.labels; dioFamilyChart.data.datasets[0].data=d.families.data; dioFamilyChart.update(); }
    }

    // Samples table
    const tbody = document.getElementById('dioSamplesBody');
    if (tbody) {
      if (!d.samples || !d.samples.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted py-3">No malware samples yet — waiting for Dionaea captures</td></tr>';
      } else {
        tbody.innerHTML = d.samples.map(s => {
          const hash = s.sha256 ? s.sha256.substring(0,16)+'…' : '—';
          const vtBadge = s.vt_detections != null
            ? `<span style="color:${s.vt_detections>0?'#dc3545':'#28a745'};font-weight:600">${HD.num(s.vt_detections)}/${HD.num(s.vt_total,'?')}</span>`
            : '<span style="color:#6c757d">—</span>';
          const size = s.file_size ? (s.file_size > 1024*1024 ? (s.file_size/1024/1024).toFixed(1)+'MB' : (s.file_size/1024).toFixed(1)+'KB') : '—';
          const ts = s.first_seen ? new Date(s.first_seen).toLocaleDateString() : '—';
          return `<tr>
            <td><code style="font-size:10px" title="${esc(s.sha256||'')}">${esc(hash)}</code></td>
            <td style="font-size:11px">${esc(s.file_type||'—')}</td>
            <td style="font-size:11px">${esc(size)}</td>
            <td>${protoBadge(s.protocol||'http')}</td>
            <td><code style="font-size:10px">${esc(s.src_ip||'—')}</code></td>
            <td>${vtBadge}</td>
            <td style="font-size:11px;color:#e83e8c">${esc(s.vt_family||'—')}</td>
            <td style="font-size:11px;color:#6c757d">${esc(ts)}</td>
          </tr>`;
        }).join('');
      }
    }

    const srcBody = document.getElementById('dionaeaSrcBody');
    if (srcBody) {
      if (!d.top_sources || !d.top_sources.length) {
        srcBody.innerHTML = '<tr><td colspan="4" class="text-center text-muted py-3">No Dionaea service hits yet</td></tr>';
      } else {
        srcBody.innerHTML = d.top_sources.map((s, i) => `
          <tr>
            <td style="color:#6c757d">${i+1}</td>
            <td><code style="font-size:10px">${escHtml(s.src_ip || '—')}</code></td>
            <td>${protoBadge(s.protocol || 'unknown')}</td>
            <td><strong style="color:#fd7e14">${(s.hits || 0).toLocaleString()}</strong></td>
          </tr>`).join('');
      }
    }

    const dioHourlyCtx = document.getElementById('dioHourlyChart');
    const dioHourly = d.hourly || { labels: [], data: [] };
    if (dioHourlyCtx) {
      if (!dioHourlyChart) {
        dioHourlyChart = new Chart(dioHourlyCtx, {
          type: 'line',
          data: { labels: dioHourly.labels, datasets: [{ label:'Events', data: dioHourly.data, borderColor:'#dc3545', backgroundColor:'rgba(220,53,69,0.12)', fill:true, tension:.35, pointRadius:0 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:9},maxRotation:0},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        dioHourlyChart.data.labels = dioHourly.labels;
        dioHourlyChart.data.datasets[0].data = dioHourly.data;
        dioHourlyChart.update();
      }
    }

    const dioPortCtx = document.getElementById('dioPortChart');
    const dioPorts = d.ports || { labels: [], data: [] };
    if (dioPortCtx) {
      if (!dioPortChart) {
        dioPortChart = new Chart(dioPortCtx, {
          type: 'bar',
          data: { labels: dioPorts.labels, datasets: [{ label:'Hits', data: dioPorts.data, backgroundColor:'#20c997', borderRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        dioPortChart.data.labels = dioPorts.labels;
        dioPortChart.data.datasets[0].data = dioPorts.data;
        dioPortChart.update();
      }
    }
  } catch(e) {}
}

// ═══════════════════════ REMOTE SENSOR DEEP ══════════════════════════════
let remoteEventTypeChart = null, remotePortChart = null, remoteHourlyChart = null, remoteSeverityChart = null;
async function loadRemoteDeep() {
  try {
    const path = '/api/dashboard/remote-deep?sensor=' + encodeURIComponent(remoteSensorName());
    const d = await apiFetch(path);
    const stats = d.stats || {};
    const setText = (id, v) => { const el=document.getElementById(id); if(el) el.textContent=v; };
    setText('remoteSensorBadge', d.sensor || 'remote');
    setText('remoteEvents24h', (stats.events_24h || 0).toLocaleString());
    setText('remoteUniqueIps', (stats.unique_ips || 0).toLocaleString());
    setText('remoteHighSeverity', (stats.high_severity || 0).toLocaleString());
    setText('remoteLastSeen', stats.last_seen ? new Date(stats.last_seen).toLocaleString() : 'No events');

    const eventCtx = document.getElementById('remoteEventTypeChart');
    const eventTypes = d.event_types || { labels: [], data: [] };
    if (eventCtx) {
      if (!remoteEventTypeChart) {
        remoteEventTypeChart = new Chart(eventCtx, {
          type: 'bar',
          data: { labels: eventTypes.labels, datasets: [{ label: 'Events', data: eventTypes.data, backgroundColor:'#8957e5', borderRadius:3 }] },
          options: { indexAxis:'y', plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}}}, animation:{duration:600} }
        });
      } else {
        remoteEventTypeChart.data.labels = eventTypes.labels;
        remoteEventTypeChart.data.datasets[0].data = eventTypes.data;
        remoteEventTypeChart.update();
      }
    }

    const portCtx = document.getElementById('remotePortChart');
    const ports = d.ports || { labels: [], data: [] };
    if (portCtx) {
      if (!remotePortChart) {
        remotePortChart = new Chart(portCtx, {
          type: 'bar',
          data: { labels: ports.labels, datasets: [{ label: 'Hits', data: ports.data, backgroundColor:'#20c997', borderRadius:3 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        remotePortChart.data.labels = ports.labels;
        remotePortChart.data.datasets[0].data = ports.data;
        remotePortChart.update();
      }
    }

    const remoteHourlyCtx = document.getElementById('remoteHourlyChart');
    const remoteHourly = d.hourly || { labels: [], data: [] };
    if (remoteHourlyCtx) {
      if (!remoteHourlyChart) {
        remoteHourlyChart = new Chart(remoteHourlyCtx, {
          type: 'line',
          data: { labels: remoteHourly.labels, datasets: [{ label:'Events', data: remoteHourly.data, borderColor:'#8957e5', backgroundColor:'rgba(137,87,229,0.14)', fill:true, tension:.35, pointRadius:0 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:9},maxRotation:0},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else {
        remoteHourlyChart.data.labels = remoteHourly.labels;
        remoteHourlyChart.data.datasets[0].data = remoteHourly.data;
        remoteHourlyChart.update();
      }
    }

    const remoteSeverityCtx = document.getElementById('remoteSeverityChart');
    const remoteSeverity = d.severity || { labels: ['High', 'Medium', 'Low'], data: [0, 0, 0] };
    if (remoteSeverityCtx) {
      if (!remoteSeverityChart) {
        remoteSeverityChart = new Chart(remoteSeverityCtx, {
          type: 'doughnut',
          data: { labels: remoteSeverity.labels, datasets: [{ data: remoteSeverity.data, backgroundColor:['#dc3545','#ffc107','#17a2b8'], borderWidth:0 }] },
          options: { cutout:'65%', plugins:{legend:{position:'bottom',labels:{color:'#adb5bd',font:{size:10}}}}, animation:{duration:600} }
        });
      } else {
        remoteSeverityChart.data.labels = remoteSeverity.labels;
        remoteSeverityChart.data.datasets[0].data = remoteSeverity.data;
        remoteSeverityChart.update();
      }
    }

    const srcBody = document.getElementById('remoteSourcesBody');
    if (srcBody) {
      if (!d.top_sources || !d.top_sources.length) {
        srcBody.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-3">Waiting for remote sensor events</td></tr>';
      } else {
        srcBody.innerHTML = d.top_sources.map(s => `
          <tr>
            <td><code style="font-size:10px">${escHtml(s.src_ip || '—')}</code></td>
            <td style="font-size:11px">${escHtml(s.country || 'Unknown')}</td>
            <td>${protoBadge(s.protocol || 'unknown')}</td>
            <td><strong style="color:#8957e5">${(s.hits || 0).toLocaleString()}</strong></td>
            <td>${sevBadge(s.severity || 'low')}</td>
          </tr>`).join('');
      }
    }

    const credBody = document.getElementById('remoteCredsBody');
    if (credBody) {
      if (!d.credentials || !d.credentials.length) {
        credBody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-3">No remote credentials yet</td></tr>';
      } else {
        credBody.innerHTML = d.credentials.map(c => `
          <tr>
            <td><code style="font-size:10px">${escHtml(c.username || '—')}</code></td>
            <td><code style="font-size:10px">${escHtml(c.password || '—')}</code></td>
            <td><strong>${(c.attempts || 0).toLocaleString()}</strong></td>
          </tr>`).join('');
      }
    }
  } catch(e) {}
}

// ═══════════════════════ GEOGRAPHIC INTELLIGENCE ════════════════════════
let geoBarChart = null;
async function loadGeographicIntel() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/geographic-intel'));
    const tbody = document.getElementById('geoCountryBody');
    if (tbody) {
      if (!d.countries || !d.countries.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No geo-enriched data yet. Use public source IPs and wait for enrichment.</td></tr>';
      } else {
        tbody.innerHTML = d.countries.map((c, i) => `
          <tr>
            <td style="color:#6c757d">${i+1}</td>
            <td style="font-size:11px;font-weight:600">${escHtml(c.country || 'Unknown')} ${c.country_code ? `<span style="color:#6c757d">(${escHtml(c.country_code)})</span>` : ''}</td>
            <td><strong>${(c.events || 0).toLocaleString()}</strong></td>
            <td style="font-size:11px">${(c.unique_ips || 0).toLocaleString()}</td>
            <td><span class="badge ${c.high_severity ? 'badge-danger' : 'badge-secondary'}">${(c.high_severity || 0).toLocaleString()}</span></td>
            <td>${protoBadge(c.top_protocol || 'unknown')}</td>
          </tr>`).join('');
      }
    }

    const geoCtx = document.getElementById('geoBarChart');
    const bar = d.bar || { labels: [], data: [] };
    if (geoCtx) {
      if (!geoBarChart) {
        geoBarChart = new Chart(geoCtx, {
          type: 'bar',
          data: { labels: bar.labels, datasets: [{ label: 'Events', data: bar.data, backgroundColor:'#20c997', borderRadius:3 }] },
          options: { indexAxis:'y', plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}}}, animation:{duration:600} }
        });
      } else {
        geoBarChart.data.labels = bar.labels;
        geoBarChart.data.datasets[0].data = bar.data;
        geoBarChart.update();
      }
    }
  } catch(e) {}
}

// ═══════════════════════ NETWORK INTEL ═══════════════════════════════════
let ispBarChart = null;
async function loadNetworkIntel() {
  try {
    const [ispData, repeatData] = await Promise.all([
      apiFetch(sensorParamFor('/api/dashboard/top-isps')),
      apiFetch(sensorParamFor('/api/dashboard/repeat-attackers')),
    ]);

    // ISP bar chart
    const ispCtx = document.getElementById('ispBarChart');
    if (ispCtx && ispData.isps.length) {
      const labels = ispData.isps.map(i => i.isp.length > 30 ? i.isp.substring(0,28)+'…' : i.isp);
      const data = ispData.isps.map(i => i.total_events);
      const colors = ispData.isps.map((_,i) => `hsl(${200 + i*15},65%,${55-i*2}%)`);
      if (!ispBarChart) {
        ispBarChart = new Chart(ispCtx, {
          type: 'bar',
          data: { labels, datasets: [{ label: 'Events', data, backgroundColor: colors, borderRadius: 3 }] },
          options: { indexAxis:'y', plugins:{legend:{display:false},tooltip:{callbacks:{label:ctx=>`${ctx.parsed.x.toLocaleString()} events`}}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#adb5bd',font:{size:11}},grid:{display:false}}}, animation:{duration:600} }
        });
      } else { ispBarChart.data.labels=labels; ispBarChart.data.datasets[0].data=data; ispBarChart.update(); }

      // ISP detail table
      const ispTb = document.getElementById('ispTableBody');
      if (ispTb) {
        ispTb.innerHTML = ispData.isps.map((isp, i) => `
          <tr>
            <td style="color:#6c757d">${i+1}</td>
            <td style="font-size:11px;font-weight:600">${escHtml(isp.isp)}</td>
            <td style="font-size:11px">${esc(isp.country||'—')}</td>
            <td style="font-size:11px">${HD.num(isp.unique_ips)}</td>
            <td><strong style="color:#dc3545">${HD.num(isp.total_events).toLocaleString()}</strong></td>
          </tr>`).join('');
      }
    }

    // Repeat attackers table
    const raTb = document.getElementById('repeatAttackersBody');
    if (raTb) {
      if (!repeatData.attackers.length) {
        raTb.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-3">No repeat attackers detected yet</td></tr>';
      } else {
        const sevColor = {'high':'#dc3545','medium':'#fd7e14','low':'#28a745'};
        raTb.innerHTML = repeatData.attackers.map(a => {
          const flag = /^[a-z]{2}$/i.test(a.country_code || '') ?
            a.country_code.toUpperCase().replace(/./g, c=>String.fromCodePoint(127397+c.charCodeAt(0))) : '';
          const bar = '█'.repeat(Math.max(0, Math.min(HD.num(a.days_active), 10)));
          return `<tr>
            <td><code style="font-size:10px">${esc(a.ip)}</code></td>
            <td style="font-size:11px">${flag} ${esc(a.country)}</td>
            <td><span style="color:#ffc107;font-size:11px;font-weight:700">${HD.num(a.days_active)}d</span> <span style="color:#ffc107;font-size:9px;letter-spacing:-1px">${bar}</span></td>
            <td style="font-size:11px">${HD.num(a.total_events).toLocaleString()}</td>
            <td><span style="color:${sevColor[a.max_severity]||'#6c757d'};font-size:10px;font-weight:700">${esc(String(a.max_severity||'low').toUpperCase())}</span></td>
          </tr>`;
        }).join('');
      }
    }
  } catch(e) {}
}

// ═══════════════════════ CREDENTIALS ═════════════════════════════════════
let pwTypeChart = null, pwLengthChart = null, usernameBarChart = null;
async function loadCredentialAnalysis() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/credential-analysis'));

    // Password type donut
    const ptCtx = document.getElementById('pwTypeChart');
    if (ptCtx) {
      const ptColors = ['#17a2b8','#6f42c1','#fd7e14','#dc3545'];
      if (!pwTypeChart) {
        pwTypeChart = new Chart(ptCtx, {
          type: 'doughnut',
          data: { labels: d.password_types.labels, datasets: [{ data: d.password_types.data, backgroundColor: ptColors, borderWidth:0 }] },
          options: { cutout:'60%', plugins:{legend:{position:'bottom',labels:{color:'#adb5bd',font:{size:10}}}}, animation:{duration:600} }
        });
      } else { pwTypeChart.data.datasets[0].data=d.password_types.data; pwTypeChart.update(); }
    }

    // Password length bar
    const plCtx = document.getElementById('pwLengthChart');
    if (plCtx) {
      if (!pwLengthChart) {
        pwLengthChart = new Chart(plCtx, {
          type: 'bar',
          data: { labels: d.password_lengths.labels, datasets: [{ label: 'Count', data: d.password_lengths.data, backgroundColor: ['#28a745','#ffc107','#fd7e14','#dc3545'], borderRadius:4 }] },
          options: { plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{display:false}},y:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}}}, animation:{duration:600} }
        });
      } else { pwLengthChart.data.datasets[0].data=d.password_lengths.data; pwLengthChart.update(); }
    }

    // Username bar chart (horizontal)
    const unCtx = document.getElementById('usernameBarChart');
    if (unCtx && d.top_usernames.length) {
      const unLabels = d.top_usernames.map(u => u.username);
      const unData = d.top_usernames.map(u => u.count);
      if (!usernameBarChart) {
        usernameBarChart = new Chart(unCtx, {
          type: 'bar',
          data: { labels: unLabels, datasets: [{ label: 'Attempts', data: unData, backgroundColor: 'rgba(255,193,7,0.7)', borderRadius:3 }] },
          options: { indexAxis:'y', plugins:{legend:{display:false}}, scales:{x:{ticks:{color:'#6c757d',font:{size:10}},grid:{color:'rgba(255,255,255,0.04)'}},y:{ticks:{color:'#adb5bd',font:{size:10}},grid:{display:false}}}, animation:{duration:600} }
        });
      } else { usernameBarChart.data.labels=unLabels; usernameBarChart.data.datasets[0].data=unData; usernameBarChart.update(); }
    }

    // Credentials combos table
    const ccTb = document.getElementById('credCombosBody');
    if (ccTb) {
      if (!d.top_combos.length) {
        ccTb.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-3">No credential data yet</td></tr>';
      } else {
        const getPwType = pw => {
          if (!pw) return '—';
          if (/^\d+$/.test(pw)) return '<span style="color:#17a2b8;font-size:10px">Numeric</span>';
          if (/^[a-zA-Z]+$/.test(pw)) return '<span style="color:#6f42c1;font-size:10px">Alpha</span>';
          if (/^[a-zA-Z0-9]+$/.test(pw)) return '<span style="color:#fd7e14;font-size:10px">Alphanumeric</span>';
          return '<span style="color:#dc3545;font-size:10px">Special chars</span>';
        };
        ccTb.innerHTML = d.top_combos.map((c, i) => `
          <tr>
            <td style="color:#6c757d">${i+1}</td>
            <td><code style="font-size:11px">${escHtml(c.user)}</code></td>
            <td><code style="font-size:11px">${escHtml(c.pass)}</code></td>
            <td><strong style="color:#ffc107">${HD.num(c.count).toLocaleString()}</strong></td>
            <td>${getPwType(c.pass)}</td>
          </tr>`).join('');
      }
    }
  } catch(e) {}
}

// ── ML Anomaly Stats ──────────────────────────────────────────────────────
let mlDonutChart = null;
async function loadMlStats() {
  try {
    const d = await apiFetch(sensorParamFor('/api/dashboard/ml-stats'));
    // Update stat box in second row
    const countBox = document.getElementById('mlAnomalyCount');
    if (countBox) animateCounter('mlAnomalyCount', d.anomaly_count || 0);

    // Update rate badge
    const rateBadge = document.getElementById('mlAnomalyRateBadge');
    if (rateBadge) rateBadge.textContent = (d.anomaly_rate || 0).toFixed(1) + '%';

    // Update summary text
    const summaryEl = document.getElementById('mlSummaryText');
    if (summaryEl) summaryEl.textContent = `${d.anomaly_count || 0} anomalous / ${d.total_sessions || 0} total sessions`;

    // Update the hidden span used by the stats bar
    const mlEl = document.getElementById('mlAnomalies');
    if (mlEl) mlEl.textContent = d.anomaly_count || 0;

    // Donut chart
    const ctx = document.getElementById('mlDonutChart');
    if (ctx) {
      const normal = Math.max(0, (d.total_sessions || 0) - (d.anomaly_count || 0));
      const anomaly = d.anomaly_count || 0;
      if (!mlDonutChart) {
        mlDonutChart = new Chart(ctx, {
          type: 'doughnut',
          data: {
            labels: ['Normal', 'Anomalous'],
            datasets: [{ data: [normal, anomaly], backgroundColor: ['#28a745','#7c3aed'], borderWidth: 0 }],
          },
          options: { cutout: '70%', plugins: { legend: { position: 'bottom', labels: { color: '#adb5bd', font: { size: 11 } } } }, animation: { duration: 600 } },
        });
      } else {
        mlDonutChart.data.datasets[0].data = [normal, anomaly];
        mlDonutChart.update();
      }
    }

    // Populate table
    const tbody = document.getElementById('mlAnomalyBody');
    if (tbody) {
      if (!d.top_anomalies || !d.top_anomalies.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-3">No anomalies detected yet — waiting for ML run…</td></tr>';
      } else {
        tbody.innerHTML = d.top_anomalies.map(a => `
          <tr>
            <td><code style="font-size:11px">${a.session_id ? esc(String(a.session_id).substring(0,12)) + '…' : '—'}</code></td>
            <td><code>${esc(a.src_ip || '—')}</code></td>
            <td>${esc(a.attack_type || '—')}</td>
            <td>${HD.num(a.login_attempts)}</td>
            <td>${HD.num(a.commands_run)}</td>
            <td><span style="color:#a78bfa;font-weight:600">${a.anomaly_score != null ? HD.num(a.anomaly_score).toFixed(4) : '—'}</span></td>
          </tr>`).join('');
      }
    }
  } catch(e) {}
}

async function loadRecentEvents() {
  try {
    const d = await apiFetch(sensorParamFor('/api/events?limit=25&offset=0'));
    const tbody = document.getElementById('attacksTableBody');
    tbody.innerHTML = '';
    feedRowCount = 0;
    if (d.items && d.items.length) {
      lastEventTime = d.items[0].timestamp ? new Date(d.items[0].timestamp) : null;
      d.items.forEach(ev => {
        const row = document.createElement('tr');
        row.dataset.ip = ev.src_ip;
        row.innerHTML = buildFeedRow(ev);
        tbody.appendChild(row);
        feedRowCount++;
      });
    } else {
      tbody.innerHTML = '<tr id="noDataRow"><td colspan="10" class="text-center text-muted py-4">No events for this sensor yet</td></tr>';
    }
    document.getElementById('feedCount').textContent = feedRowCount + ' events';
  } catch(e) {}
}

// ═══════════════════════ EVENT DETAIL MODAL ══════════════════════════════
async function viewDetails(id) {
  $('#sessionDetails').html('<div class="text-center py-4"><i class="fas fa-spinner fa-spin fa-2x"></i></div>');
  $('#sessionModal').modal('show');
  try {
    const ev = await apiFetch('/api/events/' + encodeURIComponent(id));
    const loc = [ev.city, ev.country].filter(Boolean).join(', ') || 'Unknown';
    const vt  = ev.vt_malicious != null ? `${HD.num(ev.vt_malicious)}/${HD.num(ev.vt_total,'?')} malicious` : 'Not checked';
    let html = `<div class="row">
      <div class="col-md-6"><table class="table table-sm">
        <tr><th>Source IP</th><td><code>${esc(ev.src_ip)}</code></td></tr>
        <tr><th>Location</th><td>${esc(loc)}</td></tr>
        <tr><th>ISP</th><td>${esc(ev.isp||'—')}</td></tr>
        <tr><th>Timestamp</th><td>${esc(ev.timestamp?new Date(ev.timestamp).toLocaleString():'—')}</td></tr>
      </table></div>
      <div class="col-md-6"><table class="table table-sm">
        <tr><th>Protocol</th><td>${protoBadge(ev.protocol||'ssh')}</td></tr>
        <tr><th>Attack Type</th><td>${esc(ev.attack_type||'—')}</td></tr>
        <tr><th>Severity</th><td>${sevBadge(ev.severity)}</td></tr>
        <tr><th>VirusTotal</th><td>${vt}</td></tr>
      </table></div></div>`;
    if (ev.username) html += `<p><strong>Credentials:</strong> <code>${escHtml(ev.username)} / ${escHtml(ev.password||'')}</code></p>`;
    if (ev.command_input) html += `<p><strong>Command:</strong><pre class="bg-dark text-white p-2 rounded" style="font-size:12px">${escHtml(ev.command_input)}</pre></p>`;
    if (ev.download_url) html += `<p><strong>Download URL:</strong> <code>${escHtml(HD.defang(ev.download_url))}</code></p>`;
    if (ev.raw_json) html += `<details><summary class="text-muted" style="cursor:pointer;font-size:12px">Raw JSON</summary><pre class="bg-dark p-2 mt-1" style="font-size:10px;max-height:150px;overflow:auto;color:#a5d6ff">${escHtml(ev.raw_json)}</pre></details>`;
    $('#sessionDetails').html(html);
  } catch(e) { $('#sessionDetails').html('<div class="alert alert-danger">Failed to load details.</div>'); }
}


// ═══════════════════════ INIT ════════════════════════════════════════════
$(document).ready(function() {
  initMap();
  initCharts();
  connectWebSocket();

  // ── Initial load ─────────────────────────────────────────────────────
  apiFetch(sensorParamFor('/api/dashboard/stats')).then(updateStatsBoxes).catch(()=>{});
  loadTimelineData('7d');
  loadAttackTypes(); loadSeverityTrend(); loadProtocolStats();
  loadHourlyData(); loadTopPorts();
  if (!isAnalyst) document.querySelectorAll('[data-panel="credential"]').forEach((el) => { el.style.display = 'none'; });
  loadMapData(); loadTopAttackers(); if (isAnalyst) loadTopCredentials();
  loadMalwareFeed(); loadSensorStatus(); loadHeatmap();
  loadUniqueAttackers(); if (isAnalyst) loadLoginBreakdown();
  loadRecentEvents(); loadHighSeverityNotifs(); loadMlStats(); loadMlScatter();
  loadCowrieDeep(); loadDionaeaDeep(); loadRemoteDeep(); loadGeographicIntel(); loadNetworkIntel();
  if (isAnalyst) loadCredentialAnalysis();

  // ── Fast: stats every 5 s ─────────────────────────────────────────────
  setInterval(() => apiFetch(sensorParamFor('/api/dashboard/stats')).then(updateStatsBoxes).catch(()=>{}), 5000);

  // ── Medium: charts every 15 s ─────────────────────────────────────────
  setInterval(() => { loadAttackTypes(); loadSeverityTrend(); loadProtocolStats(); }, 15000);

  // ── Slow: tables every 30 s ───────────────────────────────────────────
  setInterval(() => {
    loadTopAttackers(); if (isAnalyst) loadTopCredentials(); loadTopPorts();
    loadMalwareFeed(); loadSensorStatus(); loadHourlyData(); loadHighSeverityNotifs();
  }, 30000);

  // ── Very slow extra panels: every 90 s ────────────────────────────────
  setInterval(() => { loadCowrieDeep(); loadDionaeaDeep(); loadRemoteDeep(); loadGeographicIntel(); loadNetworkIntel(); if (isAnalyst) loadCredentialAnalysis(); }, 90000);

  // ── Very slow: map, timeline, heatmap every 60 s ──────────────────────
  setInterval(() => { loadMapData(); loadTimelineData($('#timeRange').val()); loadHeatmap(); loadMlStats(); loadMlScatter(); }, 60000);

  // ── Attacks/min + threat level every 5 s ──────────────────────────────
  setInterval(() => {
    const now = Date.now();
    while (attackTimestamps.length && attackTimestamps[0] < now - 60000) attackTimestamps.shift();
    const rate = attackTimestamps.length;
    animateCounter('miniAttackRate', rate);
    animateCounter('attacksPerMin', rate);
    refreshClock();
    updateThreatLevel();
  }, 5000);
  refreshClock(); // first tick

  // ── Bindings ──────────────────────────────────────────────────────────
  $('#timeRange').change(function() { loadTimelineData($(this).val()); });
  $('#refreshMap').click(function() {
    const i = $(this).find('i').addClass('fa-spin');
    loadMapData().finally(() => i.removeClass('fa-spin'));
  });

  // ── Draggable panel rows ─────────────────────────────────────────────
  const DRAG_KEY = 'hd_panel_order';
  function initDraggable() {
    document.querySelectorAll('.content .row.draggable-row').forEach(row => {
      new Sortable(row, {
        animation: 200,
        handle: '.card-header',
        ghostClass: 'sortable-ghost',
        chosenClass: 'sortable-chosen',
        onEnd: savePanelOrder,
      });
    });
  }
  function savePanelOrder() {
    const order = {};
    document.querySelectorAll('.content .row.draggable-row').forEach((row, ri) => {
      order[ri] = Array.from(row.children).map(c => c.dataset.panelId || '');
    });
    localStorage.setItem(DRAG_KEY, JSON.stringify(order));
  }
  initDraggable();
});

HD.actions.on('click', {
  'view-event': (el) => viewDetails(Number(el.dataset.id)),
  'sensor-filter': (el) => setSensorFilter(el.dataset.sensor || ''),
  'scroll-ml': () => document.getElementById('mlAnomalyCard').scrollIntoView({ behavior: 'smooth' }),
  'reload-severity-trend': () => loadSeverityTrend(),
});
HD.actions.on('change', { 'heatmap-days': () => loadHeatmap() });
})();
