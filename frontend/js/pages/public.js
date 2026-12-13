/* Public, unauthenticated threat overview. Everything shown here comes from
 * /api/public/*, which aggregates and anonymises server-side; values are still
 * escaped because country names and attack labels originate from enrichment. */
(function () {
'use strict';
const { esc } = HD;

async function apiFetch(path) {
  const res = await fetch(path, { credentials: 'omit' });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return res.json();
}

// ── Chart defaults ──
if (window.Chart && Chart.defaults && Chart.defaults.global) {
  Chart.defaults.global.defaultFontColor = '#8b949e';
  Chart.defaults.global.defaultFontFamily = "'Source Sans Pro', sans-serif";
}

const CYAN  = 'rgba(0,200,255,0.8)';
const CYAN_FILL = 'rgba(0,200,255,0.1)';

// ── Animated count-up (respects reduced motion) ──
const REDUCE_MOTION = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
function countUp(el, target) {
  if (!el) return;
  target = Number(target) || 0;
  if (REDUCE_MOTION) { el.textContent = target.toLocaleString(); return; }
  const start = Number((el.textContent || '0').replace(/[^0-9.-]/g, '')) || 0;
  if (start === target) { el.textContent = target.toLocaleString(); return; }
  const dur = 700, t0 = performance.now();
  (function step(now) {
    const p = Math.min((now - t0) / dur, 1);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(start + (target - start) * eased).toLocaleString();
    if (p < 1) requestAnimationFrame(step);
  })(t0);
}

// ── MITRE ATT&CK badges for the anonymised feed ──
const MITRE_MAP = {
  'SSH Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access', color:'#e74c3c' },
  'SSH Login':               { id:'T1078',     name:'Valid Accounts',                      tactic:'Initial Access',    color:'#c0392b' },
  'Command Execution':       { id:'T1059',     name:'Command & Scripting Interpreter',     tactic:'Execution',         color:'#e67e22' },
  'Malware Download':        { id:'T1105',     name:'Ingress Tool Transfer',               tactic:'Command & Control', color:'#8e44ad' },
  'SSH Connect':             { id:'T1021.004', name:'Remote Services: SSH',                tactic:'Lateral Movement',  color:'#2980b9' },
  'HTTP Exploit':            { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',    color:'#c0392b' },
  'HTTPS Exploit':           { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',    color:'#c0392b' },
  'SMB/EternalBlue Exploit': { id:'T1210',     name:'Exploitation of Remote Services',     tactic:'Lateral Movement',  color:'#e74c3c' },
  'FTP Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access', color:'#e74c3c' },
  'MySQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access', color:'#e74c3c' },
  'MSSQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',     tactic:'Credential Access', color:'#e74c3c' },
  'SIP Scanning':            { id:'T1046',     name:'Network Service Discovery',           tactic:'Discovery',         color:'#27ae60' },
  'Telnet Attack':           { id:'T1021.005', name:'Remote Services: VNC',               tactic:'Lateral Movement',  color:'#2980b9' },
  'Memcached Abuse':         { id:'T1498.002', name:'Reflection Amplification',            tactic:'Impact',            color:'#d35400' },
  'Elasticsearch Probe':     { id:'T1190',     name:'Exploit Public-Facing Application',   tactic:'Initial Access',    color:'#c0392b' },
  'PPTP VPN Probe':          { id:'T1046',     name:'Network Service Discovery',           tactic:'Discovery',         color:'#27ae60' },
};
const MITRE_FALLBACK = [
  [/brute/i,                      MITRE_MAP['SSH Brute Force']],
  [/exploit/i,                    MITRE_MAP['HTTP Exploit']],
  [/malware|download/i,           MITRE_MAP['Malware Download']],
  [/command|shell|exec/i,         MITRE_MAP['Command Execution']],
  [/login|valid|credential/i,     MITRE_MAP['SSH Login']],
  [/dos|flood|amplif|abuse/i,     { id:'T1498', name:'Network Denial of Service', tactic:'Impact', color:'#d35400' }],
  [/scan|probe|discovery|recon/i, MITRE_MAP['SIP Scanning']],
];
function mitreInfo(t) {
  if (!t) return null;
  if (MITRE_MAP[t]) return MITRE_MAP[t];
  for (const [re, info] of MITRE_FALLBACK) { if (re.test(t)) return info; }
  return null;
}
function mitreBadge(t) {
  const m = mitreInfo(t);
  if (!m) return '';
  const r = parseInt(m.color.slice(1,3),16), g = parseInt(m.color.slice(3,5),16), b = parseInt(m.color.slice(5,7),16);
  return `<span class="mitre-badge" title="${m.id} · ${m.name} — Tactic: ${m.tactic}" style="background:rgba(${r},${g},${b},.14);color:${m.color};border:1px solid rgba(${r},${g},${b},.4)">${m.id}</span>`;
}

// ── Map ──
let pubMap = null;
function initMap() {
  if (!window.L) {
    document.getElementById('public-map').innerHTML = '<div style="height:100%;display:flex;align-items:center;justify-content:center;color:#8b949e">Map library unavailable</div>';
    return;
  }
  pubMap = L.map('public-map', { zoomControl: true }).setView([20, 0], 2);
  // OpenStreetMap's tile policy needs a Referer and visible attribution. The page
  // itself sends no Referer (nginx), so only tile requests send the origin.
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 8,
    referrerPolicy: 'strict-origin-when-cross-origin',
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
  }).addTo(pubMap);
  // Darken tiles via CSS (same as main dashboard)
  document.getElementById('public-map').style.filter = 'invert(1) hue-rotate(180deg) brightness(0.85) saturate(0.9)';
}

function loadMap() {
  apiFetch('/api/public/map').then(d => {
    if (!pubMap) return;
    // Clear existing layers except tile
    pubMap.eachLayer(l => { if (l instanceof L.CircleMarker || l instanceof L.Marker) pubMap.removeLayer(l); });
    d.markers.forEach(m => {
      const r = Math.min(6 + Math.sqrt(m.count) * 2, 28);
      L.circleMarker([m.lat, m.lng], {
        radius: r,
        fillColor: '#00c8ff', fillOpacity: 0.55,
        color: '#00c8ff', weight: 1, opacity: 0.9,
      })
        .bindPopup(`<b>${esc(m.country || 'Unknown')}</b><br>${HD.num(m.count)} session${m.count !== 1 ? 's' : ''}`)
        .addTo(pubMap);
    });
  }).catch(() => {});
}

// ── Timeline chart ──
let timelineChart = null;
function initTimelineChart() {
  const ctx = document.getElementById('timelineChart').getContext('2d');
  timelineChart = new Chart(ctx, {
    type: 'line',
    data: { labels: [], datasets: [{ label: 'Attacks', data: [], borderColor: CYAN, backgroundColor: CYAN_FILL, borderWidth: 2, pointRadius: 3, fill: true, tension: 0.3 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      legend: { display: false },
      scales: {
        xAxes: [{ gridLines: { color: 'rgba(255,255,255,0.05)' }, ticks: { maxTicksLimit: 8 } }],
        yAxes: [{ gridLines: { color: 'rgba(255,255,255,0.05)' }, ticks: { beginAtZero: true, precision: 0 } }],
      },
      tooltips: { mode: 'index', intersect: false },
    },
  });
}

function loadTimeline(range) {
  apiFetch('/api/public/timeline?range=' + range).then(d => {
    if (!timelineChart) return;
    timelineChart.data.labels = d.labels;
    timelineChart.data.datasets[0].data = d.data;
    timelineChart.update();
  }).catch(() => {});
}

// ── Attack types chart ──
let typesChart = null;
function initTypesChart() {
  const ctx = document.getElementById('typesChart').getContext('2d');
  typesChart = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: [],
      datasets: [{
        data: [],
        backgroundColor: ['#00c8ff','#ff3d57','#ffc107','#28a745','#6f42c1'],
        borderColor: '#0b1120', borderWidth: 2,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      legend: { position: 'bottom', labels: { boxWidth: 12, padding: 12 } },
      cutoutPercentage: 60,
    },
  });
}

function loadAttackTypes() {
  apiFetch('/api/public/attack-types').then(d => {
    if (!typesChart) return;
    typesChart.data.labels = d.labels;
    typesChart.data.datasets[0].data = d.data;
    typesChart.update();
  }).catch(() => {});
}

// ── Hourly chart ──
let hourlyChart = null;
function initHourlyChart() {
  const ctx = document.getElementById('hourlyChart').getContext('2d');
  hourlyChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: Array.from({ length: 24 }, (_, i) => i.toString().padStart(2, '0') + 'h'),
      datasets: [{ label: 'Events', data: Array(24).fill(0), backgroundColor: 'rgba(0,200,255,0.5)', borderColor: CYAN, borderWidth: 1 }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      legend: { display: false },
      scales: {
        xAxes: [{ gridLines: { display: false }, ticks: { maxTicksLimit: 8 } }],
        yAxes: [{ gridLines: { color: 'rgba(255,255,255,0.05)' }, ticks: { beginAtZero: true, precision: 0 } }],
      },
    },
  });
}

function loadHourly() {
  apiFetch('/api/public/hourly').then(d => {
    if (!hourlyChart) return;
    hourlyChart.data.datasets[0].data = d.data;
    hourlyChart.update();
  }).catch(() => {});
}

// ── Stats ──
function loadStats() {
  apiFetch('/api/public/stats').then(d => {
    countUp(document.getElementById('pubTotalAttacks'),  d.total_attacks_24h);
    countUp(document.getElementById('pubUniqueSources'), d.unique_sources_24h);
    countUp(document.getElementById('pubHighSev'),       d.high_severity_24h);
    countUp(document.getElementById('pubTotalSessions'), d.total_sessions);
    countUp(document.getElementById('pubCountries'),     d.countries_seen);
    countUp(document.getElementById('pubAnomalies'),     d.ml_anomalies);
    // Hero headline figures
    countUp(document.getElementById('heroTotal'),     d.total_attacks_24h);
    countUp(document.getElementById('heroSources'),   d.unique_sources_24h);
    countUp(document.getElementById('heroCountries'), d.countries_seen);
    countUp(document.getElementById('heroAnomalies'), d.ml_anomalies);
  }).catch(() => {});
}

// ── Activity feed ──
function countryFlag(code) {
  if (!/^[a-z]{2}$/i.test(code || '')) return '';
  return code.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0))) + ' ';
}

function timeAgo(iso) {
  const diff = Math.floor((Date.now() - new Date(iso)) / 1000);
  if (diff < 60) return diff + 's ago';
  if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
  return Math.floor(diff / 3600) + 'h ago';
}

function attackIcon(type) {
  const t = (type || '').toLowerCase();
  if (t.includes('brute') || t.includes('login')) return 'fa-key';
  if (t.includes('command') || t.includes('exec'))  return 'fa-terminal';
  if (t.includes('download') || t.includes('file')) return 'fa-file-download';
  if (t.includes('scan') || t.includes('connect'))  return 'fa-plug';
  return 'fa-shield-alt';
}

function loadActivity() {
  apiFetch('/api/public/recent-activity').then(d => {
    const list = document.getElementById('activityList');
    if (!d.items || d.items.length === 0) {
      list.innerHTML = '<li class="activity-item" style="justify-content:center;color:#8b949e">No recent activity</li>';
      return;
    }
    list.innerHTML = d.items.map(ev => {
      const sev   = HD.oneOf(ev.severity, HD.SEVERITIES, 'low');
      const flag  = countryFlag(ev.country_code);
      const icon  = attackIcon(ev.attack_type);
      const port  = ev.dst_port ? ` &rarr; port ${HD.num(ev.dst_port)}` : '';
      return `
        <li class="activity-item">
          <div class="activity-icon ${sev}"><i class="fas ${icon}"></i></div>
          <div class="activity-meta">
            <div class="activity-type">${esc(ev.attack_type || 'Unknown')}<span class="badge-${sev} ml-2">${sev}</span>${mitreBadge(ev.attack_type)}</div>
            <div class="activity-detail">${flag}${esc(ev.country || 'Unknown')}${port}</div>
          </div>
          <div class="activity-time">${ev.timestamp ? esc(timeAgo(ev.timestamp)) : ''}</div>
        </li>`;
    }).join('');
  }).catch(() => {});
}

// ── Top countries leaderboard (aggregated from anonymised map data) ──
function loadTopCountries() {
  apiFetch('/api/public/map').then(d => {
    const agg = {};
    (d.markers || []).forEach(m => {
      const key = m.country || 'Unknown';
      if (!agg[key]) agg[key] = { country: key, code: m.country_code || '', count: 0 };
      agg[key].count += m.count || 0;
    });
    const list = Object.values(agg).sort((a, b) => b.count - a.count).slice(0, 8);
    const el = document.getElementById('leaderboard');
    if (!el) return;
    if (!list.length) {
      el.innerHTML = '<li class="lb-row" style="justify-content:center;color:#8b949e">No data yet</li>';
      return;
    }
    const max = list[0].count || 1;
    el.innerHTML = list.map((c, i) => {
      const flag = countryFlag(c.code) || '\u{1F3F3}\u{FE0F}';
      return `
      <li class="lb-row">
        <span class="lb-rank">${i + 1}</span>
        <span class="lb-flag">${flag}</span>
        <span class="lb-name">${esc(c.country)}</span>
        <span class="lb-bar"><span class="lb-fill" style="width:${Math.round(HD.num(c.count) / max * 100)}%"></span></span>
        <span class="lb-count">${HD.num(c.count).toLocaleString()}</span>
      </li>`;
    }).join('');
  }).catch(() => {});
}

// ── 3D Attack Globe ──
const G_LAT = 6.1, G_LNG = 100.4;  // where the arcs land (display only)
let gGlobe = null, gArcs = [], gRings = [], gArcCount = 0, gAutoRotate = true, gMarkers = [];
const G_HOME = [{ lat: G_LAT, lng: G_LNG, size: 0.6, color: '#00ff88', label: '\u{1F3E0} Honeypot sensor' }];
const G_COL = {
  high:   ['rgba(255,68,68,0.95)', 'rgba(255,180,180,0.45)'],
  medium: ['rgba(255,153,0,0.95)', 'rgba(255,210,120,0.45)'],
  low:    ['rgba(0,200,255,0.95)', 'rgba(140,220,255,0.45)'],
};
const G_ALT = { high: 0.45, medium: 0.35, low: 0.25 };
const G_DOT = { high: '#ff4444', medium: '#ff9900', low: '#00ccff' };

function initGlobe() {
  if (!window.Globe) return;
  const el = document.getElementById('public-globe');
  if (!el) return;
  gGlobe = Globe({ animateIn: true })(el)
    .globeImageUrl('vendor/globe/img/earth-night.jpg')
    .bumpImageUrl('vendor/globe/img/earth-topology.png')
    .backgroundImageUrl('vendor/globe/img/night-sky.png')
    .atmosphereColor('#00c8ff').atmosphereAltitude(0.2)
    .pointsData(G_HOME).pointColor('color').pointAltitude(0.01).pointRadius('size').pointLabel('label')
    .arcsData([]).arcColor('color').arcAltitude(d => d.alt || 0.35).arcStroke(0.7)
    .arcDashLength(0.38).arcDashGap(1.6).arcDashAnimateTime(1800).arcLabel(d => d.tip || '')
    .ringsData([]).ringColor(d => d.color).ringMaxRadius(4).ringPropagationSpeed(2.2).ringRepeatPeriod(800);
  gGlobe.controls().autoRotate = true;
  gGlobe.controls().autoRotateSpeed = 0.45;
  gGlobe.controls().enableDamping = true;
  gGlobe.pointOfView({ lat: 20, lng: 60, altitude: 2.6 }, 0);
  const resize = () => { gGlobe.width(el.offsetWidth); gGlobe.height(el.offsetHeight); };
  window.addEventListener('resize', resize); resize();
  setInterval(pulseHome, 2500); pulseHome();
}

function pulseHome() {
  if (!gGlobe) return;
  const r = { lat: G_LAT, lng: G_LNG, color: t => `rgba(0,255,136,${Math.max(0, 1 - t * 1.6)})` };
  gRings = [...gRings, r]; gGlobe.ringsData(gRings);
  setTimeout(() => { gRings = gRings.filter(x => x !== r); gGlobe.ringsData(gRings); }, 1800);
}

function fireArc(lat, lng, sev, label) {
  if (!gGlobe) return;
  sev = G_COL[sev] ? sev : 'low';
  gArcCount++; const ac = document.getElementById('gArcs'); if (ac) ac.textContent = gArcCount.toLocaleString();
  const arc = { startLat: lat, startLng: lng, endLat: G_LAT, endLng: G_LNG, color: G_COL[sev], alt: G_ALT[sev], tip: label || '' };
  const ring = { lat, lng, color: t => { const b = sev === 'high' ? '255,68,68' : sev === 'medium' ? '255,153,0' : '0,200,255'; return `rgba(${b},${Math.max(0, 1 - t * 1.8)})`; } };
  gRings = [...gRings, ring]; gGlobe.ringsData(gRings);
  setTimeout(() => { gRings = gRings.filter(x => x !== ring); gGlobe.ringsData(gRings); }, 1800);
  gArcs = [...gArcs, arc]; gGlobe.arcsData(gArcs);
  setTimeout(() => { gArcs = gArcs.filter(a => a !== arc); gGlobe.arcsData(gArcs); }, 3500);
  const feed = document.getElementById('gFeed');
  if (feed) {
    const d = document.createElement('div'); d.className = 'gf';
    d.innerHTML = `<span class="gfd" style="background:${G_DOT[sev]}"></span>${esc(label || 'Attack')}`;
    feed.insertBefore(d, feed.firstChild);
    while (feed.children.length > 7) feed.removeChild(feed.lastChild);
  }
}

function loadGlobe() {
  apiFetch('/api/public/map').then(d => {
    if (!gGlobe || !d.markers) return;
    gMarkers = d.markers.filter(m => m.lat != null && m.lng != null);
    const pts = gMarkers.map(m => ({
      lat: m.lat, lng: m.lng,
      size: Math.max(0.16, Math.min(0.6, Math.sqrt(m.count) * 0.08)),
      color: '#ff4444',
      label: `\u{1F534} ${esc(m.country || '?')} · ${HD.num(m.count).toLocaleString()} attacks`,  // globe.gl renders labels as HTML
    }));
    gGlobe.pointsData([...G_HOME, ...pts]);
    // opening burst of arcs
    const sevs = ['high', 'high', 'medium', 'medium', 'low', 'low', 'low', 'low'];
    gMarkers.slice(0, 8).forEach((m, i) => setTimeout(() => fireArc(m.lat, m.lng, sevs[i] || 'low', `${m.country || '?'} → Honeypot`), i * 420));
  }).catch(() => {});
}

// Timer-driven "live" arcs from weighted-random markers (busier countries fire more)
function liveArcTick() {
  if (!gMarkers.length || !gGlobe) return;
  const total = gMarkers.reduce((s, m) => s + (m.count || 1), 0);
  let r = Math.random() * total, m = gMarkers[0];
  for (const mk of gMarkers) { r -= (mk.count || 1); if (r <= 0) { m = mk; break; } }
  const sev = m.count > 500 ? 'high' : m.count > 100 ? 'medium' : 'low';
  fireArc(m.lat, m.lng, sev, `${m.country || '?'} → Honeypot`);
}

function pubToggleRotate() {
  gAutoRotate = !gAutoRotate; gGlobe.controls().autoRotate = gAutoRotate;
  const b = document.getElementById('gBtnRotate');
  b.classList.toggle('active', gAutoRotate);
  b.innerHTML = `<i class="fas fa-sync-alt mr-1"></i>${gAutoRotate ? 'Auto-rotate' : 'Paused'}`;
}
function pubResetView() { if (gGlobe) gGlobe.pointOfView({ lat: 20, lng: 60, altitude: 2.6 }, 1000); }

// ── Cyber Awareness: rotating facts ──
const CYBER_FACTS = [
  'Over <b>80%</b> of hacking breaches involve weak or stolen passwords.',
  'The most common password attackers try is still <b>&ldquo;123456&rdquo;</b>.',
  'A honeypot has <b>no real users</b> &mdash; so every single connection to it is an attacker.',
  'Automated bots scan the <b>entire internet</b> for exposed servers in under an hour.',
  'Multi-factor authentication blocks over <b>99%</b> of automated account-takeover attacks.',
  'Brute-force tools try <b>thousands of passwords per second</b> &mdash; short passwords fall in seconds.',
  'Most attacks shown here are <b>automated bots</b>, not humans &mdash; they never sleep.',
  'Reusing one password means <b>one leak</b> can unlock all of your accounts.',
];
let factIdx = 0;
function renderFact() {
  const t = document.getElementById('factText'), dots = document.getElementById('factDots');
  if (!t) return;
  t.style.opacity = 0;
  setTimeout(() => { t.innerHTML = CYBER_FACTS[factIdx]; t.style.opacity = 1; }, 250);
  dots.innerHTML = CYBER_FACTS.map((_, i) => `<span class="fact-dot${i === factIdx ? ' on' : ''}"></span>`).join('');
}
function rotateFact() { factIdx = (factIdx + 1) % CYBER_FACTS.length; renderFact(); }

// ── Cyber Awareness: password micro-quiz ──
const PW_QUIZ = [
  { pw: '123456', strong: false, why: 'One of the most-guessed passwords in the world &mdash; cracked instantly.' },
  { pw: 'correct-horse-battery-staple', strong: true, why: 'A long passphrase: hard to brute-force, easy to remember.' },
  { pw: 'admin', strong: false, why: 'A default credential attackers always try first.' },
  { pw: '7$kP!2vQxZ9m', strong: true, why: 'Long, random, and mixes character types &mdash; very hard to crack.' },
  { pw: 'qwerty', strong: false, why: 'Keyboard patterns are in every cracking dictionary.' },
  { pw: 'My2Cats!Run@6am', strong: true, why: 'Long, and mixes words, numbers and symbols unpredictably.' },
  { pw: 'password1', strong: false, why: 'Adding a &ldquo;1&rdquo; to a common word fools no attacker.' },
  { pw: 'letmein', strong: false, why: 'A classic dictionary password &mdash; instantly guessed.' },
];
let quizScore = 0, quizDone = 0, quizOrder = [], quizPos = 0;
function quizShuffle() { quizOrder = PW_QUIZ.map((_, i) => i).sort(() => Math.random() - 0.5); quizPos = 0; }
function quizRender() {
  const item = PW_QUIZ[quizOrder[quizPos]];
  document.getElementById('quizPw').textContent = item.pw;
  document.getElementById('quizResult').innerHTML = '';
  document.getElementById('quizBtns').style.display = 'flex';
  document.getElementById('quizNext').style.display = 'none';
}
function quizAnswer(saidStrong) {
  const item = PW_QUIZ[quizOrder[quizPos]];
  const correct = saidStrong === item.strong;
  quizDone++; if (correct) quizScore++;
  document.getElementById('quizScore').textContent = `Score: ${quizScore} / ${quizDone}`;
  document.getElementById('quizResult').innerHTML =
    `<span class="${correct ? 'ok' : 'no'}">${correct ? 'Correct!' : 'Not quite.'}</span> ` +
    `This password is <b>${item.strong ? 'strong' : 'weak'}</b>. ${item.why}`;
  document.getElementById('quizBtns').style.display = 'none';
  document.getElementById('quizNext').style.display = '';
}
function quizNext() {
  quizPos++;
  if (quizPos >= quizOrder.length) quizShuffle();
  quizRender();
}

// ── Range buttons ──
document.getElementById('rangeGroup').addEventListener('click', e => {
  const btn = e.target.closest('.range-btn');
  if (!btn) return;
  document.querySelectorAll('.range-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  loadTimeline(btn.dataset.range);
});

// ── Init ──
initMap();
if (window.Chart) {
  initTimelineChart();
  initTypesChart();
  initHourlyChart();
}

initGlobe();

loadStats();
loadTimeline('7d');
loadAttackTypes();
loadMap();
loadGlobe();
loadHourly();
loadActivity();
loadTopCountries();

// Cyber awareness widgets
renderFact();
setInterval(rotateFact, 6000);
quizShuffle();
quizRender();

// Refresh every 60 s
setInterval(() => {
  loadStats();
  loadAttackTypes();
  loadHourly();
  loadActivity();
  loadTopCountries();
}, 60000);

// "Live" attack arcs on the globe
setInterval(liveArcTick, 1800);

// Map + globe markers refresh every 5 min
setInterval(loadMap, 300000);
setInterval(loadGlobe, 300000);

HD.actions.on('click', {
  'globe-rotate': pubToggleRotate,
  'globe-reset': pubResetView,
  'quiz-weak': () => quizAnswer(false),
  'quiz-strong': () => quizAnswer(true),
  'quiz-next': quizNext,
});
})();
