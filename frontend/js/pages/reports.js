(function () {
'use strict';
if (!HD.auth.require()) return;
const { esc } = HD;
const apiFetch = (path) => HD.api(path);

// Chart.js 4 (vendored). Dark-theme defaults shared by every chart on the page.
Chart.defaults.color = '#8b949e';
Chart.defaults.font.family = "'Source Sans Pro', sans-serif";
const GRID = { color: 'rgba(255,255,255,0.05)' };

let days = 7;
let _reportSensor = '';
let timelineChart, severityChart, typesChart, countriesChart;

// ── Chart inits ──────────────────────────────────────────────────────────

function initCharts() {
  // Timeline
  timelineChart = new Chart(document.getElementById('timelineChart'), {
    type: 'bar',
    data: { labels: [], datasets: [{ label: 'Events', data: [], backgroundColor: 'rgba(0,200,255,0.6)', borderColor: '#00c8ff', borderWidth: 1 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: GRID },
        y: { grid: GRID, beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  });

  // Severity stacked
  severityChart = new Chart(document.getElementById('severityChart'), {
    type: 'bar',
    data: {
      labels: [],
      datasets: [
        { label: 'High',   data: [], backgroundColor: 'rgba(220,53,69,0.75)' },
        { label: 'Medium', data: [], backgroundColor: 'rgba(255,193,7,0.75)' },
        { label: 'Low',    data: [], backgroundColor: 'rgba(23,162,184,0.75)' },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { position: 'bottom' } },
      scales: {
        x: { stacked: true, grid: GRID },
        y: { stacked: true, grid: GRID, beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  });

  // Types doughnut
  typesChart = new Chart(document.getElementById('typesChart'), {
    type: 'doughnut',
    data: { labels: [], datasets: [{ data: [], backgroundColor: ['#00c8ff','#ff3d57','#ffc107','#28a745','#6f42c1','#fd7e14','#17a2b8','#e83e8c'], borderColor: '#0b1120', borderWidth: 2 }] },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '60%',
      plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 8, font: { size: 11 } } } },
    },
  });

  // Countries horizontal bar
  countriesChart = new Chart(document.getElementById('countriesChart'), {
    type: 'bar',
    data: { labels: [], datasets: [{ label: 'Events', data: [], backgroundColor: 'rgba(40,167,69,0.7)', borderColor: '#28a745', borderWidth: 1 }] },
    options: {
      indexAxis: 'y',
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: GRID, beginAtZero: true, ticks: { precision: 0 } },
        y: { grid: { display: false }, ticks: { autoSkip: false } },
      },
    },
  });
}

// ── Load functions ───────────────────────────────────────────────────────

function rParams(extra) {
  const s = _reportSensor ? '&sensor=' + encodeURIComponent(_reportSensor) : '';
  return '?days=' + days + s + (extra || '');
}

async function loadKPIs() {
  const d = await apiFetch('/api/reports/summary' + rParams());
  document.getElementById('kpiEvents').textContent     = (d.total_events   || 0).toLocaleString();
  document.getElementById('kpiSessions').textContent   = (d.total_sessions  || 0).toLocaleString();
  document.getElementById('kpiIPs').textContent        = (d.unique_ips      || 0).toLocaleString();
  document.getElementById('kpiHigh').textContent       = (d.high_severity   || 0).toLocaleString();
  document.getElementById('kpiCountries').textContent  = (d.countries_seen  || 0).toLocaleString();
  document.getElementById('kpiLogins').textContent     = (d.login_successes || 0).toLocaleString();
  document.getElementById('kpiMalware').textContent    = (d.malware_downloads || 0).toLocaleString();
  document.getElementById('kpiAnomalies').textContent  = (d.ml_anomalies    || 0).toLocaleString();
  document.getElementById('reportGenTime').textContent = 'Generated: ' + new Date(d.generated_at).toLocaleString();
  const sensorLabel = _reportSensor ? ` · ${_reportSensor}` : '';
  document.getElementById('reportSubtitle').textContent = 'Last ' + days + ' days' + sensorLabel + ' — Generated ' + new Date(d.generated_at).toLocaleString();
}

async function loadTimeline() {
  const d = await apiFetch('/api/reports/timeline' + rParams());
  timelineChart.data.labels = d.labels;
  timelineChart.data.datasets[0].data = d.data;
  timelineChart.update();
}

async function loadSeverityTrend() {
  const d = await apiFetch('/api/reports/severity-trend' + rParams());
  severityChart.data.labels = d.labels;
  severityChart.data.datasets[0].data = d.high;
  severityChart.data.datasets[1].data = d.medium;
  severityChart.data.datasets[2].data = d.low;
  severityChart.update();
}

async function loadTypes() {
  const d = await apiFetch('/api/reports/attack-types' + rParams());
  typesChart.data.labels = d.labels;
  typesChart.data.datasets[0].data = d.data;
  typesChart.update();
  const tbody = document.getElementById('typesTableBody');
  if (!d.labels.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">No data for this period.</td></tr>';
    return;
  }
  tbody.innerHTML = d.labels.map((lbl, i) => {
    const pct = d.percentages[i];
    const bar = `<div class="progress" style="height:14px"><div class="progress-bar bg-info" style="width:${HD.num(pct)}%"></div></div>`;
    return `<tr><td>${esc(lbl)}</td><td>${HD.num(d.data[i]).toLocaleString()}</td><td>${HD.num(pct)}%</td><td>${bar}</td></tr>`;
  }).join('');
}

async function loadCountries() {
  const d = await apiFetch('/api/reports/top-countries' + rParams());
  countriesChart.data.labels = d.labels;
  countriesChart.data.datasets[0].data = d.data;
  countriesChart.update();
}

async function loadAttackers() {
  const d = await apiFetch('/api/reports/top-attackers' + rParams());
  const tbody = document.getElementById('attackersTableBody');
  if (!d.attackers.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="text-center text-muted">No data for this filter.</td></tr>';
    return;
  }
  tbody.innerHTML = d.attackers.map(a => {
    const flag = /^[a-z]{2}$/i.test(a.country_code || '')
      ? a.country_code.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0))) + ' '
      : '';
    return `<tr>
      <td class="text-center"><strong>${HD.num(a.rank)}</strong></td>
      <td><code>${esc(a.ip)}</code></td>
      <td>${flag}${esc(a.country)}</td>
      <td>${HD.num(a.count).toLocaleString()}</td>
      <td>${HD.sevBadge(a.severity)}</td>
    </tr>`;
  }).join('');
}

async function loadAll() {
  try { await loadKPIs();           } catch(e) { console.warn('KPIs', e); }
  try { await loadTimeline();       } catch(e) { console.warn('Timeline', e); }
  try { await loadSeverityTrend();  } catch(e) { console.warn('Severity', e); }
  try { await loadTypes();          } catch(e) { console.warn('Types', e); }
  try { await loadCountries();      } catch(e) { console.warn('Countries', e); }
  try { await loadAttackers();      } catch(e) { console.warn('Attackers', e); }
}

// ── CSV export ───────────────────────────────────────────────────────────

// The export contains captured credentials and commands: analysts and admins only.
document.getElementById('exportCsvBtn').addEventListener('click', async function () {
  try {
    await HD.download('/api/reports/export/csv' + rParams(), 'honeydash_report_' + days + 'd.csv');
  } catch (e) {
    HD.toast('Export failed: ' + e.message, 'error');
  }
});

// ── Days selector ────────────────────────────────────────────────────────

document.getElementById('daysGroup').addEventListener('click', function (e) {
  const btn = e.target.closest('[data-days]');
  if (!btn) return;
  document.querySelectorAll('#daysGroup button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  days = parseInt(btn.dataset.days);
  loadAll();
});

// ── Before print — show header ────────────────────────────────────────────

window.addEventListener('beforeprint', function () {
  document.getElementById('reportHeader').style.display = 'block';
});
window.addEventListener('afterprint', function () {
  document.getElementById('reportHeader').style.display = 'none';
});

// ── Init ─────────────────────────────────────────────────────────────────

initCharts();
loadAll();

function setReportSensor(s) {
  _reportSensor = s;
  document.querySelectorAll('.sensor-btn').forEach(b => b.classList.remove('active','active-cowrie','active-dionaea','active-remote'));
  const btn = s === 'cowrie-01' ? 'rSensorCowrie' : s === 'dionaea-01' ? 'rSensorDionaea' : s === 'remote' ? 'rSensorRemote' : 'rSensorAll';
  const cls  = s === 'cowrie-01' ? 'active-cowrie' : s === 'dionaea-01' ? 'active-dionaea' : s === 'remote' ? 'active-remote' : 'active';
  document.getElementById(btn).classList.add(cls);
  loadAll();
}

HD.actions.on('click', {
  'report-sensor': (el) => setReportSensor(el.dataset.sensor || ''),
  print: () => window.print(),
});
})();
