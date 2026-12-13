(function () {
'use strict';
if (!HD.auth.require()) return;
const { esc } = HD;
const isAnalyst = HD.auth.has('analyst');

// ── Density toggle ───────────────────────────────────────────────
function setDensity(mode) {
    localStorage.setItem('hd_density', mode);
    const wrap = document.getElementById('sessionsTableWrap');
    if (wrap) {
        wrap.classList.toggle('hd-density-compact',     mode === 'compact');
        wrap.classList.toggle('hd-density-comfortable', mode === 'comfortable');
    }
    document.querySelectorAll('.hd-density-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.density === mode);
    });
}

const apiFetch = (path) => HD.api(path);
const sevBadge = HD.sevBadge;

const PROTO_COLOR = {
    SSH:'#17a2b8',TELNET:'#6c757d',HTTP:'#fd7e14',HTTPS:'#e83e8c',
    SMB:'#dc3545',FTP:'#6f42c1',MYSQL:'#28a745',MSSQL:'#007bff',SIP:'#20c997'
};
function protoBadge(p) {
    const lbl = String(p || 'ssh').toUpperCase();
    const bg  = PROTO_COLOR[lbl] || '#495057';
    return `<span style="background:${bg};color:#fff;padding:1px 6px;border-radius:3px;font-size:10px;font-weight:700">${esc(lbl)}</span>`;
}
function mlBadge(isAnomaly, score) {
    if (!isAnomaly) return '';
    const tip = score != null ? ` title="Anomaly score: ${HD.num(score).toFixed(3)}"` : '';
    return ` <span${tip} style="background:rgba(124,58,237,0.18);color:#a78bfa;border:1px solid rgba(124,58,237,0.4);padding:1px 5px;border-radius:3px;font-size:10px;font-weight:700;cursor:help">ML</span>`;
}

const MITRE_MAP = {
    'SSH Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',   tactic:'Credential Access', color:'#e74c3c' },
    'SSH Login':               { id:'T1078',     name:'Valid Accounts',                    tactic:'Initial Access',    color:'#c0392b' },
    'Command Execution':       { id:'T1059',     name:'Command & Scripting Interpreter',   tactic:'Execution',         color:'#e67e22' },
    'Malware Download':        { id:'T1105',     name:'Ingress Tool Transfer',             tactic:'Command & Control', color:'#8e44ad' },
    'SSH Connect':             { id:'T1021.004', name:'Remote Services: SSH',              tactic:'Lateral Movement',  color:'#2980b9' },
    'HTTP Exploit':            { id:'T1190',     name:'Exploit Public-Facing Application', tactic:'Initial Access',    color:'#c0392b' },
    'HTTPS Exploit':           { id:'T1190',     name:'Exploit Public-Facing Application', tactic:'Initial Access',    color:'#c0392b' },
    'SMB/EternalBlue Exploit': { id:'T1210',     name:'Exploitation of Remote Services',   tactic:'Lateral Movement',  color:'#e74c3c' },
    'FTP Brute Force':         { id:'T1110.001', name:'Brute Force: Password Guessing',   tactic:'Credential Access', color:'#e74c3c' },
    'MySQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',   tactic:'Credential Access', color:'#e74c3c' },
    'MSSQL Brute Force':       { id:'T1110.001', name:'Brute Force: Password Guessing',   tactic:'Credential Access', color:'#e74c3c' },
    'SIP Scanning':            { id:'T1046',     name:'Network Service Discovery',         tactic:'Discovery',         color:'#27ae60' },
    'Telnet Attack':           { id:'T1110',     name:'Brute Force',                         tactic:'Credential Access',  color:'#e74c3c' },
    'Memcached Abuse':         { id:'T1498.002', name:'Reflection Amplification',         tactic:'Impact',            color:'#d35400' },
    'Elasticsearch Probe':     { id:'T1190',     name:'Exploit Public-Facing Application', tactic:'Initial Access',   color:'#c0392b' },
    'PPTP VPN Probe':          { id:'T1046',     name:'Network Service Discovery',         tactic:'Discovery',         color:'#27ae60' },
    // Internal decoys (OpenCanary)
    'LLMNR Poisoning':         { id:'T1557.001', name:'LLMNR/NBT-NS Poisoning',            tactic:'Credential Access', color:'#e74c3c' },
    'SMB File Access':         { id:'T1039',     name:'Data from Network Shared Drive',    tactic:'Collection',        color:'#8e44ad' },
    'Git Repository Access':   { id:'T1213.003', name:'Data from Code Repositories',       tactic:'Collection',        color:'#8e44ad' },
    'Redis Command':           { id:'T1059',     name:'Command & Scripting Interpreter',   tactic:'Execution',         color:'#e67e22' },
};
// Keyword fallback so unmapped types (generic probes + the remote/friend
// honeypot's custom attack_type strings) still resolve to a technique.
const MITRE_FALLBACK = [
    [/brute/i,                      { id:'T1110.001', name:'Brute Force: Password Guessing',    tactic:'Credential Access', color:'#e74c3c' }],
    [/exploit/i,                    { id:'T1190',     name:'Exploit Public-Facing Application', tactic:'Initial Access',    color:'#c0392b' }],
    [/malware|download/i,           { id:'T1105',     name:'Ingress Tool Transfer',            tactic:'Command & Control', color:'#8e44ad' }],
    [/command|shell|exec/i,         { id:'T1059',     name:'Command & Scripting Interpreter',  tactic:'Execution',         color:'#e67e22' }],
    [/login|valid|credential/i,     { id:'T1078',     name:'Valid Accounts',                   tactic:'Initial Access',    color:'#c0392b' }],
    [/dos|flood|amplif|abuse/i,     { id:'T1498',     name:'Network Denial of Service',        tactic:'Impact',            color:'#d35400' }],
    [/scan|probe|discovery|recon/i, { id:'T1046',     name:'Network Service Discovery',        tactic:'Discovery',         color:'#27ae60' }],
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
    const r = parseInt(m.color.slice(1,3),16), g = parseInt(m.color.slice(3,5),16), b = parseInt(m.color.slice(5,7),16);
    return ` <span title="${m.id} · ${m.name}&#10;Tactic: ${m.tactic}"
        style="background:rgba(${r},${g},${b},0.15);color:${m.color};
        border:1px solid rgba(${r},${g},${b},0.4);border-radius:3px;
        padding:1px 5px;font-size:9px;font-weight:700;font-family:monospace;
        cursor:help;white-space:nowrap">${m.id}</span>`;
}

// Country code → flag emoji
function countryFlag(code) {
    if (!/^[a-z]{2}$/i.test(code || '')) return '';
    const flag = code.toUpperCase().replace(/./g, c =>
        String.fromCodePoint(127397 + c.charCodeAt(0)));
    return flag + ' ';
}

const SENSOR_CLASS = (name, zone) => {
    if (zone === 'internal') return 'sensor-decoy';
    const key = String(name || '').toLowerCase();
    return key.includes('cowrie') ? 'sensor-cowrie' : key.includes('dionaea') ? 'sensor-dionaea'
         : key ? 'sensor-remote' : 'sensor-unknown';
};
const DECOY_ICON = (zone) => zone === 'internal' ? '<i class="fas fa-shield-alt mr-1" title="Internal decoy"></i>' : '';

function buildRow(s) {
    const ts = s.start_time ? new Date(s.start_time).toLocaleString() : '-';
    const country = countryFlag(s.country_code) + esc(s.country || '-');
    const sid = String(s.session_id || '');
    const profile = isAnalyst
        ? `<button class="btn btn-xs btn-secondary" data-action="attacker-profile" data-ip="${esc(s.src_ip)}" title="Attacker profile"><i class="fas fa-user-secret"></i></button>`
        : '';
    return `<tr data-session="${esc(sid)}" data-ip="${esc(s.src_ip || '')}">
        <td><code style="font-size:10px" title="${esc(sid)}">${esc(sid.substring(0, 12))}…</code></td>
        <td class="col-nowrap" style="font-size:11px" data-order="${esc(s.start_time || '')}">${esc(ts)}</td>
        <td><code>${esc(s.src_ip)}</code></td>
        <td class="country-cell" style="font-size:11px">${country}</td>
        <td><span class="sensor-badge ${SENSOR_CLASS(s.sensor, s.zone)}">${DECOY_ICON(s.zone)}${esc(s.sensor || '-')}</span></td>
        <td>${protoBadge(s.protocol || 'ssh')}</td>
        <td style="font-size:11px">${esc(s.attack_type || '-')}${mitreBadge(s.attack_type)}</td>
        <td>${esc(s.dst_port || '-')}</td>
        <td style="font-size:11px">${esc(s.duration_display || '-')}</td>
        <td>${HD.num(s.login_attempts)}</td>
        <td>${HD.num(s.commands_run)}</td>
        <td>${HD.num(s.files_downloaded)}</td>
        <td>${sevBadge(s.severity)}${mlBadge(s.is_anomaly, s.anomaly_score)}</td>
        <td style="white-space:nowrap">
            <button class="btn btn-xs btn-info" data-action="view-session" data-id="${esc(sid)}" title="Details"><i class="fas fa-eye"></i></button>
            ${profile}
        </td>
    </tr>`;
}

var sessionsTable;

// WebSocket refreshes summaries; the table stays session-level, not event-level.
let sessionsRefreshTimer = null;

function hasActiveFilters() {
    return ['fSearch','fSeverity','fType','fProtocol','fSensor','fZone','fStart','fEnd']
        .some(id => (document.getElementById(id).value || '').trim());
}

function scheduleSessionsRefresh() {
    if (hasActiveFilters()) {
        document.getElementById('filterStatus').textContent =
            'New activity received. Reset or re-apply filters to refresh.';
        return;
    }
    clearTimeout(sessionsRefreshTimer);
    sessionsRefreshTimer = setTimeout(loadSessions, 1200);
}

function connectWebSocket() {
    HD.connectLive((msg) => {
        if (msg.type === 'new_event') scheduleSessionsRefresh();
        if (msg.type === 'enrichment_update') {
            const label = countryFlag(msg.data.country_code) + (msg.data.country || '-');
            document.querySelectorAll('tr[data-session]').forEach((row) => {
                if (row.dataset.ip === msg.data.src_ip) {
                    const cell = row.querySelector('.country-cell');
                    if (cell) cell.textContent = label;
                }
            });
        }
    });
}

$(document).ready(function () {
    sessionsTable = $("#sessionsTable").DataTable({
        responsive: true,
        lengthChange: true,
        autoWidth: false,
        order: [[1, 'desc']],
        pageLength: 25,
        processing: true,
        language: { processing: '<i class="fas fa-spinner fa-spin"></i> Loading...' }
    });

    loadSessions();
    connectWebSocket();
    $('#fSeverity,#fType,#fProtocol,#fSensor,#fZone,#fStart,#fEnd').on('change', applyFilters);
    document.getElementById('fSearch').addEventListener('keydown', (e) => { if (e.key === 'Enter') applyFilters(); });
    setDensity(localStorage.getItem('hd_density') || 'comfortable');
});

// ── Filter helpers ──────────────────────────────────────────────────────
function filterValues() {
    return {
        search:   document.getElementById('fSearch').value.trim().toLowerCase(),
        severity: document.getElementById('fSeverity').value.toLowerCase(),
        type:     document.getElementById('fType').value.toLowerCase(),
        protocol: document.getElementById('fProtocol').value.toLowerCase(),
        sensor:   document.getElementById('fSensor').value.toLowerCase(),
        zone:     document.getElementById('fZone').value,
        start:    document.getElementById('fStart').value,
        end:      document.getElementById('fEnd').value,
    };
}

function matchesWords(value, query) {
    const normalized = String(value || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ');
    return String(query || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ')
        .split(/\s+/)
        .filter(Boolean)
        .every(part => normalized.includes(part));
}

function sessionMatchesFilters(s) {
    const f = filterValues();
    if (f.severity && String(s.severity || '').toLowerCase() !== f.severity) return false;
    if (f.protocol && String(s.protocol || '').toLowerCase() !== f.protocol) return false;
    if (f.sensor && String(s.sensor || '').toLowerCase() !== f.sensor) return false;
    if (f.zone && (s.zone || 'external') !== f.zone) return false;
    if (f.type && !matchesWords(s.attack_type, f.type)) return false;
    if (f.start && (!s.start_time || new Date(s.start_time) < new Date(f.start + 'T00:00:00'))) return false;
    if (f.end && (!s.start_time || new Date(s.start_time) > new Date(f.end + 'T23:59:59'))) return false;
    if (f.search) {
        const haystack = [
            s.session_id, s.src_ip, s.country, s.city, s.sensor,
            s.protocol, s.attack_type, s.severity, s.dst_port
        ].join(' ');
        if (!matchesWords(haystack, f.search)) return false;
    }
    return true;
}

function buildFilterQS() {
    const params = new URLSearchParams({ limit: 100, offset: 0 });
    const sev      = document.getElementById('fSeverity').value;
    const type     = document.getElementById('fType').value;
    const protocol = document.getElementById('fProtocol').value;
    const sensor   = document.getElementById('fSensor').value;
    const zone     = document.getElementById('fZone').value;
    const start    = document.getElementById('fStart').value;
    const end      = document.getElementById('fEnd').value;
    const text     = document.getElementById('fSearch').value.trim();
    if (sev)      params.set('severity',    sev);
    if (type)     params.set('attack_type', type);
    if (protocol) params.set('protocol',    protocol);
    if (sensor)   params.set('sensor',      sensor);
    if (zone)     params.set('zone',        zone);
    if (start)    params.set('start',        start);
    if (end)      params.set('end',          end);
    // Analysts search IPs, credentials and commands server-side; viewers only see
    // masked data, so their search is applied to the visible columns in the browser.
    if (text && isAnalyst) params.set('q', text);
    return params.toString();
}

async function applyFilters() {
    loadSessions();
}

function resetFilters() {
    ['fSeverity','fType','fProtocol','fSensor','fZone','fStart','fEnd'].forEach(id => document.getElementById(id).value = '');
    document.getElementById('fSearch').value = '';
    document.getElementById('filterStatus').textContent = '';
    loadSessions();
}

async function loadSessions() {
    try {
        const qs = buildFilterQS();
        const d = await apiFetch('/api/sessions?' + qs);
        const items = Array.isArray(d.items) ? d.items.filter(sessionMatchesFilters) : [];
        sessionsTable.clear();
        if (items.length > 0) {
            items.forEach(s => sessionsTable.row.add($(buildRow(s))[0]));
        }
        sessionsTable.draw();
        document.getElementById('filterStatus').textContent = hasActiveFilters()
            ? `Showing ${items.length} matching sessions`
            : (d.total > 100 ? `Showing 100 of ${d.total} sessions` : '');

        // Stats from live API
        apiFetch('/api/dashboard/stats').then(stats => {
            $('#statTotalSessions').text((stats.total_sessions || 0).toLocaleString());
            $('#statCountries').text((stats.countries_24h || 0).toLocaleString());
            if (items) {
                const highRisk = items.filter(s => s.severity === 'high').length;
                $('#statHighRisk').text(highRisk);
                const withDur = items.filter(s => s.duration_secs);
                if (withDur.length) {
                    const avg = withDur.reduce((a, s) => a + s.duration_secs, 0) / withDur.length;
                    $('#statAvgDur').text((avg / 60).toFixed(1) + ' min');
                } else {
                    $('#statAvgDur').text('-');
                }
            }
        }).catch(() => {});
    } catch(e) {
        console.error('Failed to load sessions', e);
    }
}

async function viewSession(sessionId) {
    $('#sessionIdDisplay').text(sessionId);
    // Clear and show loading state
    $('#detailSessionId').text('Loading...');
    $('#detailTimestamp, #detailSourceIP, #detailCountry, #detailCity, #detailISP').text('-');
    $('#detailAttackType, #detailPort, #detailDuration, #detailEvents').text('-');
    $('#detailEnrichment').html('<tr><td colspan="2"><i class="fas fa-spinner fa-spin"></i></td></tr>');
    $('#detailTimeline').empty();
    $('#detailCommands').text('');
    $('#sessionDetailModal').modal('show');

    try {
        const d = await apiFetch('/api/sessions/' + encodeURIComponent(sessionId));
        const s = d.session;

        $('#detailSessionId').text(s.session_id);
        $('#detailTimestamp').text(s.start_time ? new Date(s.start_time).toLocaleString() : '-');
        $('#detailSourceIP').text(s.src_ip);
        $('#detailCountry').text(s.country || '-');
        $('#detailCity').text(s.city || '-');
        $('#detailISP').text(s.isp || '-');
        $('#detailAttackType').html(esc(s.attack_type || '-') + mitreBadge(s.attack_type));
        $('#detailPort').text(s.dst_port || '-');
        $('#detailDuration').text(s.duration_display || '-');
        $('#detailEvents').text(d.events.length);

        // Enrichment card
        const vt = s.vt_malicious == null ? null : HD.num(s.vt_malicious);
        const vtScore = vt != null
            ? `<span class="badge badge-${vt >= 3 ? 'danger' : vt >= 1 ? 'warning' : 'success'}">${vt}/${HD.num(s.vt_total, '?')} malicious</span>`
            : '<span class="badge badge-secondary">Not checked</span>';
        const geoStatus = s.country
            ? `<span class="badge badge-success">Enriched</span>`
            : `<span class="badge badge-secondary">${esc(s.enrichment_status || 'pending')}</span>`;
        $('#detailEnrichment').html(`
            <tr><th>GeoIP Location</th><td>${geoStatus}</td></tr>
            <tr><th>VirusTotal</th><td>${vtScore}</td></tr>
            <tr><th>Login Attempts</th><td>${HD.num(s.login_attempts)}</td></tr>
            <tr><th>Login Success</th><td>${s.login_success ? '<span class="badge badge-danger">YES</span>' : 'No'}</td></tr>
            <tr><th>Commands Run</th><td>${HD.num(s.commands_run)}</td></tr>
            <tr><th>Files Downloaded</th><td>${HD.num(s.files_downloaded)}</td></tr>
        `);

        // Commands & payloads
        const cmds = d.events.filter(e => e.command_input || e.download_url);
        if (cmds.length) {
            $('#detailCommands').text(cmds.map(e => e.command_input || ('DOWNLOAD: ' + HD.defang(e.download_url))).join('\n'));
        } else {
            $('#detailCommands').text('No commands or downloads recorded.');
        }

        // Kill-chain timeline
        const KC = {
            'cowrie.session.connect':      { stage: 'Reconnaissance',    cls: 'kc-recon',   icon: 'fa-satellite-dish', color: '#17a2b8' },
            'cowrie.login.failed':          { stage: 'Brute Force',       cls: 'kc-brute',   icon: 'fa-lock',          color: '#fd7e14' },
            'cowrie.login.success':         { stage: 'Initial Access',    cls: 'kc-access',  icon: 'fa-door-open',     color: '#dc3545' },
            'cowrie.command.input':         { stage: 'Execution',         cls: 'kc-exec',    icon: 'fa-terminal',      color: '#6610f2' },
            'cowrie.session.file_download': { stage: 'C2 / Delivery',    cls: 'kc-c2',      icon: 'fa-bug',           color: '#e83e8c' },
        };
        // Deduplicated kill chain stages bar
        const stagesSeenOrdered = [];
        const stagesSeen = new Set();
        d.events.forEach(e => {
            const kc = KC[e.event_id];
            if (kc && !stagesSeen.has(kc.stage)) { stagesSeen.add(kc.stage); stagesSeenOrdered.push(kc); }
        });
        const kcBar = stagesSeenOrdered.map(kc =>
            `<span style="display:inline-flex;align-items:center;padding:4px 12px;border-radius:16px;font-size:11px;font-weight:600;margin:2px;background:rgba(0,0,0,.06);border:1px solid ${kc.color}20;color:${kc.color}">
                <i class="fas ${kc.icon} mr-1"></i>${kc.stage}
            </span>`).join('<span style="color:#ccc;margin:0 2px">→</span>');

        const tlHtml = d.events.map(e => {
            const kc  = KC[e.event_id] || { icon: 'fa-circle', color: '#6c757d', stage: esc(String(e.event_id || '').replace('cowrie.', '')) };
            const t   = e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : '';
            // Captured values are attacker-controlled: escaped, and URLs are never links.
            const extra = e.username    ? `<code style="font-size:11px">${esc(e.username)}${e.password ? '/' + esc(e.password) : ''}</code>`
                        : e.command_input ? `<code style="font-size:11px">${esc(String(e.command_input).substring(0, 60))}</code>`
                        : e.download_url  ? `<code class="text-danger" style="font-size:11px" title="Captured URL (defanged)">${esc(HD.defang(String(e.download_url).substring(0, 80)))}</code>`
                        : '';
            return `<li style="margin-bottom:6px">
                <i class="fas ${kc.icon}" style="color:${kc.color};margin-right:6px"></i>
                <span style="color:#999;font-size:11px;margin-right:6px">${esc(t)}</span>
                <strong style="color:${kc.color};font-size:12px">${kc.stage}</strong>
                ${extra ? '<span class="mx-1 text-muted">—</span>' + extra : ''}
            </li>`;
        }).join('');

        $('#detailTimeline').html(
            (kcBar ? `<div style="margin-bottom:12px;padding:8px;background:rgba(255,255,255,0.04);border:1px solid var(--hd-border2);border-radius:6px">${kcBar}</div>` : '') +
            `<ul style="list-style:none;padding:0;margin:0">${tlHtml || '<li class="text-muted">No events recorded</li>'}</ul>`
        );

        // Store current IP for block + profile buttons
        $('#attackerProfileBtn').data('ip', s.src_ip);

    } catch(e) {
        $('#detailSessionId').text('Error loading session');
    }
}

async function showRemediation() {
    const sid = $('#sessionIdDisplay').text();
    const body = document.getElementById('remediationBody');
    body.innerHTML = '<i class="fas fa-spinner fa-spin"></i>';
    $('#remediationModal').modal('show');
    try {
        const r = await apiFetch('/api/remediation/session/' + encodeURIComponent(sid));
        const list = (title, items) => items && items.length
            ? `<h6 class="mt-3">${esc(title)}</h6><ul class="mb-2">${items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>` : '';
        const alerts = (r.context_alerts || []).map((a) =>
            `<div class="alert alert-${HD.oneOf(a.level, ['danger', 'warning', 'info'], 'danger')} py-2 mb-2">${esc(a.message)}</div>`).join('');
        body.innerHTML = alerts + `<p class="text-muted">${esc(r.description || '')}</p>` +
            list('Immediate', r.immediate) + list('Short term', r.short_term) + list('Long term', r.long_term);
    } catch (e) {
        body.textContent = 'Could not load remediation steps: ' + e.message;
    }
}

function csvCell(value) {
    let text = value === null || value === undefined ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;  // no spreadsheet formulas
    return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

function saveFile(name, type, text) {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], { type }));
    link.download = name;
    document.body.appendChild(link);
    link.click();
    setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
}

async function exportSessions(format) {
    try {
        const d = await apiFetch('/api/sessions?limit=500&offset=0');
        const items = d.items || [];
        if (!items.length) return HD.toast('No sessions to export.', 'info');
        if (format === 'json') {
            saveFile('sessions_export.json', 'application/json', JSON.stringify(items, null, 2));
            return;
        }
        const rows = [['Session ID', 'Start Time', 'Source IP', 'Country', 'Attack Type', 'Port', 'Duration', 'Login Attempts', 'Severity']];
        items.forEach((s) => rows.push([s.session_id, s.start_time, s.src_ip, s.country, s.attack_type,
            s.dst_port, s.duration_display, s.login_attempts, s.severity]));
        saveFile('sessions_export.csv', 'text/csv', rows.map((r) => r.map(csvCell).join(',')).join('\n'));
    } catch (e) {
        HD.toast('Export failed: ' + e.message, 'error');
    }
}

function openAttackerProfile(ip) {
    if (ip) window.open('attacker.html?ip=' + encodeURIComponent(ip), '_blank', 'noopener');
}

async function exportSession() {
    const sid = $('#sessionIdDisplay').text();
    try {
        const d = await apiFetch('/api/sessions/' + encodeURIComponent(sid));
        saveFile(sid.replace(/[^\w.-]/g, '_') + '.json', 'application/json', JSON.stringify(d, null, 2));
    } catch (e) {
        HD.toast('Export failed: ' + e.message, 'error');
    }
}

HD.actions.on('click', {
    'view-session': (el) => viewSession(el.dataset.id),
    'attacker-profile': (el) => openAttackerProfile(el.dataset.ip || $('#attackerProfileBtn').data('ip')),
    'show-remediation': showRemediation,
    'apply-filters': applyFilters,
    'reset-filters': resetFilters,
    density: (el) => setDensity(el.dataset.density),
    'export-sessions': (el) => exportSessions(el.dataset.format),
    'export-session': exportSession,
});
})();
