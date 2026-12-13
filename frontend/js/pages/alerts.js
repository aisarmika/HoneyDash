/*
 * Alerts: rule hits persisted by the backend, triaged as
 * new -> acknowledged -> resolved. Viewers can read (redacted by the API);
 * analysts and admins can change status and write notes.
 */
(function () {
  'use strict';
  if (!HD.auth.require()) return;
  const { esc, api } = HD;
  const canTriage = HD.auth.has('analyst');

  const PAGE_SIZE = 50;
  const STATUS_STYLE = {
    new: ['danger', 'New'],
    acknowledged: ['warning', 'Acknowledged'],
    resolved: ['success', 'Resolved'],
  };
  let offset = 0;
  let loaded = [];

  const $id = (id) => document.getElementById(id);

  function setDensity(mode) {
    const m = HD.oneOf(mode, ['compact', 'comfortable'], 'comfortable');
    localStorage.setItem('hd_density', m);
    const wrap = $id('alertsTableWrap');
    wrap.classList.toggle('hd-density-compact', m === 'compact');
    wrap.classList.toggle('hd-density-comfortable', m === 'comfortable');
    document.querySelectorAll('.hd-density-btn').forEach((b) => b.classList.toggle('active', b.dataset.density === m));
  }

  function filters() {
    const params = new URLSearchParams({ limit: PAGE_SIZE, offset });
    const status = $id('fAlertStatus').value;
    const severity = $id('fAlertSeverity').value;
    const sensor = $id('fAlertSensor').value;
    const zone = $id('fAlertZone').value;
    if (zone) params.set('zone', zone);
    if (status) params.set('status', status);
    if (severity) params.set('severity', severity);
    if (sensor) params.set('sensor', sensor);
    return params.toString();
  }

  function statusCell(a) {
    const [cls, label] = STATUS_STYLE[a.status] || STATUS_STYLE.new;
    let who = '';
    if (a.status === 'acknowledged' && a.acknowledged_by) who = a.acknowledged_by;
    if (a.status === 'resolved' && a.resolved_by) who = a.resolved_by;
    const note = a.note
      ? ' <span class="note-chip" title="' + esc(a.note) + '"><i class="fas fa-sticky-note"></i></span>'
      : '';
    return '<span class="badge badge-' + cls + '">' + label + '</span>' +
      (who ? '<div class="small text-muted">' + esc(who) + '</div>' : '') + note;
  }

  function actionsCell(a) {
    const id = HD.num(a.id);
    let html = '<button type="button" class="btn btn-xs btn-info" data-action="view-alert" data-id="' + id + '" title="Investigate"><i class="fas fa-eye"></i></button>';
    if (!canTriage) return html;
    if (a.status === 'new') {
      html += ' <button type="button" class="btn btn-xs btn-warning" data-action="alert-status" data-status="acknowledged" data-id="' + id + '" title="Acknowledge"><i class="fas fa-user-check"></i></button>';
    }
    if (a.status !== 'resolved') {
      html += ' <button type="button" class="btn btn-xs btn-success" data-action="alert-status" data-status="resolved" data-id="' + id + '" title="Resolve"><i class="fas fa-check"></i></button>';
    } else {
      html += ' <button type="button" class="btn btn-xs btn-secondary" data-action="alert-status" data-status="new" data-id="' + id + '" title="Reopen"><i class="fas fa-undo"></i></button>';
    }
    html += ' <button type="button" class="btn btn-xs btn-primary" data-action="alert-note" data-id="' + id + '" title="Note"><i class="fas fa-sticky-note"></i></button>';
    return html;
  }

  function row(a) {
    const sensorKey = String(a.sensor || '').toLowerCase();
    const sensorCls = a.zone === 'internal' ? 'sensor-decoy'
      : sensorKey.includes('cowrie') ? 'sensor-cowrie' : sensorKey.includes('dionaea') ? 'sensor-dionaea' : sensorKey ? 'sensor-remote' : 'sensor-unknown';
    const decoyIcon = a.zone === 'internal' ? '<i class="fas fa-shield-alt mr-1" title="Internal decoy"></i>' : '';
    return (
      '<tr data-id="' + HD.num(a.id) + '" class="' + (a.status === 'resolved' ? 'acknowledged' : '') + '">' +
      '<td style="white-space:nowrap" title="' + esc(HD.fmtTime(a.created_at)) + '">' + esc(HD.timeAgo(a.created_at)) + '</td>' +
      '<td><strong>' + esc(a.rule_name || '—') + '</strong><div class="small text-muted">' + esc(a.attack_type || '') + '</div></td>' +
      '<td>' + (a.src_ip ? '<code>' + esc(a.src_ip) + '</code>' : '<span class="text-muted" title="Sensor health alert">—</span>') + '</td>' +
      '<td>' + (a.country ? esc(a.country) : '<span class="text-muted">-</span>') + '</td>' +
      '<td style="font-size:12px">' + esc(a.details || '') + '</td>' +
      '<td><span class="sensor-badge ' + sensorCls + '">' + decoyIcon + esc(a.sensor || '-') + '</span></td>' +
      '<td>' + HD.sevBadge(a.severity) + '</td>' +
      '<td class="status-cell">' + statusCell(a) + '</td>' +
      '<td class="investigation-actions" style="white-space:nowrap">' + actionsCell(a) + '</td>' +
      '</tr>'
    );
  }

  async function loadStats() {
    try {
      const s = await api('/api/alerts/stats');
      $id('statNew').textContent = HD.num(s.new).toLocaleString();
      $id('statAcked').textContent = HD.num(s.acknowledged).toLocaleString();
      $id('statResolved').textContent = HD.num(s.resolved).toLocaleString();
      $id('statOpenHigh').textContent = HD.num(s.open_by_severity && s.open_by_severity.high).toLocaleString();
      if (HD.updateAlertBadges) HD.updateAlertBadges(s.open);
    } catch (e) {
      /* the table shows the error */
    }
  }

  async function loadSensors() {
    try {
      const d = await api('/api/dashboard/sensors');
      const select = $id('fAlertSensor');
      (d.sensors || []).forEach((sensor) => {
        const opt = document.createElement('option');
        opt.value = sensor.name;
        opt.textContent = sensor.name;
        select.appendChild(opt);
      });
    } catch (e) {
      /* optional */
    }
  }

  async function loadAlerts(append) {
    if (!append) offset = 0;
    const body = $id('alertsTableBody');
    try {
      const d = await api('/api/alerts?' + filters());
      loaded = append ? loaded.concat(d.items) : d.items;
      if (!loaded.length) {
        body.innerHTML = '<tr><td colspan="9" class="text-center text-muted py-4">No alerts match these filters.</td></tr>';
      } else {
        body.innerHTML = loaded.map(row).join('');
      }
      $id('alertTableCount').textContent = HD.num(d.total).toLocaleString();
      $id('alertsFooter').textContent = 'Showing ' + loaded.length + ' of ' + HD.num(d.total);
      $id('loadMoreBtn').style.display = loaded.length < d.total ? '' : 'none';
    } catch (e) {
      body.innerHTML = '<tr><td colspan="9" class="text-center text-danger py-4">' + esc(e.message) + '</td></tr>';
    }
  }

  async function setStatus(id, status) {
    try {
      await api('/api/alerts/' + encodeURIComponent(id) + '/status', { method: 'POST', body: { status } });
      HD.toast('Alert ' + (status === 'new' ? 'reopened' : status), 'success');
      await Promise.all([loadAlerts(false), loadStats()]);
      if ($id('alertDrawer').classList.contains('open')) openDrawer(id);
    } catch (e) {
      HD.toast(e.message, 'error');
    }
  }

  function openNote(id) {
    const a = loaded.find((x) => x.id === id);
    $id('noteAlertId').value = String(id);
    $id('noteText').value = (a && a.note) || '';
    $('#noteModal').modal('show');
  }

  async function saveNote() {
    const id = Number($id('noteAlertId').value);
    try {
      await api('/api/alerts/' + encodeURIComponent(id) + '/note', { method: 'POST', body: { note: $id('noteText').value } });
      $('#noteModal').modal('hide');
      HD.toast('Note saved', 'success');
      await loadAlerts(false);
    } catch (e) {
      HD.toast(e.message, 'error');
    }
  }

  // ── investigation drawer ────────────────────────────────────────────────
  const KC = {
    'cowrie.session.connect': ['Reconnaissance', 'fa-satellite-dish', '#17a2b8'],
    'cowrie.login.failed': ['Brute force', 'fa-lock', '#fd7e14'],
    'cowrie.login.success': ['Initial access', 'fa-door-open', '#dc3545'],
    'cowrie.command.input': ['Execution', 'fa-terminal', '#6610f2'],
    'cowrie.session.file_download': ['Delivery', 'fa-bug', '#e83e8c'],
  };

  function eventLine(e) {
    const kc = KC[e.event_id] || [String(e.event_id || ''), 'fa-circle', '#6c757d'];
    let detail = '';
    if (e.username || e.password) detail = '<code>' + esc(e.username || '') + ' / ' + esc(e.password || '') + '</code>';
    else if (e.command_input) detail = '<code>' + esc(e.command_input) + '</code>';
    else if (e.download_url) detail = '<code class="text-danger">' + esc(HD.defang(e.download_url)) + '</code>';
    return (
      '<li class="mb-2"><i class="fas ' + kc[1] + ' mr-2" style="color:' + kc[2] + '"></i>' +
      '<span class="text-muted small mr-2">' + esc(new Date(e.timestamp).toLocaleTimeString()) + '</span>' +
      '<strong style="color:' + kc[2] + '">' + esc(kc[0]) + '</strong>' +
      (detail ? ' <span class="text-muted">—</span> ' + detail : '') + '</li>'
    );
  }

  function kpi(label, value) {
    return '<div class="drawer-kpi"><span>' + esc(label) + '</span><strong>' + esc(value) + '</strong></div>';
  }

  async function openDrawer(id) {
    $id('alertDrawer').classList.add('open');
    $id('alertDrawerBackdrop').classList.add('open');
    $id('alertDrawer').setAttribute('aria-hidden', 'false');
    const body = $id('alertDrawerBody');
    body.innerHTML = '<div class="text-center py-5 text-muted"><i class="fas fa-spinner fa-spin"></i> Loading...</div>';
    try {
      const a = await api('/api/alerts/' + encodeURIComponent(id));
      $id('drawerSubtitle').textContent = (a.rule_name || 'Alert') + ' · ' + (a.src_ip || a.sensor || '') + ' · ' + HD.fmtTime(a.created_at);
      const s = a.session;
      let html = '<p>' + HD.sevBadge(a.severity) + ' ' + statusCell(a) + '</p>' +
        '<p class="mb-3">' + esc(a.details || '') + '</p>';
      if (s) {
        html += '<div class="drawer-grid">' +
          kpi('Protocol', String(s.protocol || '-').toUpperCase()) + kpi('Port', s.dst_port || '-') +
          kpi('Logins', HD.num(s.login_attempts)) + kpi('Commands', HD.num(s.commands_run)) +
          kpi('Downloads', HD.num(s.files_downloaded)) + kpi('Login success', s.login_success ? 'yes' : 'no') +
          kpi('Started', HD.fmtTime(s.start_time)) + kpi('Attack', s.attack_type || '-') + '</div>';
      }
      if (a.events && a.events.length) {
        html += '<h6 class="mt-3">Session timeline</h6><ul class="list-unstyled">' + a.events.map(eventLine).join('') + '</ul>';
      }
      if (a.note) html += '<h6 class="mt-3">Analyst note</h6><p style="white-space:pre-wrap">' + esc(a.note) + '</p>';
      if (a.acknowledged_at) html += '<p class="small text-muted">Acknowledged ' + esc(HD.fmtTime(a.acknowledged_at)) + ' by ' + esc(a.acknowledged_by || '?') + '</p>';
      if (a.resolved_at) html += '<p class="small text-muted">Resolved ' + esc(HD.fmtTime(a.resolved_at)) + ' by ' + esc(a.resolved_by || '?') + '</p>';
      if (canTriage) {
        html += '<div class="mt-3">' + actionsCell(a) +
          (a.src_ip ? ' <a class="btn btn-xs btn-outline-info" href="attacker.html?ip=' + encodeURIComponent(a.src_ip) + '">Attacker profile</a>' : '') +
          '</div>';
      }
      body.innerHTML = html;
    } catch (e) {
      body.innerHTML = '<div class="text-danger">' + esc(e.message) + '</div>';
    }
  }

  function closeDrawer() {
    $id('alertDrawer').classList.remove('open');
    $id('alertDrawerBackdrop').classList.remove('open');
    $id('alertDrawer').setAttribute('aria-hidden', 'true');
  }

  function csvCell(value) {
    let text = value === null || value === undefined ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
  }

  function exportAlerts() {
    if (!loaded.length) return HD.toast('Nothing to export', 'info');
    const header = ['id', 'created_at', 'rule', 'severity', 'status', 'src_ip', 'country', 'sensor', 'details', 'note'];
    const rows = loaded.map((a) => [a.id, a.created_at, a.rule_name, a.severity, a.status, a.src_ip, a.country, a.sensor, a.details, a.note]);
    const csv = [header].concat(rows).map((r) => r.map(csvCell).join(',')).join('\n');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    link.download = 'honeydash_alerts.csv';
    document.body.appendChild(link);
    link.click();
    setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
  }

  HD.actions.on('click', {
    density: (el) => setDensity(el.dataset.density),
    'export-alerts': exportAlerts,
    'load-more-alerts': () => { offset += PAGE_SIZE; loadAlerts(true); },
    'view-alert': (el) => openDrawer(Number(el.dataset.id)),
    'alert-status': (el) => setStatus(Number(el.dataset.id), el.dataset.status),
    'alert-note': (el) => openNote(Number(el.dataset.id)),
    'save-note': saveNote,
    'close-drawer': closeDrawer,
  });
  HD.actions.on('change', { 'alert-filter': () => loadAlerts(false) });

  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  setDensity(localStorage.getItem('hd_density') || 'comfortable');
  loadSensors();
  loadStats();
  loadAlerts(false);

  // New alerts arrive over the live feed.
  let refresh = null;
  HD.connectLive((msg) => {
    if (msg.type !== 'new_alert') return;
    clearTimeout(refresh);
    refresh = setTimeout(() => { loadStats(); loadAlerts(false); }, 800);
  });
})();
