/*
 * Configuration (analyst+). Data sources, sensors and alert rules are visible
 * to analysts; sensor keys, uploads, rule changes, notifications and retention
 * are admin-only
 * (the API enforces this; the page only hides what would be refused).
 */
(function () {
  'use strict';
  if (!HD.auth.require('analyst')) return;
  const { esc, api } = HD;
  const isAdmin = HD.auth.has('admin');
  const $id = (id) => document.getElementById(id);

  function result(el, ok, message) {
    el.style.display = '';
    el.className = 'alert py-2 small alert-' + (ok ? 'success' : 'danger');
    el.textContent = message;
  }

  // ── data sources ────────────────────────────────────────────────────────
  function sourceCard(title, icon, lines, state) {
    const colour = { ok: 'var(--hd-green3)', warn: 'var(--hd-amber3)', off: 'var(--hd-text3)', bad: 'var(--hd-red3)' }[state];
    const label = { ok: 'Receiving', warn: 'Idle', off: 'Disabled', bad: 'Error' }[state];
    return (
      '<div class="col-md-4 mb-2"><div class="p-3 h-100" style="border:1px solid var(--hd-border2);border-radius:6px">' +
      '<div class="d-flex align-items-center mb-2" style="color:var(--hd-text)"><i class="fas ' + icon + ' mr-2"></i><strong class="flex-grow-1">' + esc(title) + '</strong>' +
      '<span class="cfg-tag" style="color:' + colour + ';background:rgba(255,255,255,0.05)">' + label + '</span></div>' +
      lines.map((l) => '<div class="small"><span class="text-muted">' + esc(l[0]) + ':</span> ' + esc(l[1]) + '</div>').join('') +
      '</div></div>'
    );
  }

  function collectorState(c) {
    if (!c.enabled) return 'off';
    if (c.last_error) return 'bad';
    if (!c.last_event_at) return 'warn';
    return Date.now() - new Date(c.last_event_at).getTime() < 3600e3 ? 'ok' : 'warn';
  }

  async function loadStatus() {
    try {
      const s = await api('/api/system/status');
      const cards = Object.entries(s.collectors).map(([name, c]) =>
        sourceCard(name === 'cowrie' ? 'Cowrie (SSH/Telnet)' : 'Dionaea (multi-protocol)', name === 'cowrie' ? 'fa-terminal' : 'fa-network-wired', [
          ['Sensor name', c.sensor || '-'],
          ['Source', c.enabled ? (c.source || '-') + (c.source_present ? '' : ' (not found yet)') : 'not configured'],
          ['Events processed', HD.num(c.events_processed).toLocaleString()],
          ['Last event', HD.timeAgo(c.last_event_at)],
        ].concat(c.last_error ? [['Last error', c.last_error]] : []), collectorState(c)));
      $id('collectorCards').innerHTML = cards.join('');

      const e = s.enrichment;
      const queues = e.queues || {};
      $id('pipelineCards').innerHTML =
        sourceCard('Remote ingest API', 'fa-cloud-upload-alt', [
          ['Endpoint', s.ingest.endpoint],
          ['Registered sensors', HD.num(s.ingest.registered_sensors)],
          ['Shared key', s.ingest.shared_key_enabled ? 'enabled (SENSOR_API_KEY)' : 'off'],
          ['Status', s.ingest.enabled ? 'accepting sensor batches' : 'disabled: register a sensor'],
        ], s.ingest.enabled ? 'ok' : 'off') +
        sourceCard('GeoIP (MaxMind GeoLite2)', 'fa-map-marker-alt', [
          ['Database', e.geoip_available ? 'loaded (offline lookups)' : 'not installed'],
          ['Queue', HD.num(queues.geo) + ' IPs pending'],
        ], e.geoip_available ? 'ok' : 'off') +
        sourceCard('VirusTotal', 'fa-virus', [
          ['API key', e.virustotal_enabled ? 'configured' : 'not set'],
          ['Used today', HD.num(e.virustotal_used_today) + ' / ' + HD.num(e.virustotal_daily_quota) + ' (4 per minute max)'],
          ['Queue', HD.num(queues.virustotal) + ' pending'],
        ], e.virustotal_enabled ? 'ok' : 'off');

      const live = Object.values(s.collectors).filter((c) => collectorState(c) === 'ok').length;
      const badge = $id('sourcesBadge');
      badge.textContent = live ? live + ' collector' + (live > 1 ? 's' : '') + ' receiving' : s.ingest.enabled ? 'ingest only' : 'no live source';
    } catch (err) {
      $id('collectorCards').innerHTML = '<div class="col-12 text-danger">' + esc(err.message) + '</div>';
    }
  }

  // ── sensors and keys ────────────────────────────────────────────────────
  function sensorRow(s) {
    const id = HD.num(s.id);
    const heard = s.last_seen_at ? HD.timeAgo(s.last_seen_at) + (s.last_heartbeat_at ? '' : ' (no heartbeats)') : 'never';
    const zone = s.zone === 'internal'
      ? '<span class="sensor-badge sensor-decoy"><i class="fas fa-shield-alt mr-1"></i>internal</span>'
      : '<span class="sensor-badge sensor-remote">external</span>';
    const status = s.status === 'revoked'
      ? '<span class="badge badge-secondary" title="' + esc(HD.fmtTime(s.revoked_at)) + '">Revoked</span>'
      : '<span class="badge badge-success">Active</span>';
    const actions = !isAdmin ? '' : '<td style="white-space:nowrap">' + (s.status === 'revoked' ? '' :
      '<button class="btn btn-xs btn-outline-warning" data-action="rotate-sensor" data-id="' + id + '" data-name="' + esc(s.name) + '"><i class="fas fa-sync-alt mr-1"></i>New key</button> ' +
      '<button class="btn btn-xs btn-outline-danger" data-action="revoke-sensor" data-id="' + id + '" data-name="' + esc(s.name) + '"><i class="fas fa-ban mr-1"></i>Revoke</button>') + '</td>';
    return (
      '<tr' + (s.status === 'revoked' ? ' class="text-muted"' : '') + '>' +
      '<td><strong>' + esc(s.name) + '</strong>' + (s.description ? '<div class="small text-muted">' + esc(s.description) + '</div>' : '') + '</td>' +
      '<td>' + zone + '</td>' +
      '<td><code>' + esc(s.key_prefix) + '…</code></td>' +
      '<td class="small" title="' + esc(HD.fmtTime(s.last_seen_at)) + '">' + esc(heard) + '</td>' +
      '<td>' + status + '</td>' + actions + '</tr>'
    );
  }

  async function loadSensors() {
    try {
      const d = await api('/api/sensors');
      const items = d.items || [];
      $id('sensorsBody').innerHTML = items.map(sensorRow).join('') ||
        '<tr><td colspan="6" class="text-center text-muted py-2">No registered sensors yet. Sensors using the shared key appear on the dashboard only.</td></tr>';
      $id('sharedKeyWarning').style.display = d.shared_key_enabled ? '' : 'none';
      const active = items.filter((s) => s.status === 'active').length;
      $id('sensorsBadge').textContent = active + ' active';
    } catch (err) {
      $id('sensorsBody').innerHTML = '<tr><td colspan="6" class="text-danger">' + esc(err.message) + '</td></tr>';
    }
  }

  function showKey(title, key) {
    $id('newKeyTitle').textContent = title;
    $id('newKeyValue').textContent = key;
    $id('newKeyBox').style.display = '';
    $id('newKeyBox').scrollIntoView({ block: 'nearest' });
  }

  function hideKey() {
    $id('newKeyValue').textContent = '';
    $id('newKeyBox').style.display = 'none';
  }

  async function registerSensor() {
    const name = $id('sName').value.trim();
    if (!name) return HD.toast('Give the sensor a name', 'info');
    try {
      const d = await api('/api/sensors', {
        method: 'POST',
        body: { name, zone: $id('sZone').value, description: $id('sDescription').value.trim() || null },
      });
      $id('sName').value = '';
      $id('sDescription').value = '';
      showKey('Key for ' + d.sensor.name + '.', d.key);
      loadSensors();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function rotateSensor(el) {
    if (!window.confirm('Give "' + el.dataset.name + '" a new key? The current key stops working immediately.')) return;
    try {
      const d = await api('/api/sensors/' + HD.num(el.dataset.id) + '/rotate', { method: 'POST' });
      showKey('New key for ' + d.sensor.name + '.', d.key);
      loadSensors();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function revokeSensor(el) {
    if (!window.confirm('Revoke "' + el.dataset.name + '"? Its key stops working and the name stays reserved.')) return;
    try {
      await api('/api/sensors/' + HD.num(el.dataset.id) + '/revoke', { method: 'POST' });
      HD.toast(el.dataset.name + ' revoked', 'success');
      loadSensors();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function copyKey() {
    try {
      await navigator.clipboard.writeText($id('newKeyValue').textContent);
      HD.toast('Key copied', 'success');
    } catch {
      HD.toast('Copy failed: select the key and copy it by hand', 'info');
    }
  }

  // ── log upload ──────────────────────────────────────────────────────────
  async function uploadLog() {
    const file = $id('logFile').files[0];
    const out = $id('uploadResult');
    if (!file) return HD.toast('Choose a file first', 'info');
    if (file.size > 50 * 1024 * 1024) return result(out, false, 'File is larger than 50 MB.');
    const btn = $id('uploadBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin mr-1"></i>Importing…';
    try {
      const form = new FormData();
      form.append('file', file);
      const r = await api('/api/upload/logs', { method: 'POST', body: form });
      result(out, true, r.message);
    } catch (err) {
      result(out, false, err.message);
    } finally {
      btn.disabled = false;
      btn.innerHTML = '<i class="fas fa-file-import mr-1"></i>Import events';
    }
  }

  // ── alert rules ─────────────────────────────────────────────────────────
  let conditions = {};

  function onConditionChange() {
    const c = conditions[$id('rCondition').value] || {};
    $id('rWindow').disabled = c.scope !== 'source';
    if (c.scope !== 'source') $id('rWindow').value = '';
    $id('rThreshold').disabled = c.uses_threshold === false;
  }

  function ruleRow(r) {
    const id = HD.num(r.id);
    const actions = isAdmin
      ? '<td style="white-space:nowrap">' +
        '<button class="btn btn-xs btn-' + (r.enabled ? 'warning' : 'success') + '" data-action="toggle-rule" data-id="' + id + '" data-enabled="' + (r.enabled ? '1' : '0') + '">' + (r.enabled ? 'Disable' : 'Enable') + '</button> ' +
        '<button class="btn btn-xs btn-danger" data-action="delete-rule" data-id="' + id + '" data-name="' + esc(r.name) + '"><i class="fas fa-trash"></i></button></td>'
      : '';
    return (
      '<tr><td>' + esc(r.name) + '</td><td>' + esc(r.condition_label) + '</td>' +
      '<td>' + ((conditions[r.condition] || {}).uses_threshold === false ? '—' : HD.num(r.threshold)) + '</td>' +
      '<td>' + (r.scope === 'source' ? HD.num(r.window_minutes, 5) + ' min' : '—') + '</td>' +
      '<td>' + HD.sevBadge(r.severity) + '</td>' +
      '<td>' + (r.enabled ? '<span class="badge badge-success">Enabled</span>' : '<span class="badge badge-secondary">Disabled</span>') + '</td>' +
      actions + '</tr>'
    );
  }

  async function loadRules() {
    try {
      const d = await api('/api/alert-rules');
      conditions = d.conditions || {};
      const select = $id('rCondition');
      if (select && !select.options.length) {
        Object.entries(conditions).forEach(([key, c]) => {
          const opt = document.createElement('option');
          opt.value = key;
          opt.textContent = c.label;
          select.appendChild(opt);
        });
        onConditionChange();
      }
      $id('rulesBody').innerHTML = d.rules.length
        ? d.rules.map(ruleRow).join('')
        : '<tr><td colspan="7" class="text-center text-muted py-2">No rules defined.</td></tr>';
    } catch (err) {
      $id('rulesBody').innerHTML = '<tr><td colspan="7" class="text-danger">' + esc(err.message) + '</td></tr>';
    }
  }

  async function addRule() {
    const name = $id('rName').value.trim();
    if (!name) return HD.toast('Give the rule a name', 'info');
    const body = {
      name,
      condition: $id('rCondition').value,
      threshold: HD.num($id('rThreshold').value, 1),
      severity: $id('rSeverity').value,
    };
    if (!$id('rWindow').disabled && $id('rWindow').value) body.window_minutes = HD.num($id('rWindow').value);
    try {
      await api('/api/alert-rules', { method: 'POST', body });
      $id('rName').value = '';
      HD.toast('Rule added', 'success');
      loadRules();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function toggleRule(el) {
    try {
      await api('/api/alert-rules/' + HD.num(el.dataset.id), { method: 'PUT', body: { enabled: el.dataset.enabled !== '1' } });
      loadRules();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function deleteRule(el) {
    if (!window.confirm('Delete the rule "' + el.dataset.name + '"? Existing alerts are kept.')) return;
    try {
      await api('/api/alert-rules/' + HD.num(el.dataset.id), { method: 'DELETE' });
      HD.toast('Rule deleted', 'success');
      loadRules();
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  // ── notifications ───────────────────────────────────────────────────────
  // Secrets are write-only: the API reports only whether one is stored.
  // Leaving a secret field empty keeps the stored value.
  async function loadNotifications() {
    try {
      const c = await api('/api/notifications');
      $id('notifWebhookUrl').value = '';
      $id('notifWebhookUrl').placeholder = c.webhook_url_set ? 'Saved: ' + c.webhook_url_masked + ' (leave blank to keep)' : 'https://hooks.example.com/…';
      $id('webhookSaved').textContent = c.webhook_url_set ? 'A webhook URL is stored.' : '';
      $id('notifWebhookEnabled').checked = !!c.webhook_enabled;
      $id('notifEmailTo').value = c.email_to || '';
      $id('notifEmailHost').value = c.email_host || '';
      $id('notifEmailPort').value = HD.num(c.email_port, 587);
      $id('notifEmailUser').value = c.email_user || '';
      $id('notifEmailPass').value = '';
      $id('notifEmailPass').placeholder = c.email_pass_set ? '•••••••• saved (leave blank to keep)' : 'App password';
      $id('notifEmailEnabled').checked = !!c.email_enabled;
      $id('tgBotToken').value = '';
      $id('tgBotToken').placeholder = c.tg_bot_token_set ? '•••••••• saved (leave blank to keep)' : '123456:ABC…';
      $id('tgChatId').value = c.tg_chat_id || '';
      $id('tgEnabled').checked = !!c.tg_enabled;
      $id('notifMinSev').value = HD.oneOf(c.min_severity, HD.SEVERITIES, 'high');
    } catch (err) {
      HD.toast('Could not load notification settings: ' + err.message, 'error');
    }
  }

  function notificationPayload(clearSecrets) {
    const body = {
      webhook_enabled: $id('notifWebhookEnabled').checked,
      email_to: $id('notifEmailTo').value.trim() || null,
      email_host: $id('notifEmailHost').value.trim() || null,
      email_port: HD.num($id('notifEmailPort').value, 587),
      email_user: $id('notifEmailUser').value.trim() || null,
      email_enabled: $id('notifEmailEnabled').checked,
      tg_chat_id: $id('tgChatId').value.trim() || null,
      tg_enabled: $id('tgEnabled').checked,
      min_severity: $id('notifMinSev').value,
    };
    if (clearSecrets) {
      body.webhook_url = '';
      body.email_pass = '';
      body.tg_bot_token = '';
      body.webhook_enabled = false;
      body.email_enabled = false;
      body.tg_enabled = false;
    } else {
      const url = $id('notifWebhookUrl').value.trim();
      const pass = $id('notifEmailPass').value;
      const token = $id('tgBotToken').value.trim();
      if (url) body.webhook_url = url;
      if (pass) body.email_pass = pass;
      if (token) body.tg_bot_token = token;
    }
    return body;
  }

  async function saveNotifications(clearSecrets) {
    try {
      await api('/api/notifications', { method: 'POST', body: notificationPayload(clearSecrets) });
      HD.toast(clearSecrets ? 'Stored secrets removed' : 'Notification settings saved', 'success');
      await loadNotifications();
      return true;
    } catch (err) {
      HD.toast(err.message, 'error');
      return false;
    }
  }

  async function testChannel(el) {
    const channel = HD.oneOf(el.dataset.channel, ['webhook', 'email', 'telegram'], 'webhook');
    if (!(await saveNotifications(false))) return;
    el.disabled = true;
    try {
      const r = await api('/api/notifications/test-' + channel, { method: 'POST' });
      HD.toast(r.message || (r.success ? 'Sent' : 'Failed'), r.success ? 'success' : 'error');
    } catch (err) {
      HD.toast(err.message, 'error');
    } finally {
      el.disabled = false;
    }
  }

  // ── retention ───────────────────────────────────────────────────────────
  async function loadRetention() {
    try {
      const r = await api('/api/retention');
      $id('retEvents').value = HD.num(r.events_days, 60);
      $id('retSessions').value = HD.num(r.sessions_days, 90);
      $id('retEnrich').value = HD.num(r.enrichment_days, 90);
      $id('lastPurgeBadge').textContent = r.last_purge_at ? 'Last purge ' + HD.timeAgo(r.last_purge_at) : 'Never purged';
    } catch (err) {
      /* section stays at defaults */
    }
  }

  async function saveRetention() {
    try {
      await api('/api/retention', {
        method: 'POST',
        body: {
          events_days: HD.num($id('retEvents').value, 60),
          sessions_days: HD.num($id('retSessions').value, 90),
          enrichment_days: HD.num($id('retEnrich').value, 90),
        },
      });
      HD.toast('Retention policy saved', 'success');
    } catch (err) {
      HD.toast(err.message, 'error');
    }
  }

  async function purge() {
    if (!window.confirm('Permanently delete data older than the retention policy?')) return;
    const out = $id('purgeResult');
    try {
      const r = await api('/api/retention/purge', { method: 'POST' });
      result(out, true, 'Deleted ' + HD.num(r.deleted_events) + ' events, ' + HD.num(r.deleted_sessions) + ' sessions, ' +
        HD.num(r.deleted_alerts) + ' alerts and ' + HD.num(r.deleted_enrichments) + ' enrichments.');
      loadRetention();
    } catch (err) {
      result(out, false, err.message);
    }
  }

  // ── wiring ──────────────────────────────────────────────────────────────
  HD.actions.on('click', {
    'register-sensor': registerSensor,
    'rotate-sensor': rotateSensor,
    'revoke-sensor': revokeSensor,
    'copy-key': copyKey,
    'hide-key': hideKey,
    'toggle-section': (el) => {
      const open = !el.classList.contains('open');
      el.classList.toggle('open', open);
      el.nextElementSibling.classList.toggle('open', open);
    },
    'reload-status': loadStatus,
    'upload-log': uploadLog,
    'add-rule': addRule,
    'toggle-rule': toggleRule,
    'delete-rule': deleteRule,
    'save-notifications': () => saveNotifications(false),
    'clear-secrets': () => {
      if (window.confirm('Remove the stored webhook URL, SMTP password and Telegram token, and disable those channels?')) saveNotifications(true);
    },
    'test-channel': testChannel,
    'save-retention': saveRetention,
    purge,
  });
  HD.actions.on('change', {
    'rule-condition': onConditionChange,
    'pick-file': (el) => { $id('logFileName').textContent = el.files[0] ? el.files[0].name : 'Choose file'; },
  });

  loadStatus();
  loadSensors();
  loadRules();
  if (isAdmin) {
    loadNotifications();
    loadRetention();
  }
  setInterval(loadStatus, 30000);
  setInterval(loadSensors, 30000);
})();
