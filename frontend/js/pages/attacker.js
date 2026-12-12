/*
 * Attacker profile (analyst+): everything HoneyDash knows about one source IP.
 * Credentials, commands and URLs are attacker-controlled text: always escaped,
 * and URLs are shown defanged, never as links.
 */
(function () {
  'use strict';
  if (!HD.auth.require('analyst')) return;
  const { esc, api } = HD;
  const $id = (id) => document.getElementById(id);
  const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;

  function kpi(label, value) {
    return '<div class="col-6 col-md-3 col-xl mb-2"><div class="ap-kpi"><span>' + esc(label) + '</span><strong>' + esc(value) + '</strong></div></div>';
  }

  function duration(secs) {
    const s = HD.num(secs, null);
    if (s === null) return '—';
    if (s < 60) return Math.round(s) + 's';
    return Math.floor(s / 60) + 'm ' + Math.round(s % 60) + 's';
  }

  function listItems(items, render, empty) {
    return items.length
      ? items.map((i) => '<li class="list-group-item py-1 px-2 small">' + render(i) + '</li>').join('')
      : '<li class="list-group-item py-2 text-muted small">' + esc(empty) + '</li>';
  }

  function render(d) {
    const st = d.stats;
    const e = d.enrichment;
    $id('apKpis').innerHTML =
      kpi('Source IP', d.ip) +
      kpi('Sessions', HD.num(st.total_sessions).toLocaleString()) +
      kpi('Events', HD.num(st.total_events).toLocaleString()) +
      kpi('Successful logins', HD.num(st.login_successes)) +
      kpi('Commands', HD.num(st.total_commands)) +
      kpi('Downloads', HD.num(st.total_downloads)) +
      kpi('First seen', HD.fmtTime(st.first_seen) || '—') +
      kpi('Last seen', HD.timeAgo(st.last_seen));

    const vt = e.vt_malicious == null ? 'not checked'
      : HD.num(e.vt_malicious) + ' malicious / ' + HD.num(e.vt_suspicious) + ' suspicious of ' + HD.num(e.vt_total) + ' engines';
    const rows = [
      ['Country', [e.country, e.country_code ? '(' + e.country_code + ')' : ''].filter(Boolean).join(' ') || '—'],
      ['City / region', [e.city, e.region].filter(Boolean).join(', ') || '—'],
      ['ISP', e.isp || '—'],
      ['ASN', e.asn ? 'AS' + e.asn : '—'],
      ['VirusTotal', vt],
      ['Enrichment', e.enrichment_status || 'pending'],
      ['Highest severity', st.max_severity || '—'],
    ];
    $id('apEnrichment').innerHTML = rows.map((r) => '<tr><th style="width:38%">' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>').join('');

    const dist = d.attack_distribution || [];
    const max = Math.max(1, ...dist.map((a) => HD.num(a.count)));
    $id('apAttackTypes').innerHTML = dist.length
      ? dist.map((a) => '<div class="mb-2"><div class="d-flex justify-content-between small"><span>' + esc(a.attack_type) +
          '</span><strong>' + HD.num(a.count).toLocaleString() + '</strong></div><div class="ap-bar" style="width:' +
          Math.round((HD.num(a.count) / max) * 100) + '%"></div></div>').join('')
      : '<span class="text-muted small">No classified activity.</span>';

    $id('apAlerts').innerHTML = d.alerts.length
      ? d.alerts.map((a) => '<tr><td class="small" title="' + esc(HD.fmtTime(a.created_at)) + '">' + esc(HD.timeAgo(a.created_at)) + '</td>' +
          '<td>' + esc(a.rule_name || '—') + '</td><td>' + HD.sevBadge(a.severity) + '</td>' +
          '<td><span class="badge badge-light">' + esc(a.status) + '</span></td><td class="small">' + esc(a.details || '') + '</td></tr>').join('')
      : '<tr><td colspan="5" class="text-muted small text-center py-2">No alerts for this source.</td></tr>';

    $id('apSessions').innerHTML = d.sessions.length
      ? d.sessions.map((s) => '<tr><td class="small">' + esc(HD.fmtTime(s.start_time)) + '</td>' +
          '<td><code class="small">' + esc(String(s.session_id || '').slice(0, 12)) + '</code></td>' +
          '<td class="small">' + esc(s.attack_type || '—') + '</td><td class="small">' + esc(duration(s.duration_secs)) + '</td>' +
          '<td>' + HD.num(s.login_attempts) + (s.login_success ? ' <span class="badge badge-danger">success</span>' : '') + '</td>' +
          '<td>' + HD.num(s.commands_run) + '</td><td>' + HD.num(s.files_downloaded) + '</td><td>' + HD.sevBadge(s.severity) + '</td></tr>').join('')
      : '<tr><td colspan="8" class="text-muted small text-center py-2">No sessions.</td></tr>';

    $id('apCredentials').innerHTML = listItems(d.credentials, (c) => '<code>' + esc(c.username || '') + '</code> / <code>' + esc(c.password || '') + '</code>', 'No login attempts recorded.');
    $id('apCommands').innerHTML = listItems(d.commands, (c) => '<code>' + esc(c.command) + '</code>', 'No commands recorded.');
    $id('apDownloads').innerHTML = listItems(d.downloads, (u) => '<code class="text-danger">' + esc(HD.defang(u.url)) + '</code>', 'No downloads recorded.');
  }

  async function lookup(ip) {
    ip = String(ip || '').trim();
    const message = $id('apMessage');
    if (!IP_RE.test(ip)) {
      message.textContent = 'That does not look like an IP address.';
      message.style.display = '';
      $id('apProfile').style.display = 'none';
      return;
    }
    $id('apIp').value = ip;
    history.replaceState(null, '', '?ip=' + encodeURIComponent(ip));
    message.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Loading…';
    message.style.display = '';
    try {
      const d = await api('/api/attacker/' + encodeURIComponent(ip));
      render(d);
      message.style.display = 'none';
      $id('apProfile').style.display = '';
      document.title = 'HoneyDash | ' + ip;
    } catch (e) {
      $id('apProfile').style.display = 'none';
      message.textContent = e.status === 404 ? 'No activity recorded for ' + ip + '.' : e.message;
    }
  }

  HD.actions.on('submit', { lookup: () => lookup($id('apIp').value) });

  const initial = new URLSearchParams(location.search).get('ip');
  if (initial) lookup(initial);
})();
