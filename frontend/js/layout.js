/*
 * Shared page chrome for signed-in pages: the sidebar user panel, role-aware
 * navigation, logout buttons and the small "SOC operations" status panel.
 */
(function () {
  'use strict';
  const { esc, auth, api } = HD;

  const NAV = [
    { section: 'Monitor' },
    { href: 'dashboard.html', icon: 'fa-tachometer-alt', label: 'Dashboard' },
    { href: 'sessions.html', icon: 'fa-list', label: 'Attack Sessions' },
    { href: 'alerts.html', icon: 'fa-exclamation-triangle', label: 'Alerts', badge: true },
    { href: 'globe.html', icon: 'fa-globe-asia', label: '3D Attack Globe' },
    { href: 'attacker.html', icon: 'fa-user-secret', label: 'Attacker Profile', role: 'analyst' },
    { section: 'Manage' },
    { href: 'reports.html', icon: 'fa-chart-bar', label: 'Reports' },
    { href: 'configuration.html', icon: 'fa-cog', label: 'Configuration', role: 'analyst' },
    { href: 'users.html', icon: 'fa-users', label: 'Users', role: 'admin' },
  ];
  const ROLE_BADGE = { admin: 'danger', analyst: 'info', viewer: 'secondary' };

  function currentPage() {
    return location.pathname.split('/').pop() || 'dashboard.html';
  }

  function renderSidebar(sidebar) {
    const role = auth.role();
    const page = currentPage();
    const items = NAV.filter((item) => !item.role || auth.has(item.role))
      .map((item) => {
        if (item.section) return '<li class="nav-header hd-nav-section">' + esc(item.section) + '</li>';
        const active = item.href === page ? ' active' : '';
        const badge = item.badge
          ? ' <span class="badge badge-secondary right" id="sidebarAlertBadge" style="display:none">0</span>'
          : '';
        return (
          '<li class="nav-item"><a href="' + item.href + '" class="nav-link' + active + '">' +
          '<i class="nav-icon fas ' + item.icon + '"></i><p>' + esc(item.label) + badge + '</p></a></li>'
        );
      })
      .join('');

    sidebar.innerHTML =
      '<div class="user-panel mt-3 pb-3 mb-3 d-flex">' +
      '  <div class="image"><img src="dist/img/default-avatar.svg" class="img-circle elevation-2" alt=""></div>' +
      '  <div class="info">' +
      '    <span class="d-block text-truncate hd-user-email" style="max-width:150px" data-hd="user-email"></span>' +
      '    <span class="badge badge-' + (ROLE_BADGE[role] || 'secondary') + '" data-hd="user-role"></span>' +
      '    <a href="#" class="ml-2 small text-muted" data-action="change-password" title="Change password"><i class="fas fa-key"></i></a>' +
      '    <a href="#" class="ml-2 small text-muted" data-action="logout" title="Sign out"><i class="fas fa-sign-out-alt"></i></a>' +
      '  </div>' +
      '</div>' +
      '<nav class="mt-2"><ul class="nav nav-pills nav-sidebar flex-column" role="menu">' + items + '</ul></nav>';
  }

  function installStatusPanel(sidebar) {
    const panel = document.createElement('div');
    panel.id = 'hdSocSidebar';
    panel.className = 'hd-soc-sidebar';
    panel.innerHTML =
      '<div class="hd-soc-title"><span><i class="fas fa-shield-alt"></i> SOC Operations</span>' +
      '<span class="hd-soc-live" id="hdSocLive">SYNC</span></div>' +
      '<div class="hd-soc-row"><span>Backend API</span><span><i id="hdSocApiDot" class="hd-soc-state hd-soc-state-warn"></i>' +
      '<strong id="hdSocApi">checking</strong></span></div>' +
      '<div class="hd-soc-row"><span>Sensors Online</span><strong id="hdSocSensors">-</strong></div>' +
      '<div class="hd-soc-row"><span>Open Alerts</span><strong id="hdSocAlerts">-</strong></div>' +
      '<div class="hd-soc-row"><span>Events 24h</span><strong id="hdSocEvents">-</strong></div>';
    sidebar.appendChild(panel);
  }

  function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  function updateAlertBadges(count) {
    const n = HD.num(count);
    document.querySelectorAll('#sidebarAlertBadge, .main-header .navbar-badge').forEach((badge) => {
      badge.textContent = String(n);
      badge.style.display = n > 0 ? '' : 'none';
      badge.classList.remove('badge-secondary', 'badge-danger');
      badge.classList.add(n > 0 ? 'badge-danger' : 'badge-secondary');
    });
  }

  async function refreshStatus() {
    try {
      const health = await fetch('/health');
      setText('hdSocApi', health.ok ? 'online' : 'degraded');
      const dot = document.getElementById('hdSocApiDot');
      if (dot) dot.className = 'hd-soc-state hd-soc-state-' + (health.ok ? 'ok' : 'bad');
    } catch (e) {
      setText('hdSocApi', 'offline');
    }
    try {
      const [stats, sensors] = await Promise.all([api('/api/dashboard/stats'), api('/api/dashboard/sensors')]);
      setText('hdSocSensors', HD.num(sensors.online) + '/' + HD.num(sensors.total));
      setText('hdSocAlerts', HD.num(stats.active_alerts).toLocaleString());
      setText('hdSocEvents', HD.num(stats.total_attacks_24h).toLocaleString());
      updateAlertBadges(stats.active_alerts);
      setText('hdSocLive', 'LIVE');
    } catch (e) {
      setText('hdSocLive', 'STALE');
    }
  }

  // ── change own password ─────────────────────────────────────────────────
  function passwordModal() {
    let modal = document.getElementById('hdPasswordModal');
    if (modal) return modal;
    modal = document.createElement('div');
    modal.className = 'modal fade';
    modal.id = 'hdPasswordModal';
    modal.tabIndex = -1;
    modal.setAttribute('role', 'dialog');
    modal.innerHTML =
      '<div class="modal-dialog" role="document"><form class="modal-content" data-submit="change-password" autocomplete="on">' +
      '<div class="modal-header"><h5 class="modal-title"><i class="fas fa-key mr-1"></i> Change password</h5>' +
      '<button type="button" class="close" data-dismiss="modal" aria-label="Close">&times;</button></div>' +
      '<div class="modal-body">' +
      '<input type="email" class="d-none" autocomplete="username" data-hd="user-email-field">' +
      '<div class="form-group"><label for="hdPwCurrent">Current password</label>' +
      '<input type="password" id="hdPwCurrent" class="form-control" autocomplete="current-password" required></div>' +
      '<div class="form-group"><label for="hdPwNew">New password</label>' +
      '<input type="password" id="hdPwNew" class="form-control" autocomplete="new-password" minlength="10" maxlength="72" required>' +
      '<small class="text-muted">At least 10 characters. Other signed-in sessions will be signed out.</small></div>' +
      '<div class="form-group mb-0"><label for="hdPwConfirm">Confirm new password</label>' +
      '<input type="password" id="hdPwConfirm" class="form-control" autocomplete="new-password" required></div>' +
      '<div class="text-danger small mt-2" id="hdPwError"></div>' +
      '</div><div class="modal-footer"><button type="button" class="btn btn-secondary" data-dismiss="modal">Cancel</button>' +
      '<button type="submit" class="btn btn-primary">Change password</button></div></form></div>';
    document.body.appendChild(modal);
    modal.querySelector('[data-hd="user-email-field"]').value = auth.email();
    return modal;
  }

  async function changePassword() {
    const current = document.getElementById('hdPwCurrent').value;
    const next = document.getElementById('hdPwNew').value;
    const error = document.getElementById('hdPwError');
    error.textContent = '';
    if (next !== document.getElementById('hdPwConfirm').value) {
      error.textContent = 'The new passwords do not match.';
      return;
    }
    try {
      const r = await api('/api/users/me/password', {
        method: 'POST',
        body: { current_password: current, new_password: next },
      });
      auth.save(r, auth.email());
      window.jQuery('#hdPasswordModal').modal('hide');
      HD.toast('Password changed', 'success');
    } catch (e) {
      error.textContent = e.message;
    }
  }

  HD.actions.on('click', {
    'change-password': () => {
      const modal = passwordModal();
      modal.querySelector('form').reset();
      document.getElementById('hdPwError').textContent = '';
      window.jQuery(modal).modal('show');
    },
  });
  HD.actions.on('submit', { 'change-password': changePassword });

  document.addEventListener('DOMContentLoaded', () => {
    // Old pages have their own logout links with ids; route them all through HD.
    ['logoutBtn', 'logoutBtn2', 'logoutBtnUser'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.setAttribute('data-action', 'logout');
    });
    const sidebar = document.querySelector('.main-sidebar .sidebar');
    if (!sidebar) return;
    renderSidebar(sidebar);
    installStatusPanel(sidebar);
    HD.applyRoleVisibility();
    refreshStatus();
    setInterval(refreshStatus, 30000);
  });

  HD.updateAlertBadges = updateAlertBadges;
})();
