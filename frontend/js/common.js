/*
 * HoneyDash shared front-end helpers (loaded before every page script).
 *
 * Everything the backend returns may contain attacker-controlled text
 * (usernames, passwords, commands, URLs, sensor names...). Rules used across
 * the pages:
 *   - build HTML only with HD.esc() around every dynamic value, or use
 *     textContent;
 *   - never put data into inline event handlers: use data-action="name"
 *     plus data-* attributes, handled by HD.actions (CSP blocks inline JS);
 *   - never make captured URLs clickable: show them with HD.defang().
 */
(function (global) {
  'use strict';

  const TOKEN_KEY = 'hd_token';
  const ROLE_KEY = 'hd_role';
  const EMAIL_KEY = 'hd_email';
  const EXPIRES_KEY = 'hd_expires';
  const RANK = { viewer: 0, analyst: 1, admin: 2 };

  // ── escaping ──────────────────────────────────────────────────────────────
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };

  function esc(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[&<>"'`]/g, (c) => ESC[c]);
  }

  /** Show a captured (malicious) URL as inert text: hxxp://example[.]com/x */
  function defang(url) {
    if (!url) return '';
    return String(url).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  }

  /** Only allow same-origin relative links or http(s) URLs in href attributes. */
  function safeHref(url) {
    try {
      const u = new URL(String(url), location.origin);
      return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : '#';
    } catch (e) {
      return '#';
    }
  }

  /** Allow a value only if it is one of the expected tokens (for CSS classes etc.). */
  function oneOf(value, allowed, fallback) {
    return allowed.includes(value) ? value : fallback;
  }

  function num(value, fallback) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback === undefined ? 0 : fallback;
  }

  // ── session / roles ───────────────────────────────────────────────────────
  const auth = {
    token: () => localStorage.getItem(TOKEN_KEY),
    role: () => localStorage.getItem(ROLE_KEY) || 'viewer',
    email: () => localStorage.getItem(EMAIL_KEY) || '',
    has(minRole) {
      return (RANK[auth.role()] ?? -1) >= (RANK[minRole] ?? 99);
    },
    expired() {
      const exp = Number(localStorage.getItem(EXPIRES_KEY) || 0);
      return !exp || Date.now() > exp;
    },
    save(login, email) {
      localStorage.setItem(TOKEN_KEY, login.access_token);
      localStorage.setItem(ROLE_KEY, login.role);
      localStorage.setItem(EMAIL_KEY, email || '');
      localStorage.setItem(EXPIRES_KEY, String(Date.now() + num(login.expires_in, 3600) * 1000));
    },
    clear() {
      [TOKEN_KEY, ROLE_KEY, EMAIL_KEY, EXPIRES_KEY].forEach((k) => localStorage.removeItem(k));
    },
    logout() {
      auth.clear();
      location.href = 'login.html';
    },
    /** Call at the top of a protected page. Redirects if not allowed. */
    require(minRole) {
      if (!auth.token() || auth.expired()) {
        auth.logout();
        return false;
      }
      if (minRole && !auth.has(minRole)) {
        location.href = 'dashboard.html';
        return false;
      }
      return true;
    },
  };

  // ── API ───────────────────────────────────────────────────────────────────
  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  function errorText(data, status) {
    if (data && typeof data.detail === 'string') return data.detail;
    if (data && Array.isArray(data.detail) && data.detail[0] && data.detail[0].msg) return data.detail[0].msg;
    if (status === 403) return 'Your role does not allow this.';
    if (status === 429) return 'Too many attempts. Try again later.';
    return 'Request failed (HTTP ' + status + ')';
  }

  async function request(path, opts) {
    opts = opts || {};
    const headers = Object.assign({}, opts.headers || {});
    const token = auth.token();
    if (token) headers.Authorization = 'Bearer ' + token;
    let body = opts.body;
    if (body !== undefined && body !== null && !(body instanceof FormData) && typeof body !== 'string') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }
    const response = await fetch(path, Object.assign({}, opts, { headers, body }));
    if (response.status === 401 && token) {
      auth.logout();
      throw new ApiError(401, 'Session expired');
    }
    return response;
  }

  /** fetch JSON; throws ApiError with the server's message on failure. */
  async function api(path, opts) {
    const response = await request(path, opts);
    if (response.status === 204) return null;
    const data = await response.json().catch(() => null);
    if (!response.ok) throw new ApiError(response.status, errorText(data, response.status));
    return data;
  }
  api.raw = request;

  /** Download an authenticated file (e.g. CSV export) without putting the token in the URL. */
  async function download(path, fallbackName) {
    const response = await request(path);
    if (!response.ok) {
      const data = await response.json().catch(() => null);
      throw new ApiError(response.status, errorText(data, response.status));
    }
    const disposition = response.headers.get('content-disposition') || '';
    const match = /filename="?([\w.-]+)"?/.exec(disposition);
    const blob = await response.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = match ? match[1] : fallbackName;
    document.body.appendChild(link);
    link.click();
    setTimeout(() => {
      URL.revokeObjectURL(link.href);
      link.remove();
    }, 1000);
  }

  // ── event delegation (replaces inline onclick=...) ────────────────────────
  const handlers = { click: {}, change: {}, input: {}, submit: {} };

  const actions = {
    /** HD.actions.on('click', {name: (el, event) => ...}) */
    on(type, map) {
      Object.assign(handlers[type], map);
    },
  };

  function dispatch(type, attr) {
    document.addEventListener(type, (event) => {
      const el = event.target.closest && event.target.closest('[' + attr + ']');
      if (!el) return;
      const fn = handlers[type][el.getAttribute(attr)];
      if (!fn) return;
      if (type === 'submit' || el.tagName === 'A') event.preventDefault();
      fn(el, event);
    });
  }
  dispatch('click', 'data-action');
  dispatch('change', 'data-change');
  dispatch('input', 'data-input');
  dispatch('submit', 'data-submit');

  actions.on('click', { logout: () => auth.logout() });

  // ── small UI helpers ──────────────────────────────────────────────────────
  const SEVERITIES = ['low', 'medium', 'high'];
  const SEV_CLASS = { high: 'danger', medium: 'warning', low: 'success' };

  function sevBadge(severity) {
    const s = oneOf(String(severity || '').toLowerCase(), SEVERITIES, 'low');
    return '<span class="badge badge-' + SEV_CLASS[s] + '">' + s.toUpperCase() + '</span>';
  }

  function timeAgo(value) {
    if (!value) return 'never';
    const ts = new Date(value).getTime();
    if (!Number.isFinite(ts)) return 'unknown';
    const s = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  }

  function fmtTime(value) {
    if (!value) return '';
    const d = new Date(value);
    return Number.isFinite(d.getTime()) ? d.toLocaleString() : '';
  }

  function toast(message, type) {
    let box = document.getElementById('hdToasts');
    if (!box) {
      box = document.createElement('div');
      box.id = 'hdToasts';
      box.className = 'hd-toasts';
      document.body.appendChild(box);
    }
    const item = document.createElement('div');
    item.className = 'hd-toast hd-toast-' + oneOf(type, ['success', 'error', 'info', 'warning'], 'info');
    item.textContent = message;
    box.appendChild(item);
    setTimeout(() => item.remove(), 4500);
  }

  /** Hide elements the current role cannot use: <li data-min-role="admin">. */
  function applyRoleVisibility(root) {
    (root || document).querySelectorAll('[data-min-role]').forEach((el) => {
      if (!auth.has(el.getAttribute('data-min-role'))) el.remove();
    });
    document.querySelectorAll('[data-hd="user-email"]').forEach((el) => {
      el.textContent = auth.email() || 'Signed in';
    });
    document.querySelectorAll('[data-hd="user-role"]').forEach((el) => {
      el.textContent = auth.role();
    });
  }

  // ── live feed ─────────────────────────────────────────────────────────────
  /**
   * Connect to /ws. The token is sent as the first message (never in the URL).
   * onMessage(msg) gets every parsed message; onStatus('live'|'down').
   */
  function connectLive(onMessage, onStatus) {
    let delay = 1000;
    let stopped = false;
    let socket = null;
    const status = onStatus || function () {};

    function open() {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      socket = new WebSocket(proto + '//' + location.host + '/ws');
      socket.addEventListener('open', () => {
        socket.send(JSON.stringify({ type: 'auth', token: auth.token() }));
      });
      socket.addEventListener('message', (event) => {
        let msg;
        try {
          msg = JSON.parse(event.data);
        } catch (e) {
          return;
        }
        if (msg.type === 'connected') {
          delay = 1000;
          status('live');
        }
        onMessage(msg);
      });
      socket.addEventListener('close', (event) => {
        status('down');
        if (event.code === 4401) {
          auth.logout();
          return;
        }
        if (!stopped) setTimeout(open, delay);
        delay = Math.min(delay * 2, 30000);
      });
    }
    open();
    return {
      close() {
        stopped = true;
        if (socket) socket.close();
      },
    };
  }

  document.addEventListener('DOMContentLoaded', () => applyRoleVisibility());

  global.HD = {
    esc,
    defang,
    safeHref,
    oneOf,
    num,
    auth,
    api,
    download,
    ApiError,
    actions,
    sevBadge,
    timeAgo,
    fmtTime,
    toast,
    applyRoleVisibility,
    connectLive,
    SEVERITIES,
  };
})(window);
