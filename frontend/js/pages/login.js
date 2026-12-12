(function () {
  'use strict';

  if (HD.auth.token() && !HD.auth.expired()) {
    location.href = 'dashboard.html';
    return;
  }

  const form = document.getElementById('loginForm');
  const btn = document.getElementById('loginBtn');
  const errBox = document.getElementById('loginError');

  function showError(message) {
    errBox.textContent = message;
    errBox.classList.remove('d-none');
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errBox.classList.add('d-none');
    btn.disabled = true;
    btn.textContent = 'Signing in…';
    const email = document.getElementById('loginEmail').value.trim();
    try {
      const response = await fetch('/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: document.getElementById('loginPassword').value }),
      });
      if (response.status === 429) {
        const wait = Math.ceil(HD.num(response.headers.get('Retry-After'), 60) / 60);
        showError('Too many failed attempts. Try again in about ' + wait + ' minute(s).');
        return;
      }
      if (!response.ok) {
        showError('Invalid email or password.');
        return;
      }
      HD.auth.save(await response.json(), email.toLowerCase());
      location.href = 'dashboard.html';
    } catch (err) {
      showError('Cannot reach the server. Is the backend running?');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Sign In';
    }
  });
})();
