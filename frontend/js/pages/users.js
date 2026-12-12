(function () {
  'use strict';
  const { esc, api, actions } = HD;
  if (!HD.auth.require('admin')) return;

  const ROLES = ['admin', 'analyst', 'viewer'];
  let allUsers = [];
  let myUserId = null;
  let pendingDeleteId = null;

  const $id = (id) => document.getElementById(id);

  function roleBadge(role) {
    const r = HD.oneOf(role, ROLES, 'viewer');
    return '<span class="role-' + r + '">' + r.toUpperCase() + '</span>';
  }

  function statusBadge(active) {
    return active
      ? '<span class="status-active"><i class="fas fa-circle mr-1" style="font-size:8px"></i>Active</span>'
      : '<span class="status-inactive"><i class="fas fa-circle mr-1" style="font-size:8px"></i>Inactive</span>';
  }

  function tableMessage(text, cls) {
    $id('usersTableBody').innerHTML =
      '<tr><td colspan="7" class="text-center py-3 ' + cls + '">' + esc(text) + '</td></tr>';
  }

  async function loadUsers() {
    try {
      const [me, users] = await Promise.all([api('/api/users/me'), api('/api/users')]);
      myUserId = me.id;
      allUsers = users;
    } catch (e) {
      tableMessage('Failed to load users: ' + e.message, 'text-danger');
      return;
    }
    $id('statTotal').textContent = allUsers.length;
    $id('statAdmins').textContent = allUsers.filter((u) => u.role === 'admin').length;
    $id('statAnalysts').textContent = allUsers.filter((u) => u.role === 'analyst').length;
    $id('statViewers').textContent = allUsers.filter((u) => u.role === 'viewer').length;

    if (!allUsers.length) {
      tableMessage('No users found', 'text-muted');
      return;
    }
    $id('usersTableBody').innerHTML = allUsers
      .map((u) => {
        const isSelf = u.id === myUserId;
        const created = u.created_at ? new Date(u.created_at).toLocaleDateString() : '—';
        const id = HD.num(u.id);
        return (
          '<tr>' +
          '<td>' + id + '</td>' +
          '<td><strong>' + esc(u.full_name || '—') + '</strong>' +
          (isSelf ? ' <span class="badge badge-warning" style="font-size:9px">You</span>' : '') + '</td>' +
          '<td style="font-size:12px"><code>' + esc(u.email) + '</code></td>' +
          '<td>' + roleBadge(u.role) + '</td>' +
          '<td>' + statusBadge(u.is_active) + '</td>' +
          '<td style="font-size:11px;color:#6c757d">' + esc(created) + '</td>' +
          '<td>' +
          '<button class="btn btn-xs btn-info py-0 px-1 mr-1" data-action="edit-user" data-id="' + id + '" title="Edit"><i class="fas fa-edit"></i></button>' +
          '<button class="btn btn-xs btn-danger py-0 px-1" data-action="delete-user" data-id="' + id + '"' +
          (isSelf ? ' disabled title="You cannot delete your own account"' : ' title="Delete"') +
          '><i class="fas fa-trash"></i></button>' +
          '</td></tr>'
        );
      })
      .join('');
  }

  function showModalError(message) {
    const el = $id('userModalError');
    el.textContent = message;
    el.style.display = message ? '' : 'none';
  }

  function openAddModal() {
    $id('userModalTitle').textContent = 'Add New User';
    $id('editUserId').value = '';
    $id('userEmail').value = '';
    $id('userEmail').disabled = false;
    $id('userFullName').value = '';
    $id('userRole').value = 'analyst';
    $id('userPassword').value = '';
    $id('passwordLabel').textContent = 'Password (at least 10 characters)';
    $id('passwordHint').style.display = 'none';
    $id('activeToggleGroup').style.display = 'none';
    showModalError('');
    $('#userModal').modal('show');
  }

  function openEditModal(userId) {
    const u = allUsers.find((x) => x.id === userId);
    if (!u) return;
    $id('userModalTitle').textContent = 'Edit User';
    $id('editUserId').value = String(userId);
    $id('userEmail').value = u.email;
    $id('userEmail').disabled = true;
    $id('userFullName').value = u.full_name || '';
    $id('userRole').value = HD.oneOf(u.role, ROLES, 'viewer');
    $id('userPassword').value = '';
    $id('passwordLabel').textContent = 'New Password';
    $id('passwordHint').style.display = '';
    $id('activeToggleGroup').style.display = '';
    $id('userActive').checked = !!u.is_active;
    showModalError('');
    $('#userModal').modal('show');
  }

  async function saveUser() {
    showModalError('');
    const userId = $id('editUserId').value;
    const email = $id('userEmail').value.trim();
    const fullName = $id('userFullName').value.trim();
    const role = $id('userRole').value;
    const password = $id('userPassword').value;

    if (!userId && !email) return showModalError('Email is required');
    if (!userId && !password) return showModalError('Password is required for new users');

    const btn = $id('userModalSaveBtn');
    btn.disabled = true;
    try {
      if (userId) {
        const body = { role, is_active: $id('userActive').checked, full_name: fullName || null };
        if (password) body.password = password;
        await api('/api/users/' + encodeURIComponent(userId), { method: 'PUT', body });
      } else {
        await api('/api/users', { method: 'POST', body: { email, role, password, full_name: fullName || null } });
      }
      $('#userModal').modal('hide');
      HD.toast('User saved', 'success');
      await loadUsers();
    } catch (e) {
      showModalError(e.message);
    } finally {
      btn.disabled = false;
    }
  }

  function openDeleteModal(userId) {
    const u = allUsers.find((x) => x.id === userId);
    if (!u) return;
    pendingDeleteId = userId;
    $id('deleteUserName').textContent = u.full_name || u.email;
    $('#deleteModal').modal('show');
  }

  async function confirmDelete() {
    if (!pendingDeleteId) return;
    const btn = $id('confirmDeleteBtn');
    btn.disabled = true;
    try {
      await api('/api/users/' + encodeURIComponent(pendingDeleteId), { method: 'DELETE' });
      $('#deleteModal').modal('hide');
      HD.toast('User deleted', 'success');
      await loadUsers();
    } catch (e) {
      HD.toast('Delete failed: ' + e.message, 'error');
    } finally {
      btn.disabled = false;
      pendingDeleteId = null;
    }
  }

  actions.on('click', {
    'add-user': openAddModal,
    'reload-users': loadUsers,
    'save-user': saveUser,
    'confirm-delete-user': confirmDelete,
    'edit-user': (el) => openEditModal(Number(el.dataset.id)),
    'delete-user': (el) => openDeleteModal(Number(el.dataset.id)),
  });

  loadUsers();
})();
