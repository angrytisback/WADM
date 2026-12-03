import React, { useState, useEffect, useCallback } from 'react';
import {
  FaUsers,
  FaUserPlus,
  FaKey,
  FaTrash,
  FaSync,
  FaTimes,
  FaUserShield,
  FaTerminal,
  FaFolder,
  FaLock,
  FaUnlock,
  FaSearch,
  FaUserCog
} from 'react-icons/fa';
import type { User, UserRole } from '../types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

interface SystemUser {
  username: string;
  uid: number;
  gid: number;
  comment: string;
  home: string;
  shell: string;
  groups: string[];
  is_system: boolean;
  is_locked: boolean;
}

interface SystemGroup {
  name: string;
  gid: number;
  members: string[];
}

export const UserManagement: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'panel' | 'system'>('panel');

  // WADM Panel Users state
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  // Modals state for Panel Users
  const [showCreateModal, setShowCreateModal] = useState<boolean>(false);
  const [showRoleModal, setShowRoleModal] = useState<User | null>(null);
  const [showPasswordModal, setShowPasswordModal] = useState<User | null>(null);
  const [deleteConfirmUser, setDeleteConfirmUser] = useState<User | null>(null);

  // Form states for Panel Users
  const [createUsername, setCreateUsername] = useState<string>('');
  const [createPassword, setCreatePassword] = useState<string>('');
  const [createRole, setCreateRole] = useState<UserRole>('operator');
  const [newRole, setNewRole] = useState<UserRole>('operator');
  const [newPassword, setNewPassword] = useState<string>('');

  // Linux System Users state
  const [systemUsers, setSystemUsers] = useState<SystemUser[]>([]);
  const [systemGroups, setSystemGroups] = useState<SystemGroup[]>([]);
  const [systemLoading, setSystemLoading] = useState<boolean>(false);
  const [systemFilterHumanOnly, setSystemFilterHumanOnly] = useState<boolean>(true);
  const [systemSearch, setSystemSearch] = useState<string>('');

  // Modals state for System Users
  const [showCreateSysUserModal, setShowCreateSysUserModal] = useState<boolean>(false);
  const [showEditSysUserModal, setShowEditSysUserModal] = useState<SystemUser | null>(null);
  const [deleteConfirmSysUser, setDeleteConfirmSysUser] = useState<SystemUser | null>(null);

  // Form states for System Users
  const [sysUsername, setSysUsername] = useState<string>('');
  const [sysPassword, setSysPassword] = useState<string>('');
  const [sysShell, setSysShell] = useState<string>('/bin/bash');
  const [sysGroups, setSysGroups] = useState<string>('sudo,docker');
  const [sysCreateHome, setSysCreateHome] = useState<boolean>(true);

  // Edit System User Form
  const [editSysShell, setEditSysShell] = useState<string>('/bin/bash');
  const [editSysGroups, setEditSysGroups] = useState<string>('');
  const [editSysPassword, setEditSysPassword] = useState<string>('');
  const [editSysLocked, setEditSysLocked] = useState<boolean>(false);

  const [actionLoading, setActionLoading] = useState<boolean>(false);

  const { user: currentUser } = useAuth();
  const { addToast } = useToast();

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/users');
      if (!res.ok) {
        throw new Error('Failed to load users');
      }
      const data: User[] = await res.json();
      setUsers(data);
    } catch (err) {
      console.error(err);
      addToast('Failed to load panel users', 'error');
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  const fetchSystemUsers = useCallback(async () => {
    setSystemLoading(true);
    try {
      const [uRes, gRes] = await Promise.all([
        fetch('/api/system/users'),
        fetch('/api/system/groups')
      ]);
      if (uRes.ok) {
        const uData: SystemUser[] = await uRes.json();
        setSystemUsers(uData);
      }
      if (gRes.ok) {
        const gData: SystemGroup[] = await gRes.json();
        setSystemGroups(gData);
      }
    } catch (err) {
      console.error(err);
      addToast('Failed to load Linux system users', 'error');
    } finally {
      setSystemLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    fetchUsers();
    fetchSystemUsers();
  }, [fetchUsers, fetchSystemUsers]);

  // Handle Create Panel User
  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!createUsername.trim() || !createPassword.trim()) {
      addToast('Username and password are required', 'warning');
      return;
    }

    setActionLoading(true);
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: createUsername.trim(),
          password: createPassword,
          role: createRole,
        }),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: 'Failed to create user' }));
        throw new Error(err.error || 'Failed to create user');
      }

      addToast(`User ${createUsername} created successfully`, 'success');
      setShowCreateModal(false);
      setCreateUsername('');
      setCreatePassword('');
      setCreateRole('operator');
      fetchUsers();
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to create user', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleUpdateRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showRoleModal) return;

    setActionLoading(true);
    try {
      const res = await fetch(`/api/users/${showRoleModal.id}/role`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: newRole }),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: 'Failed to update role' }));
        throw new Error(err.error || 'Failed to update role');
      }

      addToast(`Role updated for ${showRoleModal.username}`, 'success');
      setShowRoleModal(null);
      fetchUsers();
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to update role', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleUpdatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showPasswordModal) return;
    if (!newPassword.trim()) {
      addToast('Password cannot be empty', 'warning');
      return;
    }

    setActionLoading(true);
    try {
      const res = await fetch(`/api/users/${showPasswordModal.id}/password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: newPassword }),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: 'Failed to reset password' }));
        throw new Error(err.error || 'Failed to reset password');
      }

      addToast(`Password reset for ${showPasswordModal.username}`, 'success');
      setShowPasswordModal(null);
      setNewPassword('');
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to reset password', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteConfirmUser) return;

    setActionLoading(true);
    try {
      const res = await fetch(`/api/users/${deleteConfirmUser.id}`, {
        method: 'DELETE',
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: 'Failed to delete user' }));
        throw new Error(err.error || 'Failed to delete user');
      }

      addToast(`User ${deleteConfirmUser.username} deleted`, 'success');
      setDeleteConfirmUser(null);
      fetchUsers();
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to delete user', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  // Linux System User Handlers
  const handleCreateSystemUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sysUsername.trim()) {
      addToast('Username is required', 'warning');
      return;
    }

    setActionLoading(true);
    try {
      const groupsList = sysGroups.split(',').map(s => s.trim()).filter(Boolean);
      const res = await fetch('/api/system/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: sysUsername.trim(),
          password: sysPassword.trim() || undefined,
          shell: sysShell,
          groups: groupsList,
          create_home: sysCreateHome
        })
      });

      const data = await res.json();
      if (res.ok) {
        addToast(data.message || `System user '${sysUsername}' added`, 'success');
        setShowCreateSysUserModal(false);
        setSysUsername('');
        setSysPassword('');
        fetchSystemUsers();
      } else {
        throw new Error(data.error || 'Failed to create system user');
      }
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to create system user', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleEditSystemUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showEditSysUserModal) return;

    setActionLoading(true);
    try {
      const groupsList = editSysGroups.split(',').map(s => s.trim()).filter(Boolean);
      const res = await fetch(`/api/system/users/${encodeURIComponent(showEditSysUserModal.username)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          shell: editSysShell,
          groups: groupsList,
          locked: editSysLocked,
          password: editSysPassword.trim() || undefined
        })
      });

      const data = await res.json();
      if (res.ok) {
        addToast(data.message || `System user '${showEditSysUserModal.username}' updated`, 'success');
        setShowEditSysUserModal(null);
        setEditSysPassword('');
        fetchSystemUsers();
      } else {
        throw new Error(data.error || 'Failed to update system user');
      }
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to update system user', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteSystemUser = async () => {
    if (!deleteConfirmSysUser) return;

    setActionLoading(true);
    try {
      const res = await fetch(`/api/system/users/${encodeURIComponent(deleteConfirmSysUser.username)}`, {
        method: 'DELETE'
      });
      const data = await res.json();
      if (res.ok) {
        addToast(data.message || `System user '${deleteConfirmSysUser.username}' deleted`, 'success');
        setDeleteConfirmSysUser(null);
        fetchSystemUsers();
      } else {
        throw new Error(data.error || 'Failed to delete system user');
      }
    } catch (err) {
      addToast(err instanceof Error ? err.message : 'Failed to delete system user', 'error');
    } finally {
      setActionLoading(false);
    }
  };

  const getRoleBadge = (role: UserRole) => {
    let color = '#38bdf8';
    let bg = 'rgba(56, 189, 248, 0.15)';
    if (role === 'admin') {
      color = '#f87171';
      bg = 'rgba(248, 113, 113, 0.15)';
    } else if (role === 'operator') {
      color = '#fbbf24';
      bg = 'rgba(251, 191, 36, 0.15)';
    }
    return (
      <span style={{
        padding: '0.2rem 0.6rem',
        borderRadius: '9999px',
        fontSize: '0.75rem',
        fontWeight: 600,
        textTransform: 'uppercase',
        letterSpacing: '0.05em',
        background: bg,
        color: color,
        border: `1px solid ${color}40`,
      }}>
        {role}
      </span>
    );
  };

  const filteredSystemUsers = systemUsers.filter(u => {
    if (systemFilterHumanOnly && u.is_system) return false;
    if (systemSearch.trim()) {
      const s = systemSearch.toLowerCase();
      return u.username.toLowerCase().includes(s) || u.comment.toLowerCase().includes(s) || u.shell.toLowerCase().includes(s);
    }
    return true;
  });


  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', height: '100%' }}>
      {/* Top Header Card */}
      <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <FaUsers style={{ fontSize: '1.5rem', color: 'var(--accent-color)' }} />
            <div>
              <h3 style={{ fontSize: '1.25rem', fontWeight: 700, margin: 0 }}>User & Access Management</h3>
              <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: '2px 0 0 0' }}>
                Manage WADM web panel users and Linux system users (/etc/passwd)
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>

            <button
              className="btn-secondary"
              onClick={() => { fetchUsers(); fetchSystemUsers(); }}
              disabled={loading || systemLoading}
              style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.5rem 0.8rem' }}
            >
              <FaSync className={loading || systemLoading ? 'animate-spin' : ''} /> Yenile
            </button>
            {activeTab === 'panel' ? (
              <button
                className="btn-primary"
                onClick={() => setShowCreateModal(true)}
                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.5rem 1rem' }}
              >
                <FaUserPlus /> Add Panel User
              </button>
            ) : (
              <button
                className="btn-primary"
                onClick={() => setShowCreateSysUserModal(true)}
                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.5rem 1rem' }}
              >
                <FaUserPlus /> Add Linux User
              </button>
            )}
          </div>
        </div>

        {/* Tab Switcher */}
        <div style={{ display: 'flex', gap: '0.5rem', marginTop: '1.25rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
          <button
            onClick={() => setActiveTab('panel')}
            style={{
              padding: '0.5rem 1.25rem',
              borderRadius: '8px',
              border: 'none',
              cursor: 'pointer',
              fontWeight: 600,
              fontSize: '0.9rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              background: activeTab === 'panel' ? 'var(--accent-color)' : 'transparent',
              color: activeTab === 'panel' ? '#fff' : 'var(--text-secondary)',
              transition: 'all 0.2s'
            }}
          >
            <FaUserShield /> WADM Panel Users ({users.length})
          </button>
          <button
            onClick={() => setActiveTab('system')}
            style={{
              padding: '0.5rem 1.25rem',
              borderRadius: '8px',
              border: 'none',
              cursor: 'pointer',
              fontWeight: 600,
              fontSize: '0.9rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              background: activeTab === 'system' ? 'var(--accent-color)' : 'transparent',
              color: activeTab === 'system' ? '#fff' : 'var(--text-secondary)',
              transition: 'all 0.2s'
            }}
          >
            <FaTerminal /> Linux System Users ({systemUsers.length}) {systemGroups.length > 0 && `• ${systemGroups.length} Groups`}
          </button>
        </div>
      </div>

      {/* TAB 1: WADM PANEL USERS */}
      {activeTab === 'panel' && (
        <div className="glass-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', borderRadius: '12px', overflow: 'hidden' }}>
          <div style={{ overflowX: 'auto', flex: 1 }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--glass-border)', background: 'rgba(255, 255, 255, 0.02)' }}>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>ID</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Username</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Role</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Created</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600, textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary)' }}>
                      <FaSync className="animate-spin" style={{ fontSize: '1.5rem', marginBottom: '0.5rem' }} />
                      <div>Loading users...</div>
                    </td>
                  </tr>
                ) : users.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary)' }}>
                      No panel users found.
                    </td>
                  </tr>
                ) : (
                  users.map((u) => {
                    const isCurrent = currentUser?.username === u.username;
                    return (
                      <tr
                        key={u.id}
                        style={{
                          borderBottom: '1px solid rgba(255, 255, 255, 0.05)',
                          transition: 'background 0.2s',
                        }}
                        onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(255, 255, 255, 0.03)')}
                        onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
                      >
                        <td style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>
                          #{u.id}
                        </td>
                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{u.username}</span>
                            {isCurrent && (
                              <span style={{ fontSize: '0.7rem', padding: '1px 6px', borderRadius: '4px', background: 'rgba(56, 189, 248, 0.2)', color: '#38bdf8' }}>
                                Siz (Aktif)
                              </span>
                            )}
                            {u.username === 'korgan' && (
                              <span style={{ fontSize: '0.7rem', padding: '1px 6px', borderRadius: '4px', background: 'rgba(139, 92, 246, 0.2)', color: '#a78bfa' }}>
                                Custom User
                              </span>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '0.75rem 1rem' }}>
                          {getRoleBadge(u.role)}
                        </td>
                        <td style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)' }}>
                          {new Date(u.created_at).toLocaleString()}
                        </td>
                        <td style={{ padding: '0.75rem 1rem', textAlign: 'right' }}>
                          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                            <button
                              className="btn-secondary"
                              onClick={() => { setShowRoleModal(u); setNewRole(u.role); }}
                              style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                              title="Change Role"
                            >
                              <FaUserShield /> Role
                            </button>
                            <button
                              className="btn-secondary"
                              onClick={() => { setShowPasswordModal(u); setNewPassword(''); }}
                              style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                              title="Reset Password"
                            >
                              <FaKey /> Password
                            </button>
                            <button
                              className="btn-secondary"
                              disabled={isCurrent}
                              onClick={() => setDeleteConfirmUser(u)}
                              style={{
                                padding: '0.35rem 0.6rem',
                                fontSize: '0.75rem',
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.3rem',
                                color: isCurrent ? 'var(--text-secondary)' : '#ef4444',
                                borderColor: isCurrent ? undefined : 'rgba(239, 68, 68, 0.3)',
                                opacity: isCurrent ? 0.4 : 1,
                                cursor: isCurrent ? 'not-allowed' : 'pointer'
                              }}
                              title={isCurrent ? "You cannot delete the account you are signed in with" : "Delete User"}
                            >
                              <FaTrash />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: LINUX OS SYSTEM USERS */}
      {activeTab === 'system' && (
        <div className="glass-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', borderRadius: '12px', overflow: 'hidden' }}>
          {/* Filter Bar */}
          <div style={{
            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
            padding: '0.75rem 1rem', borderBottom: '1px solid var(--glass-border)',
            background: 'rgba(0,0,0,0.15)', flexWrap: 'wrap', gap: '0.75rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(255,255,255,0.05)', borderRadius: '6px', padding: '0.3rem 0.75rem', width: '280px' }}>
              <FaSearch style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }} />
              <input
                type="text"
                placeholder="Search system users or shells..."
                value={systemSearch}
                onChange={e => setSystemSearch(e.target.value)}
                style={{ background: 'transparent', border: 'none', color: '#fff', fontSize: '0.85rem', width: '100%', outline: 'none' }}
              />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={systemFilterHumanOnly}
                  onChange={e => setSystemFilterHumanOnly(e.target.checked)}
                />
                Real users only (UID ≥ 1000)
              </label>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                Showing: <strong>{filteredSystemUsers.length}</strong> / {systemUsers.length}
              </span>
            </div>
          </div>

          <div style={{ overflowX: 'auto', flex: 1 }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--glass-border)', background: 'rgba(255, 255, 255, 0.02)' }}>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>User</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>UID / GID</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Ev Dizini (Home)</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Kabuk (Shell)</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Gruplar</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Durum</th>
                  <th style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary)', fontWeight: 600, textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {systemLoading ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary)' }}>
                      <FaSync className="animate-spin" style={{ fontSize: '1.5rem', marginBottom: '0.5rem' }} />
                      <div>Scanning system users...</div>
                    </td>
                  </tr>
                ) : filteredSystemUsers.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary)' }}>
                      No system users match the filter.
                    </td>
                  </tr>
                ) : (
                  filteredSystemUsers.map((su) => {
                    const isRoot = su.uid === 0;
                    return (
                      <tr
                        key={su.username}
                        style={{
                          borderBottom: '1px solid rgba(255, 255, 255, 0.05)',
                          transition: 'background 0.2s',
                        }}
                        onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(255, 255, 255, 0.03)')}
                        onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
                      >
                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <span style={{ fontWeight: 600, color: isRoot ? '#f87171' : 'var(--text-primary)' }}>
                              {su.username}
                            </span>
                            {su.username === 'korgan' && (
                              <span style={{ fontSize: '0.7rem', padding: '1px 6px', borderRadius: '4px', background: 'rgba(139, 92, 246, 0.2)', color: '#a78bfa' }}>
                                Target User
                              </span>
                            )}
                            {su.comment && (
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>({su.comment})</span>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '0.75rem 1rem', fontFamily: 'monospace', color: 'var(--text-secondary)' }}>
                          {su.uid} : {su.gid}
                        </td>
                        <td style={{ padding: '0.75rem 1rem', fontFamily: 'monospace', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                            <FaFolder style={{ opacity: 0.5 }} /> {su.home}
                          </div>
                        </td>
                        <td style={{ padding: '0.75rem 1rem', fontFamily: 'monospace', fontSize: '0.8rem' }}>
                          <span style={{
                            padding: '2px 6px', borderRadius: '4px',
                            background: su.shell.includes('nologin') ? 'rgba(239, 68, 68, 0.1)' : 'rgba(56, 189, 248, 0.1)',
                            color: su.shell.includes('nologin') ? 'var(--text-secondary)' : '#38bdf8'
                          }}>
                            {su.shell}
                          </span>
                        </td>
                        <td style={{ padding: '0.75rem 1rem' }}>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem', maxWidth: '250px' }}>
                            {su.groups.length > 0 ? (
                              su.groups.slice(0, 4).map(g => (
                                <span key={g} style={{
                                  fontSize: '0.7rem', padding: '1px 5px', borderRadius: '3px',
                                  background: g === 'sudo' || g === 'wheel' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(255, 255, 255, 0.08)',
                                  color: g === 'sudo' || g === 'wheel' ? '#fca5a5' : '#cbd5e1'
                                }}>
                                  {g}
                                </span>
                              ))
                            ) : (
                              <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem' }}>-</span>
                            )}
                            {su.groups.length > 4 && (
                              <span style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>+{su.groups.length - 4}</span>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '0.75rem 1rem' }}>
                          {su.is_locked ? (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', color: '#f87171', fontSize: '0.75rem' }}>
                              <FaLock /> Kilitli
                            </span>
                          ) : (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', color: '#34d399', fontSize: '0.75rem' }}>
                              <FaUnlock /> Aktif
                            </span>
                          )}
                        </td>
                        <td style={{ padding: '0.75rem 1rem', textAlign: 'right' }}>
                          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                            <button
                              className="btn-secondary"
                              onClick={() => {
                                setShowEditSysUserModal(su);
                                setEditSysShell(su.shell);
                                setEditSysGroups(su.groups.join(', '));
                                setEditSysLocked(su.is_locked);
                                setEditSysPassword('');
                              }}
                              style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}
                              title="Edit User"
                            >
                              <FaUserCog /> Edit
                            </button>
                            <button
                              className="btn-secondary"
                              disabled={isRoot}
                              onClick={() => setDeleteConfirmSysUser(su)}
                              style={{
                                padding: '0.35rem 0.6rem',
                                fontSize: '0.75rem',
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.3rem',
                                color: isRoot ? 'var(--text-secondary)' : '#ef4444',
                                opacity: isRoot ? 0.4 : 1,
                                cursor: isRoot ? 'not-allowed' : 'pointer'
                              }}
                              title={isRoot ? "The root user cannot be deleted" : "Delete User"}
                            >
                              <FaTrash />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* CREATE PANEL USER MODAL */}
      {showCreateModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '400px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Add New Panel User</h3>
              <button onClick={() => setShowCreateModal(false)} style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <FaTimes />
              </button>
            </div>
            <form onSubmit={handleCreateUser} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Username</label>
                <input
                  type="text"
                  required
                  value={createUsername}
                  onChange={(e) => setCreateUsername(e.target.value)}
                  placeholder="e.g. korgan"
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Password</label>
                <input
                  type="password"
                  required
                  value={createPassword}
                  onChange={(e) => setCreatePassword(e.target.value)}
                  minLength={12}
                  placeholder="En az 12 karakter..."
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Role</label>
                <select
                  value={createRole}
                  onChange={(e) => setCreateRole(e.target.value as UserRole)}
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                >
                  <option value="viewer" style={{ background: '#1e293b' }}>Viewer (Read-only)</option>
                  <option value="operator" style={{ background: '#1e293b' }}>Operator (Servis, Docker, Yedek)</option>
                  <option value="admin" style={{ background: '#1e293b' }}>Admin (Full access, Terminal, Firewall)</option>
                </select>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-secondary" onClick={() => setShowCreateModal(false)} disabled={actionLoading}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={actionLoading}>
                  {actionLoading ? 'Creating...' : 'Create Account'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CREATE LINUX SYSTEM USER MODAL */}
      {showCreateSysUserModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '440px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Add New Linux System User</h3>
              <button onClick={() => setShowCreateSysUserModal(false)} style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <FaTimes />
              </button>
            </div>
            <form onSubmit={handleCreateSystemUser} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Username</label>
                <input
                  type="text"
                  required
                  value={sysUsername}
                  onChange={(e) => setSysUsername(e.target.value)}
                  placeholder="e.g. korgan"
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Password (optional)</label>
                <input
                  type="password"
                  value={sysPassword}
                  onChange={(e) => setSysPassword(e.target.value)}
                  placeholder="User password..."
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Login Shell</label>
                <select
                  value={sysShell}
                  onChange={(e) => setSysShell(e.target.value)}
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                >
                  <option value="/bin/bash" style={{ background: '#1e293b' }}>/bin/bash (Standart)</option>
                  <option value="/bin/zsh" style={{ background: '#1e293b' }}>/bin/zsh</option>
                  <option value="/bin/sh" style={{ background: '#1e293b' }}>/bin/sh</option>
                  <option value="/usr/bin/nologin" style={{ background: '#1e293b' }}>/usr/bin/nologin (Service account / no shell)</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Secondary Groups (comma-separated)</label>
                <input
                  type="text"
                  value={sysGroups}
                  onChange={(e) => setSysGroups(e.target.value)}
                  placeholder="e.g. sudo,docker,wheel"
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.85rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={sysCreateHome}
                  onChange={e => setSysCreateHome(e.target.checked)}
                />
                /home/{sysUsername || 'user'} automatically create the home directory (-m)
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-secondary" onClick={() => setShowCreateSysUserModal(false)} disabled={actionLoading}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={actionLoading}>
                  {actionLoading ? 'Adding...' : 'Add User to System'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EDIT LINUX SYSTEM USER MODAL */}
      {showEditSysUserModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '440px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>
                Edit User: {showEditSysUserModal.username}
              </h3>
              <button onClick={() => setShowEditSysUserModal(null)} style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <FaTimes />
              </button>
            </div>
            <form onSubmit={handleEditSystemUser} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Kabuk (Shell)</label>
                <select
                  value={editSysShell}
                  onChange={(e) => setEditSysShell(e.target.value)}
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                >
                  <option value="/bin/bash" style={{ background: '#1e293b' }}>/bin/bash</option>
                  <option value="/bin/zsh" style={{ background: '#1e293b' }}>/bin/zsh</option>
                  <option value="/bin/sh" style={{ background: '#1e293b' }}>/bin/sh</option>
                  <option value="/usr/bin/nologin" style={{ background: '#1e293b' }}>/usr/bin/nologin</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Groups (comma-separated)</label>
                <input
                  type="text"
                  value={editSysGroups}
                  onChange={(e) => setEditSysGroups(e.target.value)}
                  placeholder="e.g. sudo,docker"
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Set New Password (optional)</label>
                <input
                  type="password"
                  value={editSysPassword}
                  onChange={(e) => setEditSysPassword(e.target.value)}
                  placeholder="Enter a new password to change it..."
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.85rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={editSysLocked}
                  onChange={e => setEditSysLocked(e.target.checked)}
                />
                Lock account (block login)
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-secondary" onClick={() => setShowEditSysUserModal(null)} disabled={actionLoading}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={actionLoading}>
                  {actionLoading ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* DELETE LINUX SYSTEM USER MODAL */}
      {deleteConfirmSysUser && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '400px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700, color: '#ef4444' }}>Delete System User</h3>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: '1rem 0' }}>
              <strong style={{ color: '#fff' }}>{deleteConfirmSysUser.username}</strong> and its home directory will be permanently deleted. Are you sure?
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button className="btn-secondary" onClick={() => setDeleteConfirmSysUser(null)} disabled={actionLoading}>
                Cancel
              </button>
              <button
                className="btn-primary"
                onClick={handleDeleteSystemUser}
                disabled={actionLoading}
                style={{ background: '#ef4444', borderColor: '#ef4444' }}
              >
                {actionLoading ? 'Deleting...' : 'Delete User'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Change Role Modal (Panel) */}
      {showRoleModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '380px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Update Role: {showRoleModal.username}</h3>
              <button onClick={() => setShowRoleModal(null)} style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <FaTimes />
              </button>
            </div>
            <form onSubmit={handleUpdateRole} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Select Role</label>
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as UserRole)}
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                >
                  <option value="viewer" style={{ background: '#1e293b' }}>Viewer (Read-only)</option>
                  <option value="operator" style={{ background: '#1e293b' }}>Operator (Servis, Docker, Yedek)</option>
                  <option value="admin" style={{ background: '#1e293b' }}>Admin (Tam Yetki)</option>
                </select>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-secondary" onClick={() => setShowRoleModal(null)} disabled={actionLoading}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={actionLoading}>
                  {actionLoading ? 'Saving...' : 'Update Role'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reset Password Modal (Panel) */}
      {showPasswordModal && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '380px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.25rem' }}>
              <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>Reset Password: {showPasswordModal.username}</h3>
              <button onClick={() => setShowPasswordModal(null)} style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                <FaTimes />
              </button>
            </div>
            <form onSubmit={handleUpdatePassword} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>
                <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>New Password</label>
                <input
                  type="password"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  minLength={12}
                  placeholder="En az 12 karakter..."
                  style={{ width: '100%', padding: '0.5rem', borderRadius: '6px', background: 'rgba(255, 255, 255, 0.05)', border: '1px solid var(--glass-border)', color: '#fff' }}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '0.5rem' }}>
                <button type="button" className="btn-secondary" onClick={() => setShowPasswordModal(null)} disabled={actionLoading}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={actionLoading}>
                  {actionLoading ? 'Saving...' : 'Update Password'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal (Panel) */}
      {deleteConfirmUser && (
        <div style={{
          position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
          background: 'rgba(0, 0, 0, 0.75)', backdropFilter: 'blur(4px)',
          display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000
        }}>
          <div className="glass-panel" style={{ width: '380px', maxWidth: '90%', borderRadius: '12px', padding: '1.5rem', background: '#0f172a' }}>
            <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700, color: '#ef4444' }}>Delete Panel Account</h3>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', margin: '1rem 0' }}>
              <strong style={{ color: '#fff' }}>{deleteConfirmUser.username}</strong> will be permanently deleted. Are you sure?
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button className="btn-secondary" onClick={() => setDeleteConfirmUser(null)} disabled={actionLoading}>
                Cancel
              </button>
              <button
                className="btn-primary"
                onClick={handleDeleteUser}
                disabled={actionLoading}
                style={{ background: '#ef4444', borderColor: '#ef4444' }}
              >
                {actionLoading ? 'Deleting...' : 'Delete User'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default UserManagement;
