import React, { useState, useEffect, useCallback, useId, useRef } from 'react';
import type { FormEvent } from 'react';
import {
    FaUsers, FaBan, FaUnlock, FaCheckCircle,
    FaSync, FaSearch, FaFingerprint, FaSignInAlt,
    FaShieldAlt, FaChevronLeft, FaChevronRight
} from 'react-icons/fa';
import {
    adminListUsers,
    adminBanUser,
    adminUnbanUser,
    unlockKorganUser,
    KorganApiError,
    StepUpCancelledError
} from '../../api/korgan';
import { useKorganAuth } from '../../context/KorganAuthContext';
import type { AdminUserItemResponse } from '../../types/korgan';
import { isWebAuthnSupported } from '../../utils/webauthn';
import ProblemAlert from './ProblemAlert';

const STATUS_BADGE_STYLES: Record<string, { background: string; color: string }> = {
    active: { background: 'rgba(34, 197, 94, 0.2)', color: '#22c55e' },
    suspended: { background: 'rgba(239, 68, 68, 0.2)', color: '#ef4444' },
    unverified: { background: 'rgba(245, 158, 11, 0.2)', color: '#fbbf24' },
    pending_deletion: { background: 'rgba(249, 115, 22, 0.2)', color: '#fb923c' },
    deactivated: { background: 'rgba(148, 163, 184, 0.18)', color: '#94a3b8' },
};

const ROLE_BADGE_STYLES: Record<string, { background: string; color: string }> = {
    superadmin: { background: 'rgba(168, 85, 247, 0.2)', color: '#c084fc' },
    admin: { background: 'rgba(56, 189, 248, 0.2)', color: '#38bdf8' },
    user: { background: 'rgba(148, 163, 184, 0.12)', color: '#94a3b8' },
};

interface BanUserDialogProps {
    target: AdminUserItemResponse;
    reason: string;
    onReasonChange: (value: string) => void;
    busy: boolean;
    error: unknown;
    onCancel: () => void;
    onConfirm: () => Promise<void>;
}

function BanUserDialog({
    target,
    reason,
    onReasonChange,
    busy,
    error,
    onCancel,
    onConfirm,
}: BanUserDialogProps) {
    const dialogRef = useRef<HTMLDialogElement | null>(null);
    const settledRef = useRef<boolean>(false);
    const titleId = useId();
    const reasonId = useId();

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        settledRef.current = false;
        if (!dialog.open) {
            dialog.showModal();
        }
        return () => {
            settledRef.current = true;
            if (dialog.open) {
                dialog.close();
            }
        };
    }, []);

    const handleSubmit = (e: FormEvent) => {
        e.preventDefault();
        void onConfirm();
    };

    return (
        <dialog
            ref={dialogRef}
            className="korgan-modal glass-panel"
            aria-labelledby={titleId}
            {...({ closedby: 'closerequest' } as Record<string, string>)}
            onCancel={(e) => {
                e.preventDefault();
                if (!busy) {
                    settledRef.current = true;
                    onCancel();
                }
            }}
            onClose={() => {
                if (!settledRef.current && !busy && !dialogRef.current?.open) {
                    settledRef.current = true;
                    onCancel();
                }
            }}
        >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <h1
                    id={titleId}
                    style={{
                        margin: 0,
                        fontSize: '1.2rem',
                        color: '#ef4444',
                        background: 'none',
                        WebkitTextFillColor: '#ef4444',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.5rem',
                    }}
                >
                    <FaBan aria-hidden="true" />
                    <span>Confirm Ban</span>
                </h1>
                <p style={{ fontSize: '0.88rem', color: 'var(--text-secondary, #94a3b8)', margin: 0 }}>
                    Are you sure you want to suspend access for <strong>{target.email}</strong>? Their active sessions will be terminated.
                </p>

                <ProblemAlert error={error} />

                <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                        <label
                            htmlFor={reasonId}
                            style={{ fontSize: '0.82rem', color: 'var(--text-secondary, #94a3b8)' }}
                        >
                            Ban Reason (Optional):
                        </label>
                        <input
                            id={reasonId}
                            type="text"
                            name="reason"
                            className="input-field"
                            placeholder="e.g. Terms of Service violation"
                            value={reason}
                            onChange={(e) => onReasonChange(e.target.value)}
                            disabled={busy}
                        />
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            autoFocus
                            onClick={onCancel}
                            disabled={busy}
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            className="btn-primary danger"
                            disabled={busy}
                        >
                            {busy ? 'Banning...' : 'Confirm Ban'}
                        </button>
                    </div>
                </form>
            </div>
        </dialog>
    );
}

export const KorganUsersAdmin: React.FC = () => {
    const {
        login,
        verifyMfa,
        loginWithPasskey,
        mfaPending,
        clearMfaPending,
        clearError,
        executeWithStepUp,
    } = useKorganAuth();

    const [users, setUsers] = useState<AdminUserItemResponse[]>([]);
    const [total, setTotal] = useState<number>(0);
    const [page, setPage] = useState<number>(1);
    const [perPage, setPerPage] = useState<number>(10);
    const [loading, setLoading] = useState<boolean>(true);
    const [listError, setListError] = useState<unknown>(null);
    const [actionError, setActionError] = useState<unknown>(null);
    const [successMessage, setSuccessMessage] = useState<string | null>(null);
    const [actionLoading, setActionLoading] = useState<string | null>(null);
    const [searchQuery, setSearchQuery] = useState<string>('');
    const [statusFilter, setStatusFilter] = useState<string>('all');

    // Ban modal state
    const [banTarget, setBanTarget] = useState<AdminUserItemResponse | null>(null);
    const [banReason, setBanReason] = useState<string>('');
    const [banError, setBanError] = useState<unknown>(null);

    // Inline Korgan admin login state (for dual-session WADM-only admins)
    const [authEmail, setAuthEmail] = useState<string>('');
    const [authPassword, setAuthPassword] = useState<string>('');
    const [mfaCode, setMfaCode] = useState<string>('');
    const [authBusy, setAuthBusy] = useState<boolean>(false);
    const [authError, setAuthError] = useState<unknown>(null);

    const mountedRef = useRef<boolean>(true);
    const fetchSeqRef = useRef<number>(0);

    const searchId = useId();
    const statusFilterId = useId();
    const perPageId = useId();
    const loginEmailId = useId();
    const loginPasswordId = useId();
    const loginMfaId = useId();

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
            fetchSeqRef.current += 1;
        };
    }, []);

    const fetchUsers = useCallback(async (targetPage: number, targetPerPage: number = perPage) => {
        const seq = ++fetchSeqRef.current;
        setLoading(true);
        setListError(null);
        try {
            const res = await adminListUsers({ page: targetPage, per_page: targetPerPage });
            if (!mountedRef.current || seq !== fetchSeqRef.current) return;
            setUsers(res.items || []);
            setTotal(res.total || 0);
            setPage(res.page || targetPage);
        } catch (err) {
            if (!mountedRef.current || seq !== fetchSeqRef.current) return;
            setListError(err);
        } finally {
            if (mountedRef.current && seq === fetchSeqRef.current) {
                setLoading(false);
            }
        }
    }, [perPage]);

    useEffect(() => {
        void fetchUsers(1, perPage);
    }, [fetchUsers, perPage]);

    const closeBanModal = () => {
        setBanTarget(null);
        setBanReason('');
        setBanError(null);
    };

    const handleBan = async () => {
        if (!banTarget) return;
        const target = banTarget;
        const trimmedReason = banReason.trim();
        setActionLoading(target.id);
        setBanError(null);
        setActionError(null);
        setSuccessMessage(null);
        try {
            await executeWithStepUp(
                () => adminBanUser(target.id, trimmedReason ? { reason: trimmedReason } : undefined),
                `Re-authenticate to ban Korgan user ${target.email}.`
            );
            closeBanModal();
            setSuccessMessage(`Banned user ${target.email}.`);
            await fetchUsers(page, perPage);
        } catch (err) {
            if (err instanceof StepUpCancelledError) {
                return;
            }
            setBanError(err);
        } finally {
            if (mountedRef.current) {
                setActionLoading(null);
            }
        }
    };

    const handleUnban = async (user: AdminUserItemResponse) => {
        setActionLoading(user.id);
        setActionError(null);
        setSuccessMessage(null);
        try {
            await executeWithStepUp(
                () => adminUnbanUser(user.id),
                `Re-authenticate to unban Korgan user ${user.email}.`
            );
            setSuccessMessage(`Unbanned user ${user.email}.`);
            await fetchUsers(page, perPage);
        } catch (err) {
            if (err instanceof StepUpCancelledError) {
                return;
            }
            setActionError(err);
        } finally {
            if (mountedRef.current) {
                setActionLoading(null);
            }
        }
    };

    const handleUnlock = async (user: AdminUserItemResponse) => {
        setActionLoading(user.id);
        setActionError(null);
        setSuccessMessage(null);
        try {
            const res = await unlockKorganUser(user.id);
            setSuccessMessage(`Unlocked account ${res.email || user.email}.`);
            await fetchUsers(page, perPage);
        } catch (err) {
            setActionError(err);
        } finally {
            if (mountedRef.current) {
                setActionLoading(null);
            }
        }
    };

    const handleInlineLogin = async (e: FormEvent) => {
        e.preventDefault();
        setAuthBusy(true);
        setAuthError(null);
        clearError();
        try {
            if (mfaPending) {
                await verifyMfa(mfaCode.trim());
                setMfaCode('');
                setAuthPassword('');
                await fetchUsers(1, perPage);
                return;
            }
            const outcome = await login(authEmail.trim(), authPassword);
            if (outcome === 'authenticated') {
                setAuthPassword('');
                await fetchUsers(1, perPage);
            }
        } catch (err) {
            setAuthError(err);
        } finally {
            if (mountedRef.current) {
                setAuthBusy(false);
            }
        }
    };

    const handleInlinePasskey = async () => {
        setAuthBusy(true);
        setAuthError(null);
        clearError();
        try {
            await loginWithPasskey();
            await fetchUsers(1, perPage);
        } catch (err) {
            setAuthError(err);
        } finally {
            if (mountedRef.current) {
                setAuthBusy(false);
            }
        }
    };

    const filteredUsers = users.filter((u) => {
        if (statusFilter !== 'all' && u.status !== statusFilter) {
            return false;
        }
        if (!searchQuery) return true;
        const q = searchQuery.toLowerCase();
        return (
            u.email.toLowerCase().includes(q) ||
            (u.username && u.username.toLowerCase().includes(q)) ||
            u.id.toLowerCase().includes(q)
        );
    });

    const isFiltered = Boolean(searchQuery) || statusFilter !== 'all';
    const totalPages = Math.max(1, Math.ceil(total / perPage));
    const needsKorganAdminLogin =
        listError instanceof KorganApiError &&
        (listError.status === 401 || (listError.status === 403 && !listError.isStepUpRequired));

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', width: '100%' }}>
            {/* Header section */}
            <div className="glass-panel" style={{ padding: '1.5rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                <div>
                    <h2 style={{ fontSize: '1.4rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        <FaUsers style={{ color: 'var(--accent-color, #38bdf8)' }} aria-hidden="true" />
                        <span>Korgan IAM Users</span>
                    </h2>
                    <p style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.85rem', margin: '0.25rem 0 0' }}>
                        Enterprise identity management, user status, account unlocking, and access revocation.
                    </p>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                    <div style={{ position: 'relative' }}>
                        <label htmlFor={searchId} className="visually-hidden">
                            Filter users on current page
                        </label>
                        <FaSearch
                            aria-hidden="true"
                            style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-secondary, #94a3b8)', fontSize: '0.85rem' }}
                        />
                        <input
                            id={searchId}
                            type="search"
                            placeholder="Filter users..."
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            style={{
                                padding: '0.45rem 0.75rem 0.45rem 2rem',
                                borderRadius: '8px',
                                border: '1px solid var(--glass-border, rgba(255,255,255,0.1))',
                                background: 'rgba(15, 23, 42, 0.6)',
                                color: 'var(--text-primary, #fff)',
                                fontSize: '0.85rem'
                            }}
                        />
                    </div>
                    <div>
                        <label htmlFor={statusFilterId} className="visually-hidden">
                            Filter by account status
                        </label>
                        <select
                            id={statusFilterId}
                            value={statusFilter}
                            onChange={(e) => setStatusFilter(e.target.value)}
                            style={{
                                padding: '0.45rem 0.65rem',
                                borderRadius: '8px',
                                border: '1px solid var(--glass-border, rgba(255,255,255,0.1))',
                                background: 'rgba(15, 23, 42, 0.6)',
                                color: 'var(--text-primary, #fff)',
                                fontSize: '0.85rem'
                            }}
                        >
                            <option value="all">All statuses</option>
                            <option value="active">Active</option>
                            <option value="suspended">Suspended</option>
                            <option value="unverified">Unverified</option>
                            <option value="deactivated">Deactivated</option>
                            <option value="pending_deletion">Pending deletion</option>
                        </select>
                    </div>
                    <div>
                        <label htmlFor={perPageId} className="visually-hidden">
                            Rows per page
                        </label>
                        <select
                            id={perPageId}
                            value={perPage}
                            onChange={(e) => setPerPage(Number(e.target.value))}
                            style={{
                                padding: '0.45rem 0.65rem',
                                borderRadius: '8px',
                                border: '1px solid var(--glass-border, rgba(255,255,255,0.1))',
                                background: 'rgba(15, 23, 42, 0.6)',
                                color: 'var(--text-primary, #fff)',
                                fontSize: '0.85rem'
                            }}
                        >
                            <option value={10}>10 / page</option>
                            <option value={20}>20 / page</option>
                            <option value={50}>50 / page</option>
                            <option value={100}>100 / page</option>
                        </select>
                    </div>
                    <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => void fetchUsers(page, perPage)}
                        disabled={loading}
                    >
                        <FaSync className={loading ? 'spin' : ''} aria-hidden="true" />
                        <span>Refresh</span>
                    </button>
                </div>
            </div>

            {/* Feedback banners */}
            {successMessage && (
                <div
                    role="status"
                    aria-live="polite"
                    className="glass-panel"
                    style={{
                        padding: '0.9rem 1rem',
                        borderLeft: '4px solid #22c55e',
                        background: 'rgba(34, 197, 94, 0.1)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.75rem',
                    }}
                >
                    <FaCheckCircle style={{ color: '#22c55e', flexShrink: 0 }} aria-hidden="true" />
                    <span style={{ fontSize: '0.9rem', color: '#86efac' }}>{successMessage}</span>
                </div>
            )}

            <ProblemAlert error={listError} />
            <ProblemAlert error={actionError} />

            {/* Inline Korgan Admin Session sign-in card when WADM admin lacks a Korgan admin/superadmin session */}
            {needsKorganAdminLogin && (
                <section
                    aria-label="Korgan Admin Session Required"
                    className="glass-panel"
                    style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem', maxWidth: '480px' }}
                >
                    <div>
                        <h3 style={{ margin: 0, fontSize: '1.1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <FaSignInAlt style={{ color: 'var(--accent-color, #38bdf8)' }} aria-hidden="true" />
                            <span>Korgan Admin Session Required</span>
                        </h3>
                        <p style={{ margin: '0.35rem 0 0', fontSize: '0.85rem', color: 'var(--text-secondary, #94a3b8)' }}>
                            Sign in with a Korgan administrator or superadmin account to manage IAM users.
                        </p>
                    </div>

                    <ProblemAlert error={authError} />

                    <form onSubmit={handleInlineLogin} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
                        {!mfaPending ? (
                            <>
                                <div>
                                    <label
                                        htmlFor={loginEmailId}
                                        style={{ display: 'block', marginBottom: '0.35rem', fontSize: '0.82rem', color: 'var(--text-secondary, #94a3b8)' }}
                                    >
                                        Korgan Admin Email
                                    </label>
                                    <input
                                        id={loginEmailId}
                                        name="korgan_admin_email"
                                        type="email"
                                        className="input-field"
                                        autoComplete="username"
                                        autoCorrect="off"
                                        autoCapitalize="none"
                                        spellCheck={false}
                                        required
                                        value={authEmail}
                                        onChange={(e) => setAuthEmail(e.target.value)}
                                        placeholder="superadmin@example.com"
                                    />
                                </div>
                                <div>
                                    <label
                                        htmlFor={loginPasswordId}
                                        style={{ display: 'block', marginBottom: '0.35rem', fontSize: '0.82rem', color: 'var(--text-secondary, #94a3b8)' }}
                                    >
                                        Password
                                    </label>
                                    <input
                                        id={loginPasswordId}
                                        name="korgan_admin_password"
                                        type="password"
                                        className="input-field"
                                        autoComplete="current-password"
                                        required
                                        value={authPassword}
                                        onChange={(e) => setAuthPassword(e.target.value)}
                                        placeholder="Korgan password"
                                    />
                                </div>
                                <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
                                    <button type="submit" className="btn-primary" disabled={authBusy}>
                                        {authBusy ? 'Signing in...' : 'Sign In to Korgan'}
                                    </button>
                                    {isWebAuthnSupported() && (
                                        <button
                                            type="button"
                                            className="btn-secondary"
                                            onClick={() => void handleInlinePasskey()}
                                            disabled={authBusy}
                                        >
                                            <FaFingerprint aria-hidden="true" />
                                            <span>Sign in with Passkey</span>
                                        </button>
                                    )}
                                </div>
                            </>
                        ) : (
                            <>
                                <div>
                                    <label
                                        htmlFor={loginMfaId}
                                        style={{ display: 'block', marginBottom: '0.35rem', fontSize: '0.82rem', color: 'var(--text-secondary, #94a3b8)' }}
                                    >
                                        MFA / Backup Code
                                    </label>
                                    <input
                                        id={loginMfaId}
                                        name="korgan_admin_mfa"
                                        type="text"
                                        className="input-field"
                                        autoComplete="one-time-code"
                                        autoCorrect="off"
                                        autoCapitalize="none"
                                        spellCheck={false}
                                        maxLength={8}
                                        required
                                        value={mfaCode}
                                        onChange={(e) => setMfaCode(e.target.value)}
                                        placeholder="6-digit TOTP or 8-char backup code"
                                    />
                                </div>
                                <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
                                    <button type="submit" className="btn-primary" disabled={authBusy}>
                                        {authBusy ? 'Verifying...' : 'Verify MFA Code'}
                                    </button>
                                    <button
                                        type="button"
                                        className="btn-secondary"
                                        onClick={() => {
                                            clearMfaPending();
                                            setMfaCode('');
                                            setAuthError(null);
                                        }}
                                        disabled={authBusy}
                                    >
                                        Back
                                    </button>
                                </div>
                            </>
                        )}
                    </form>
                </section>
            )}

            {/* Users table */}
            <div className="glass-panel" style={{ padding: '0.5rem' }}>
                <div tabIndex={0} role="region" aria-label="Korgan IAM users" className="table-wrapper">
                    <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                        <caption className="visually-hidden">Korgan IAM Users</caption>
                        <thead>
                            <tr style={{ borderBottom: '1px solid var(--glass-border, rgba(255,255,255,0.1))', color: 'var(--text-secondary, #94a3b8)' }}>
                                <th scope="col" style={{ padding: '0.75rem 1rem' }}>User / Email</th>
                                <th scope="col" style={{ padding: '0.75rem 1rem' }}>Status</th>
                                <th scope="col" style={{ padding: '0.75rem 1rem' }}>Role</th>
                                <th scope="col" style={{ padding: '0.75rem 1rem' }}>Security</th>
                                <th scope="col" style={{ padding: '0.75rem 1rem' }}>Created</th>
                                <th scope="col" style={{ padding: '0.75rem 1rem', textAlign: 'right' }}>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {loading && users.length === 0 ? (
                                <tr>
                                    <td colSpan={6} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                        <div className="spinner" style={{ margin: '0 auto 0.5rem', display: 'block' }} />
                                        Loading Korgan users...
                                    </td>
                                </tr>
                            ) : filteredUsers.length === 0 ? (
                                <tr>
                                    <td colSpan={6} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                        {isFiltered ? 'No users found matching current filters.' : 'No users found.'}
                                    </td>
                                </tr>
                            ) : (
                                filteredUsers.map((u) => {
                                    const isActionInProgress = actionLoading === u.id;
                                    const isSuspended = u.status === 'suspended';
                                    const statusStyle = STATUS_BADGE_STYLES[u.status] ?? STATUS_BADGE_STYLES.deactivated;
                                    const roleStyle = ROLE_BADGE_STYLES[u.role] ?? ROLE_BADGE_STYLES.user;
                                    return (
                                        <tr key={u.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                                            <td style={{ padding: '0.75rem 1rem' }}>
                                                <div style={{ display: 'flex', flexDirection: 'column' }}>
                                                    <span style={{ fontWeight: 600, color: 'var(--text-primary, #fff)' }}>{u.email}</span>
                                                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                                        {u.username ? `@${u.username}` : u.id}
                                                    </span>
                                                </div>
                                            </td>
                                            <td style={{ padding: '0.75rem 1rem' }}>
                                                <span style={{
                                                    padding: '0.2rem 0.5rem',
                                                    borderRadius: '4px',
                                                    fontSize: '0.75rem',
                                                    fontWeight: 600,
                                                    background: statusStyle.background,
                                                    color: statusStyle.color
                                                }}>
                                                    {u.status}
                                                </span>
                                            </td>
                                            <td style={{ padding: '0.75rem 1rem' }}>
                                                <span style={{
                                                    padding: '0.2rem 0.5rem',
                                                    borderRadius: '4px',
                                                    fontSize: '0.75rem',
                                                    fontWeight: 600,
                                                    background: roleStyle.background,
                                                    color: roleStyle.color
                                                }}>
                                                    {u.role}
                                                </span>
                                            </td>
                                            <td style={{ padding: '0.75rem 1rem' }}>
                                                <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                                                    {u.email_verified && (
                                                        <span title="Email Verified" aria-label="Email Verified" style={{ color: '#22c55e', display: 'inline-flex', alignItems: 'center' }}>
                                                            <FaCheckCircle aria-hidden="true" />
                                                            <span className="visually-hidden">Email Verified</span>
                                                        </span>
                                                    )}
                                                    {u.mfa_enabled && (
                                                        <span title="MFA Enabled" aria-label="MFA Enabled" style={{ color: '#38bdf8', display: 'inline-flex', alignItems: 'center' }}>
                                                            <FaShieldAlt aria-hidden="true" />
                                                            <span className="visually-hidden">MFA Enabled</span>
                                                        </span>
                                                    )}
                                                    {!u.email_verified && !u.mfa_enabled && (
                                                        <span style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.75rem' }}>-</span>
                                                    )}
                                                </div>
                                            </td>
                                            <td style={{ padding: '0.75rem 1rem', color: 'var(--text-secondary, #94a3b8)', fontSize: '0.8rem' }}>
                                                {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}
                                            </td>
                                            <td style={{ padding: '0.75rem 1rem', textAlign: 'right' }}>
                                                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                                                    <button
                                                        type="button"
                                                        className="btn-secondary"
                                                        aria-label={`Unlock user ${u.email}`}
                                                        onClick={() => void handleUnlock(u)}
                                                        disabled={isActionInProgress}
                                                        title="Clear login lockout & rate limit"
                                                        style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', borderRadius: '6px' }}
                                                    >
                                                        <FaUnlock aria-hidden="true" /> Unlock
                                                    </button>
                                                    {isSuspended ? (
                                                        <button
                                                            type="button"
                                                            className="btn-secondary"
                                                            aria-label={`Unban user ${u.email}`}
                                                            onClick={() => void handleUnban(u)}
                                                            disabled={isActionInProgress}
                                                            style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', borderRadius: '6px', color: '#22c55e' }}
                                                        >
                                                            Unban
                                                        </button>
                                                    ) : (
                                                        <button
                                                            type="button"
                                                            className="btn-secondary"
                                                            aria-label={`Ban user ${u.email}`}
                                                            onClick={() => {
                                                                setBanError(null);
                                                                setBanReason('');
                                                                setBanTarget(u);
                                                            }}
                                                            disabled={isActionInProgress}
                                                            style={{ padding: '0.35rem 0.6rem', fontSize: '0.75rem', borderRadius: '6px', color: '#ef4444' }}
                                                        >
                                                            <FaBan aria-hidden="true" /> Ban
                                                        </button>
                                                    )}
                                                </div>
                                            </td>
                                        </tr>
                                    );
                                })
                            )}
                        </tbody>
                    </table>
                </div>

                {/* Pagination */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '1rem', borderTop: '1px solid var(--glass-border, rgba(255,255,255,0.05))', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}>
                        {isFiltered
                            ? `Showing ${filteredUsers.length} of ${users.length} loaded (${total} total) users`
                            : `Showing ${users.length} of ${total} users`}
                    </span>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            aria-label="Previous Page"
                            onClick={() => {
                                const prev = Math.max(1, page - 1);
                                void fetchUsers(prev, perPage);
                            }}
                            disabled={page <= 1 || loading}
                            style={{ padding: '0.35rem 0.6rem', borderRadius: '6px' }}
                        >
                            <FaChevronLeft aria-hidden="true" />
                        </button>
                        <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}>
                            Page {page} of {totalPages}
                        </span>
                        <button
                            type="button"
                            className="btn-secondary"
                            aria-label="Next Page"
                            onClick={() => {
                                const next = Math.min(totalPages, page + 1);
                                void fetchUsers(next, perPage);
                            }}
                            disabled={page >= totalPages || loading}
                            style={{ padding: '0.35rem 0.6rem', borderRadius: '6px' }}
                        >
                            <FaChevronRight aria-hidden="true" />
                        </button>
                    </div>
                </div>
            </div>

            {/* Ban Confirmation Native <dialog> Modal */}
            {banTarget && (
                <BanUserDialog
                    target={banTarget}
                    reason={banReason}
                    onReasonChange={setBanReason}
                    busy={actionLoading === banTarget.id}
                    error={banError}
                    onCancel={closeBanModal}
                    onConfirm={handleBan}
                />
            )}
        </div>
    );
};

export default KorganUsersAdmin;
