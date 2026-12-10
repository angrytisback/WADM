import { useCallback, useEffect, useId, useState } from 'react';
import type { FormEvent } from 'react';
import {
    FaCheck,
    FaCopy,
    FaDownload,
    FaExclamationTriangle,
    FaEye,
    FaEyeSlash,
    FaFingerprint,
    FaKey,
    FaLaptop,
    FaShieldAlt,
    FaTrash,
    FaUser,
} from 'react-icons/fa';
import * as korganApi from '../../api/korgan';
import { StepUpCancelledError } from '../../api/korgan';
import { useKorganAuth } from '../../context/KorganAuthContext';
import { useModal } from '../../context/ModalContext';
import type {
    PasskeyItemResponse,
    SessionResponse,
    TotpSetupResponse,
    UserDataExportResponse,
} from '../../types/korgan';
import {
    createPasskeyCredential,
    isWebAuthnSupported,
    signalUnknownPasskeyCredential,
} from '../../utils/webauthn';
import ProblemAlert from './ProblemAlert';

export default function AccountSecurity() {
    const { confirm } = useModal();
    const {
        user,
        pendingDeletion,
        refreshProfile,
        refreshSession,
        scheduleDeletion,
        cancelDeletion,
        executeWithStepUp,
    } = useKorganAuth();

    const [statusBanner, setStatusBanner] = useState<string | null>(null);

    // Profile state
    const [username, setUsername] = useState<string>(user?.username ?? '');
    const [profileSaving, setProfileSaving] = useState(false);
    const [profileError, setProfileError] = useState<unknown>(null);

    // Password change state
    const [currentPassword, setCurrentPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [showCurPwd, setShowCurPwd] = useState(false);
    const [showNewPwd, setShowNewPwd] = useState(false);
    const [passwordSaving, setPasswordSaving] = useState(false);
    const [passwordError, setPasswordError] = useState<unknown>(null);

    // TOTP / MFA state
    const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
    const [totpCode, setTotpCode] = useState('');
    const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
    const [mfaBusy, setMfaBusy] = useState(false);
    const [mfaError, setMfaError] = useState<unknown>(null);
    const [showDisableMfa, setShowDisableMfa] = useState(false);
    const [disableMfaPassword, setDisableMfaPassword] = useState('');
    const [disableMfaError, setDisableMfaError] = useState<unknown>(null);

    // Passkeys state
    const [passkeys, setPasskeys] = useState<PasskeyItemResponse[]>([]);
    const [passkeyName, setPasskeyName] = useState('');
    const [passkeyBusy, setPasskeyBusy] = useState(false);
    const [passkeyError, setPasskeyError] = useState<unknown>(null);

    // Sessions state
    const [sessions, setSessions] = useState<SessionResponse[]>([]);
    const [sessionsBusy, setSessionsBusy] = useState(false);
    const [sessionsError, setSessionsError] = useState<unknown>(null);

    // KVKK Export & Deletion state
    const [lastExport, setLastExport] = useState<UserDataExportResponse | null>(null);
    const [privacyBusy, setPrivacyBusy] = useState(false);
    const [privacyError, setPrivacyError] = useState<unknown>(null);
    const [cancelDeletionBusy, setCancelDeletionBusy] = useState(false);

    const usernameId = useId();
    const curPwdId = useId();
    const newPwdId = useId();
    const totpCodeId = useId();
    const disableMfaPwdId = useId();
    const passkeyNameId = useId();

    useEffect(() => {
        setUsername(user?.username ?? '');
    }, [user?.username]);

    const loadSecurityLists = useCallback(async () => {
        if (pendingDeletion || user?.status === 'pending_deletion') {
            return;
        }
        try {
            const [pkList, sessList] = await Promise.all([
                korganApi.listPasskeys().catch(() => [] as PasskeyItemResponse[]),
                korganApi.listSessions({ limit: 20, offset: 0 }).catch(() => [] as SessionResponse[]),
            ]);
            setPasskeys(pkList);
            setSessions(sessList);
        } catch {
            // Non-fatal background load
        }
    }, [pendingDeletion, user?.status]);

    useEffect(() => {
        loadSecurityLists();
    }, [loadSecurityLists]);

    // 1. Cancel Pending Deletion
    const handleCancelDeletion = async () => {
        setCancelDeletionBusy(true);
        setPrivacyError(null);
        try {
            await cancelDeletion();
            setStatusBanner('Account deletion has been cancelled. Your account is active again.');
            await loadSecurityLists();
        } catch (err) {
            setPrivacyError(err);
        } finally {
            setCancelDeletionBusy(false);
        }
    };

    // 2. Profile Save (<form noValidate> so invalid usernames reach PATCH /api/v1/users/me -> 422)
    const handleProfileSave = async (e: FormEvent) => {
        e.preventDefault();
        setProfileSaving(true);
        setProfileError(null);
        setStatusBanner(null);
        try {
            await korganApi.updateProfile({
                username: username.trim() === '' ? null : username.trim(),
            });
            await refreshProfile();
            setStatusBanner('Profile updated successfully.');
        } catch (err) {
            setProfileError(err);
        } finally {
            setProfileSaving(false);
        }
    };

    // 3. Change Password (StepUpUser)
    const handlePasswordChange = async (e: FormEvent) => {
        e.preventDefault();
        setPasswordSaving(true);
        setPasswordError(null);
        setStatusBanner(null);
        try {
            const res = await executeWithStepUp(
                () =>
                    korganApi.changePassword({
                        current_password: currentPassword,
                        new_password: newPassword,
                    }),
                'Step-up authentication is required to change your password.'
            );
            setCurrentPassword('');
            setNewPassword('');
            setStatusBanner(res.message || 'Password updated successfully.');
            await loadSecurityLists();
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setPasswordError(err);
            }
        } finally {
            setPasswordSaving(false);
        }
    };

    // 4. MFA Setup / Enable / Disable
    const handleSetupTotp = async () => {
        setMfaBusy(true);
        setMfaError(null);
        setStatusBanner(null);
        try {
            const setup = await executeWithStepUp(
                () => korganApi.setupMfa(),
                'Step-up authentication is required to configure 2FA.'
            );
            setTotpSetup(setup);
            setTotpCode('');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setMfaError(err);
            }
        } finally {
            setMfaBusy(false);
        }
    };

    const handleEnableTotp = async (e: FormEvent) => {
        e.preventDefault();
        setMfaBusy(true);
        setMfaError(null);
        setStatusBanner(null);
        try {
            const res = await executeWithStepUp(
                () => korganApi.enableMfa(totpCode.trim()),
                'Step-up authentication is required to enable 2FA.'
            );
            setBackupCodes(res.backup_codes);
            setTotpSetup(null);
            setTotpCode('');
            // Refresh cookie so __Host-access_token acquires "mfa" amr claim immediately
            await refreshSession();
            await refreshProfile();
            setStatusBanner('Two-factor authentication enabled. Save your backup codes securely.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setMfaError(err);
            }
        } finally {
            setMfaBusy(false);
        }
    };

    const handleDisableMfa = async (e: FormEvent) => {
        e.preventDefault();
        setMfaBusy(true);
        setDisableMfaError(null);
        setStatusBanner(null);
        try {
            const res = await executeWithStepUp(
                () => korganApi.disableMfa(disableMfaPassword),
                'Step-up authentication is required to disable 2FA.'
            );
            setDisableMfaPassword('');
            setShowDisableMfa(false);
            setBackupCodes(null);
            await refreshProfile();
            setStatusBanner(res.message || 'Two-factor authentication disabled.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setDisableMfaError(err);
            }
        } finally {
            setMfaBusy(false);
        }
    };

    const copyText = async (text: string, notice: string) => {
        try {
            await navigator.clipboard.writeText(text);
            setStatusBanner(notice);
        } catch {
            setStatusBanner('Clipboard copy unavailable in this browser context.');
        }
    };

    const downloadBackupCodes = (codes: string[]) => {
        const blob = new Blob([codes.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'korgan-backup-codes.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    };

    // 5. Passkeys (direct Add Passkey & Delete)
    const handleAddPasskey = async () => {
        setPasskeyBusy(true);
        setPasskeyError(null);
        setStatusBanner(null);
        try {
            await executeWithStepUp(async () => {
                const start = await korganApi.startPasskeyRegistration();
                const { credential, rpId } = await createPasskeyCredential(start.options);
                try {
                    return await korganApi.finishPasskeyRegistration({
                        challenge_id: start.challenge_id,
                        name: passkeyName.trim() || undefined,
                        credential,
                    });
                } catch (err) {
                    await signalUnknownPasskeyCredential(rpId, credential.id);
                    throw err;
                }
            }, 'Step-up authentication is required to register a passkey.');
            setPasskeyName('');
            const updated = await korganApi.listPasskeys();
            setPasskeys(updated);
            setStatusBanner('Passkey registered successfully.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setPasskeyError(err);
            }
        } finally {
            setPasskeyBusy(false);
        }
    };

    const handleDeletePasskey = async (id: string) => {
        setPasskeyBusy(true);
        setPasskeyError(null);
        setStatusBanner(null);
        try {
            await executeWithStepUp(
                () => korganApi.deletePasskey(id),
                'Step-up authentication is required to delete a passkey.'
            );
            const updated = await korganApi.listPasskeys();
            setPasskeys(updated);
            setStatusBanner('Passkey deleted.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setPasskeyError(err);
            }
        } finally {
            setPasskeyBusy(false);
        }
    };

    // 6. Active Sessions
    const handleRevokeAllOthers = async () => {
        setSessionsBusy(true);
        setSessionsError(null);
        setStatusBanner(null);
        try {
            await executeWithStepUp(
                () => korganApi.revokeAllOtherSessions(),
                'Step-up authentication is required to revoke other active sessions.'
            );
            const updated = await korganApi.listSessions({ limit: 20, offset: 0 });
            setSessions(updated);
            setStatusBanner('All other sessions have been signed out.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setSessionsError(err);
            }
        } finally {
            setSessionsBusy(false);
        }
    };

    const handleRevokeOne = async (id: string) => {
        setSessionsBusy(true);
        setSessionsError(null);
        setStatusBanner(null);
        try {
            await korganApi.revokeSession(id);
            const updated = await korganApi.listSessions({ limit: 20, offset: 0 });
            setSessions(updated);
            setStatusBanner('Session revoked.');
        } catch (err) {
            setSessionsError(err);
        } finally {
            setSessionsBusy(false);
        }
    };

    // 7. KVKK Export & Account Deletion
    const handleExportData = async () => {
        setPrivacyBusy(true);
        setPrivacyError(null);
        setStatusBanner(null);
        try {
            const exportPayload = await executeWithStepUp(
                () => korganApi.exportUserData(),
                'Step-up authentication is required to export your personal data.'
            );
            setLastExport(exportPayload);
            const blob = new Blob([JSON.stringify(exportPayload, null, 2)], {
                type: 'application/json;charset=utf-8',
            });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `korgan-data-export-${exportPayload.profile.id}.json`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
            setStatusBanner('Personal data export downloaded.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setPrivacyError(err);
            }
        } finally {
            setPrivacyBusy(false);
        }
    };

    const handleScheduleDeletion = async () => {
        const ok = await confirm({
            title: 'Schedule Account Deletion',
            message: 'Your account will be scheduled for permanent deletion after a 30-day grace period. You can cancel deletion during this window. Are you sure?',
            type: 'danger',
            confirmText: 'Schedule Deletion',
        });
        if (!ok) return;

        setPrivacyBusy(true);
        setPrivacyError(null);
        setStatusBanner(null);
        try {
            await executeWithStepUp(
                () => scheduleDeletion(),
                'Step-up authentication is required to schedule account deletion.'
            );
            setStatusBanner('Account deletion has been scheduled.');
        } catch (err) {
            if (!(err instanceof StepUpCancelledError)) {
                setPrivacyError(err);
            }
        } finally {
            setPrivacyBusy(false);
        }
    };

    const isPendingDeletion = pendingDeletion !== null || user?.status === 'pending_deletion';
    const webAuthnSupported = isWebAuthnSupported();

    return (
        <div className="korgan-section-stack">
            <div aria-live="polite" role="status">
                {statusBanner && (
                    <div
                        style={{
                            padding: '0.85rem 1rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(52, 211, 153, 0.12)',
                            border: '1px solid rgba(52, 211, 153, 0.35)',
                            color: '#a7f3d0',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.55rem',
                            fontSize: '0.9rem',
                        }}
                    >
                        <FaCheck />
                        <span>{statusBanner}</span>
                    </div>
                )}
            </div>

            {/* 1. Pending Deletion Banner */}
            {isPendingDeletion && (
                <section
                    className="glass-panel"
                    role="status"
                    style={{
                        padding: '1.35rem',
                        border: '1px solid rgba(251, 191, 36, 0.5)',
                        background: 'rgba(251, 191, 36, 0.08)',
                        display: 'flex',
                        flexWrap: 'wrap',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: '1rem',
                    }}
                >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--warning)', fontWeight: 700 }}>
                            <FaExclamationTriangle />
                            <span>Account deletion scheduled (Pending Deletion)</span>
                        </div>
                        <div style={{ fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
                            {pendingDeletion
                                ? `Scheduled for ${new Date(pendingDeletion.deletion_scheduled_at).toLocaleString()} (${pendingDeletion.grace_days}-day grace period).`
                                : 'Your account is currently in the deletion grace period.'}
                        </div>
                    </div>
                    <button
                        type="button"
                        className="btn-primary"
                        disabled={cancelDeletionBusy}
                        onClick={handleCancelDeletion}
                    >
                        {cancelDeletionBusy ? 'Restoring...' : 'Cancel Deletion'}
                    </button>
                </section>
            )}

            {/* 2. Profile Section */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                        <FaUser style={{ color: 'var(--accent-color)' }} />
                        <span>Profile</span>
                    </h3>
                    {user && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                            <span className={`badge ${user.status === 'active' ? 'success' : 'warning'}`}>
                                {user.status}
                            </span>
                            <span className={`badge ${user.mfa_enabled ? 'success' : 'neutral'}`}>
                                {user.mfa_enabled ? 'MFA Enabled' : 'MFA Disabled'}
                            </span>
                        </div>
                    )}
                </div>

                {user && (
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.75rem', fontSize: '0.88rem' }}>
                        <div>
                            <span style={{ color: 'var(--text-secondary)' }}>Email: </span>
                            <strong>{user.email}</strong>
                        </div>
                        <div>
                            <span style={{ color: 'var(--text-secondary)' }}>Created: </span>
                            <span>{new Date(user.created_at).toLocaleString()}</span>
                        </div>
                    </div>
                )}

                <ProblemAlert error={profileError} id="korgan-username-err" />

                <form
                    noValidate
                    onSubmit={handleProfileSave}
                    style={{ display: 'flex', flexWrap: 'wrap', gap: '0.85rem', alignItems: 'flex-end' }}
                >
                    <div style={{ flex: '1 1 260px' }}>
                        <label
                            htmlFor={usernameId}
                            style={{ display: 'block', marginBottom: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}
                        >
                            Username
                        </label>
                        <input
                            id={usernameId}
                            name="username"
                            type="text"
                            className="input-field"
                            value={username}
                            onChange={(e) => setUsername(e.target.value)}
                            autoComplete="username"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            aria-describedby="korgan-username-help korgan-username-err"
                            placeholder="3–30 alphanumeric characters or _"
                        />
                        <div id="korgan-username-help" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '0.3rem' }}>
                            3–30 ASCII letters, digits, or underscores. Leave blank to clear.
                        </div>
                    </div>
                    <button type="submit" className="btn-primary" disabled={profileSaving}>
                        {profileSaving ? 'Saving...' : 'Save Profile'}
                    </button>
                </form>
            </section>

            {/* 3. Change Password Section */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                    <FaKey style={{ color: 'var(--accent-color)' }} />
                    <span>Change Password</span>
                </h3>

                <ProblemAlert error={passwordError} />

                <form
                    noValidate
                    onSubmit={handlePasswordChange}
                    style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}
                >
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '0.9rem' }}>
                        <div>
                            <label
                                htmlFor={curPwdId}
                                style={{ display: 'block', marginBottom: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}
                            >
                                Current Password
                            </label>
                            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                                <input
                                    id={curPwdId}
                                    name="current_password"
                                    type={showCurPwd ? 'text' : 'password'}
                                    className="input-field"
                                    value={currentPassword}
                                    onChange={(e) => setCurrentPassword(e.target.value)}
                                    autoComplete="current-password"
                                    required
                                    style={{ paddingRight: '2.75rem' }}
                                />
                                <button
                                    type="button"
                                    aria-pressed={showCurPwd}
                                    aria-label={showCurPwd ? 'Hide current password' : 'Show current password'}
                                    onClick={() => setShowCurPwd((v) => !v)}
                                    style={{
                                        position: 'absolute',
                                        right: '0.5rem',
                                        background: 'transparent',
                                        border: 'none',
                                        color: 'var(--text-secondary)',
                                        cursor: 'pointer',
                                        padding: '0.35rem',
                                    }}
                                >
                                    {showCurPwd ? <FaEyeSlash /> : <FaEye />}
                                </button>
                            </div>
                        </div>

                        <div>
                            <label
                                htmlFor={newPwdId}
                                style={{ display: 'block', marginBottom: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}
                            >
                                New Password
                            </label>
                            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                                <input
                                    id={newPwdId}
                                    name="new_password"
                                    type={showNewPwd ? 'text' : 'password'}
                                    className="input-field"
                                    value={newPassword}
                                    onChange={(e) => setNewPassword(e.target.value)}
                                    autoComplete="new-password"
                                    required
                                    style={{ paddingRight: '2.75rem' }}
                                />
                                <button
                                    type="button"
                                    aria-pressed={showNewPwd}
                                    aria-label={showNewPwd ? 'Hide new password' : 'Show new password'}
                                    onClick={() => setShowNewPwd((v) => !v)}
                                    style={{
                                        position: 'absolute',
                                        right: '0.5rem',
                                        background: 'transparent',
                                        border: 'none',
                                        color: 'var(--text-secondary)',
                                        cursor: 'pointer',
                                        padding: '0.35rem',
                                    }}
                                >
                                    {showNewPwd ? <FaEyeSlash /> : <FaEye />}
                                </button>
                            </div>
                        </div>
                    </div>

                    <div>
                        <button type="submit" className="btn-primary" disabled={passwordSaving}>
                            {passwordSaving ? 'Updating Password...' : 'Change Password'}
                        </button>
                    </div>
                </form>
            </section>

            {/* 4. Two-Factor Authentication (TOTP Wizard + Backup Codes + Disable MFA) */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                        <FaShieldAlt style={{ color: 'var(--accent-color)' }} />
                        <span>Two-Factor Authentication (TOTP)</span>
                    </h3>
                    {!user?.mfa_enabled && !totpSetup && (
                        <button type="button" className="btn-primary" disabled={mfaBusy} onClick={handleSetupTotp}>
                            {mfaBusy ? 'Starting...' : 'Enable 2FA (TOTP)'}
                        </button>
                    )}
                    {user?.mfa_enabled && !totpSetup && (
                        <button
                            type="button"
                            className="btn-sm danger"
                            onClick={() => {
                                setShowDisableMfa((v) => !v);
                                setDisableMfaError(null);
                            }}
                        >
                            Disable MFA
                        </button>
                    )}
                </div>

                <ProblemAlert error={mfaError} />

                {totpSetup && (
                    <div
                        style={{
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '1rem',
                            padding: '1rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(255, 255, 255, 0.03)',
                            border: '1px solid var(--glass-border)',
                        }}
                    >
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.25rem', alignItems: 'center' }}>
                            <img
                                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpSetup.qr_code_svg)}`}
                                alt="TOTP Authenticator QR Code"
                                width={192}
                                height={192}
                                style={{
                                    background: '#ffffff',
                                    padding: '8px',
                                    borderRadius: '8px',
                                    display: 'block',
                                    boxSizing: 'border-box',
                                }}
                            />
                            <div style={{ flex: '1 1 240px', display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                                <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>
                                    Scan this QR code with your authenticator app, or enter the secret key manually:
                                </div>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                                    <code
                                        style={{
                                            padding: '0.45rem 0.65rem',
                                            borderRadius: '6px',
                                            background: 'rgba(0, 0, 0, 0.35)',
                                            fontFamily: 'monospace',
                                            fontSize: '0.92rem',
                                        }}
                                    >
                                        {totpSetup.secret}
                                    </code>
                                    <button
                                        type="button"
                                        className="btn-sm"
                                        onClick={() => copyText(totpSetup.secret, 'TOTP secret copied to clipboard.')}
                                    >
                                        <FaCopy /> Copy Secret
                                    </button>
                                </div>
                            </div>
                        </div>

                        <form
                            noValidate
                            onSubmit={handleEnableTotp}
                            style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', alignItems: 'flex-end' }}
                        >
                            <div style={{ flex: '1 1 200px' }}>
                                <label
                                    htmlFor={totpCodeId}
                                    style={{ display: 'block', marginBottom: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}
                                >
                                    Verification Code
                                </label>
                                <input
                                    id={totpCodeId}
                                    name="code"
                                    type="text"
                                    inputMode="numeric"
                                    className="input-field"
                                    value={totpCode}
                                    onChange={(e) => setTotpCode(e.target.value)}
                                    autoComplete="one-time-code"
                                    autoCorrect="off"
                                    autoCapitalize="none"
                                    spellCheck={false}
                                    maxLength={6}
                                    placeholder="6-digit authenticator code"
                                />
                            </div>
                            <button type="submit" className="btn-primary" disabled={mfaBusy}>
                                {mfaBusy ? 'Verifying...' : 'Verify & Enable MFA'}
                            </button>
                            <button
                                type="button"
                                className="btn-text"
                                onClick={() => {
                                    setTotpSetup(null);
                                    setTotpCode('');
                                    setMfaError(null);
                                }}
                            >
                                Cancel
                            </button>
                        </form>
                    </div>
                )}

                {backupCodes && backupCodes.length > 0 && (
                    <div
                        style={{
                            padding: '1rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(56, 189, 248, 0.08)',
                            border: '1px solid rgba(56, 189, 248, 0.3)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.85rem',
                        }}
                    >
                        <strong>Backup Recovery Codes (Save Now — Shown Once)</strong>
                        <ul className="backup-codes-grid">
                            {backupCodes.map((c) => (
                                <li key={c}>
                                    <code>{c}</code>
                                </li>
                            ))}
                        </ul>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.6rem' }}>
                            <button
                                type="button"
                                className="btn-sm"
                                onClick={() => copyText(backupCodes.join('\n'), 'All backup codes copied.')}
                            >
                                <FaCopy /> Copy All Codes
                            </button>
                            <button
                                type="button"
                                className="btn-sm"
                                onClick={() => downloadBackupCodes(backupCodes)}
                            >
                                <FaDownload /> Download Codes (.txt)
                            </button>
                            <button type="button" className="btn-text" onClick={() => setBackupCodes(null)}>
                                I Saved My Codes
                            </button>
                        </div>
                    </div>
                )}

                {user?.mfa_enabled && !totpSetup && showDisableMfa && (
                    <form
                        noValidate
                        onSubmit={handleDisableMfa}
                        style={{
                            padding: '1rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(248, 113, 113, 0.08)',
                            border: '1px solid rgba(248, 113, 113, 0.25)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.85rem',
                        }}
                    >
                        <ProblemAlert error={disableMfaError} />
                        <div>
                            <label
                                htmlFor={disableMfaPwdId}
                                style={{ display: 'block', marginBottom: '0.4rem', color: 'var(--text-secondary)', fontSize: '0.88rem' }}
                            >
                                Confirm Current Password to Disable MFA
                            </label>
                            <input
                                id={disableMfaPwdId}
                                name="disable_mfa_password"
                                type="password"
                                className="input-field"
                                value={disableMfaPassword}
                                onChange={(e) => setDisableMfaPassword(e.target.value)}
                                autoComplete="current-password"
                                required
                                placeholder="Current password"
                            />
                        </div>
                        <div style={{ display: 'flex', gap: '0.65rem', flexWrap: 'wrap' }}>
                            <button type="submit" className="btn-primary danger" disabled={mfaBusy}>
                                {mfaBusy ? 'Disabling...' : 'Confirm Disable MFA'}
                            </button>
                            <button
                                type="button"
                                className="btn-text"
                                onClick={() => {
                                    setShowDisableMfa(false);
                                    setDisableMfaPassword('');
                                    setDisableMfaError(null);
                                }}
                            >
                                Cancel
                            </button>
                        </div>
                    </form>
                )}
            </section>

            {/* 5. Passkeys Section */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                        <FaFingerprint style={{ color: 'var(--accent-color)' }} />
                        <span>Passkeys</span>
                    </h3>
                    {webAuthnSupported && (
                        <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'center', flexWrap: 'wrap' }}>
                            <label htmlFor={passkeyNameId} className="visually-hidden">
                                Passkey device label
                            </label>
                            <input
                                id={passkeyNameId}
                                name="passkey_name"
                                type="text"
                                className="input-field"
                                value={passkeyName}
                                onChange={(e) => setPasskeyName(e.target.value)}
                                placeholder="Device label (optional)"
                                style={{ width: '210px', padding: '0.5rem 0.75rem' }}
                            />
                            <button
                                type="button"
                                className="btn-primary"
                                disabled={passkeyBusy}
                                onClick={handleAddPasskey}
                            >
                                {passkeyBusy ? 'Registering...' : 'Add Passkey'}
                            </button>
                        </div>
                    )}
                </div>

                {!webAuthnSupported && (
                    <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
                        WebAuthn passkeys are not supported in this browser context.
                    </p>
                )}

                <ProblemAlert error={passkeyError} />

                {passkeys.length === 0 ? (
                    <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
                        No passkeys registered yet.
                    </p>
                ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                        {passkeys.map((pk) => (
                            <div
                                key={pk.id}
                                style={{
                                    display: 'flex',
                                    justifyContent: 'space-between',
                                    alignItems: 'center',
                                    flexWrap: 'wrap',
                                    gap: '0.75rem',
                                    padding: '0.8rem 1rem',
                                    borderRadius: 'var(--radius-sm)',
                                    background: 'rgba(255, 255, 255, 0.03)',
                                    border: '1px solid var(--glass-border)',
                                }}
                            >
                                <div>
                                    <div style={{ fontWeight: 600 }}>{pk.name || 'Passkey'}</div>
                                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                        Added {new Date(pk.created_at).toLocaleString()} · Last used:{' '}
                                        {pk.last_used_at ? new Date(pk.last_used_at).toLocaleString() : 'Never'}
                                    </div>
                                </div>
                                <button
                                    type="button"
                                    className="btn-sm danger"
                                    disabled={passkeyBusy}
                                    onClick={() => handleDeletePasskey(pk.id)}
                                >
                                    <FaTrash /> Delete
                                </button>
                            </div>
                        ))}
                    </div>
                )}
            </section>

            {/* 6. Active Sessions Section */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                        <FaLaptop style={{ color: 'var(--accent-color)' }} />
                        <span>Active Sessions</span>
                    </h3>
                    <button
                        type="button"
                        className="btn-sm danger"
                        disabled={sessionsBusy}
                        onClick={handleRevokeAllOthers}
                    >
                        Sign Out Other Sessions
                    </button>
                </div>

                <ProblemAlert error={sessionsError} />

                {sessions.length === 0 ? (
                    <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
                        No active sessions found.
                    </p>
                ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                        {sessions.map((sess) => (
                            <div
                                key={sess.id}
                                style={{
                                    display: 'flex',
                                    justifyContent: 'space-between',
                                    alignItems: 'center',
                                    flexWrap: 'wrap',
                                    gap: '0.75rem',
                                    padding: '0.8rem 1rem',
                                    borderRadius: 'var(--radius-sm)',
                                    background: 'rgba(255, 255, 255, 0.03)',
                                    border: '1px solid var(--glass-border)',
                                }}
                            >
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                                        <strong>{sess.device_name || sess.user_agent || 'Unknown Device'}</strong>
                                        {sess.is_current && <span className="badge success">Current</span>}
                                    </div>
                                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                        IP: {sess.ip_address} · Last active:{' '}
                                        {new Date(sess.last_active_at).toLocaleString()} · Created:{' '}
                                        {new Date(sess.created_at).toLocaleString()}
                                    </div>
                                </div>
                                {!sess.is_current && (
                                    <button
                                        type="button"
                                        className="btn-sm danger"
                                        disabled={sessionsBusy}
                                        onClick={() => handleRevokeOne(sess.id)}
                                    >
                                        Revoke
                                    </button>
                                )}
                            </div>
                        ))}
                    </div>
                )}
            </section>

            {/* 7. Privacy, KVKK Data Export & Account Deletion */}
            <section className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.55rem', fontSize: '1.15rem' }}>
                    <FaDownload style={{ color: 'var(--accent-color)' }} />
                    <span>Privacy, KVKK Data Export &amp; Account Deletion</span>
                </h3>

                <ProblemAlert error={privacyError} />

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.85rem', alignItems: 'center' }}>
                    <button
                        type="button"
                        className="btn-primary"
                        disabled={privacyBusy}
                        onClick={handleExportData}
                    >
                        {privacyBusy ? 'Exporting...' : 'Export Personal Data (JSON)'}
                    </button>

                    {!isPendingDeletion && (
                        <button
                            type="button"
                            className="btn-sm danger"
                            disabled={privacyBusy}
                            onClick={handleScheduleDeletion}
                        >
                            Delete Account
                        </button>
                    )}
                </div>

                {lastExport && (
                    <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                        Last exported at {new Date(lastExport.exported_at).toLocaleString()} (
                        {lastExport.sessions.length} sessions, {lastExport.passkeys.length} passkeys,{' '}
                        {lastExport.audit_logs.length} audit events
                        {lastExport.truncated ? '; truncated to record cap' : ''}).
                    </div>
                )}
            </section>
        </div>
    );
}
