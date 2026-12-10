import React, { useState, useEffect, useCallback, useId, useRef } from 'react';
import type { FormEvent } from 'react';
import {
    FaUserShield, FaCheckCircle, FaExclamationTriangle,
    FaKey, FaHistory, FaBook, FaSync,
    FaShieldAlt, FaChevronLeft, FaChevronRight
} from 'react-icons/fa';
import {
    getKorganStatus,
    getJwks,
    verifyAuditChain,
    listKorganAuditLogs,
    bootstrapSuperadmin,
    KorganApiError
} from '../../api/korgan';
import type {
    KorganStatusResponse,
    JwksDocument,
    AuditVerifyResponse,
    KorganAuditLog
} from '../../types/korgan';
import ProblemAlert from './ProblemAlert';

const AUDIT_STATUS_BADGES: Record<string, { background: string; color: string }> = {
    success: { background: 'rgba(34, 197, 94, 0.15)', color: 'var(--success)' },
    failure: { background: 'rgba(239, 68, 68, 0.15)', color: 'var(--danger)' },
    blocked: { background: 'rgba(245, 158, 11, 0.18)', color: 'var(--warning)' },
};

function formatSettledError(reason: unknown): string {
    if (reason instanceof KorganApiError) {
        return reason.formatErrorMessage();
    }
    if (reason instanceof Error) {
        return reason.message;
    }
    return 'Request failed';
}

interface BootstrapDialogProps {
    email: string;
    password: string;
    username: string;
    onEmailChange: (value: string) => void;
    onPasswordChange: (value: string) => void;
    onUsernameChange: (value: string) => void;
    busy: boolean;
    error: unknown;
    onClose: () => void;
    onSubmit: (e: FormEvent) => Promise<void>;
}

function BootstrapDialog({
    email,
    password,
    username,
    onEmailChange,
    onPasswordChange,
    onUsernameChange,
    busy,
    error,
    onClose,
    onSubmit,
}: BootstrapDialogProps) {
    const dialogRef = useRef<HTMLDialogElement | null>(null);
    const settledRef = useRef<boolean>(false);
    const titleId = useId();
    const emailId = useId();
    const passwordId = useId();
    const usernameId = useId();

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
                    onClose();
                }
            }}
            onClose={() => {
                if (!settledRef.current && !busy && !dialogRef.current?.open) {
                    settledRef.current = true;
                    onClose();
                }
            }}
        >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <h1
                    id={titleId}
                    style={{
                        margin: 0,
                        fontSize: '1.25rem',
                        color: 'var(--text-primary, #fff)',
                        background: 'none',
                        WebkitTextFillColor: 'var(--text-primary, #fff)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.5rem',
                    }}
                >
                    <FaUserShield style={{ color: 'var(--accent-color)' }} aria-hidden="true" />
                    <span>Bootstrap Initial Superadmin</span>
                </h1>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary, #94a3b8)', margin: 0 }}>
                    Create the root administrator account for Korgan IAM. This operation can only be executed once.
                </p>

                <ProblemAlert error={error} />

                <form onSubmit={(e) => void onSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <label
                            htmlFor={emailId}
                            style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}
                        >
                            Email Address *
                        </label>
                        <input
                            id={emailId}
                            name="email"
                            type="email"
                            className="input-field"
                            autoComplete="email"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            required
                            autoFocus
                            disabled={busy}
                            placeholder="admin@example.com"
                            value={email}
                            onChange={(e) => onEmailChange(e.target.value)}
                        />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <label
                            htmlFor={passwordId}
                            style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}
                        >
                            Password (Min 8 chars) *
                        </label>
                        <input
                            id={passwordId}
                            name="password"
                            type="password"
                            className="input-field"
                            autoComplete="new-password"
                            required
                            minLength={8}
                            maxLength={128}
                            disabled={busy}
                            placeholder="Strong admin password"
                            value={password}
                            onChange={(e) => onPasswordChange(e.target.value)}
                        />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <label
                            htmlFor={usernameId}
                            style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}
                        >
                            Username (Optional)
                        </label>
                        <input
                            id={usernameId}
                            name="username"
                            type="text"
                            className="input-field"
                            autoComplete="username"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            disabled={busy}
                            placeholder="superadmin"
                            value={username}
                            onChange={(e) => onUsernameChange(e.target.value)}
                        />
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            onClick={onClose}
                            disabled={busy}
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            className="btn-primary"
                            disabled={busy}
                        >
                            {busy ? 'Creating...' : 'Create Superadmin'}
                        </button>
                    </div>
                </form>
            </div>
        </dialog>
    );
}

export const IamOverview: React.FC = () => {
    const [status, setStatus] = useState<KorganStatusResponse | null>(null);
    const [jwks, setJwks] = useState<JwksDocument | null>(null);
    const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);
    const [auditLogs, setAuditLogs] = useState<KorganAuditLog[]>([]);
    const [auditTotal, setAuditTotal] = useState<number>(0);
    const [auditPage, setAuditPage] = useState<number>(1);
    const [auditTotalPages, setAuditTotalPages] = useState<number>(1);

    const [loading, setLoading] = useState<boolean>(true);
    const [verifyingChain, setVerifyingChain] = useState<boolean>(false);
    const [error, setError] = useState<unknown>(null);

    // Bootstrap modal state
    const [showBootstrapModal, setShowBootstrapModal] = useState<boolean>(false);
    const [bootstrapEmail, setBootstrapEmail] = useState<string>('');
    const [bootstrapPassword, setBootstrapPassword] = useState<string>('');
    const [bootstrapUsername, setBootstrapUsername] = useState<string>('');
    const [bootstrapping, setBootstrapping] = useState<boolean>(false);
    const [bootstrapError, setBootstrapError] = useState<unknown>(null);
    const [bootstrapSuccess, setBootstrapSuccess] = useState<string | null>(null);

    const mountedRef = useRef<boolean>(true);
    const loadSeqRef = useRef<number>(0);
    const auditHeadingId = useId();

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
            loadSeqRef.current += 1;
        };
    }, []);

    const loadData = useCallback(async (targetPage: number = 1) => {
        const seq = ++loadSeqRef.current;
        setLoading(true);
        setError(null);
        try {
            const [statusRes, jwksRes, logsRes] = await Promise.allSettled([
                getKorganStatus(),
                getJwks(),
                listKorganAuditLogs({ page: targetPage, per_page: 8 })
            ]);
            if (!mountedRef.current || seq !== loadSeqRef.current) return;

            const rejections: unknown[] = [];

            if (statusRes.status === 'fulfilled') {
                setStatus(statusRes.value);
            } else {
                rejections.push(statusRes.reason);
            }

            if (jwksRes.status === 'fulfilled') {
                setJwks(jwksRes.value);
            } else {
                rejections.push(jwksRes.reason);
            }

            if (logsRes.status === 'fulfilled') {
                setAuditLogs(logsRes.value.items || []);
                setAuditTotal(logsRes.value.total || 0);
                setAuditPage(logsRes.value.page || targetPage);
                setAuditTotalPages(Math.max(1, logsRes.value.total_pages || 1));
            } else {
                rejections.push(logsRes.reason);
            }

            if (rejections.length === 1) {
                setError(rejections[0]);
            } else if (rejections.length > 1) {
                setError(new Error(rejections.map(formatSettledError).join(' | ')));
            }
        } finally {
            if (mountedRef.current && seq === loadSeqRef.current) {
                setLoading(false);
            }
        }
    }, []);

    useEffect(() => {
        void loadData(1);
    }, [loadData]);

    const handleVerifyAuditChain = async () => {
        setVerifyingChain(true);
        setError(null);
        try {
            const res = await verifyAuditChain();
            setAuditVerify(res);
        } catch (err) {
            setError(err);
        } finally {
            if (mountedRef.current) {
                setVerifyingChain(false);
            }
        }
    };

    const closeBootstrapModal = () => {
        setShowBootstrapModal(false);
        setBootstrapError(null);
    };

    const handleBootstrap = async (e: FormEvent) => {
        e.preventDefault();
        setBootstrapping(true);
        setBootstrapError(null);
        setBootstrapSuccess(null);
        try {
            const res = await bootstrapSuperadmin({
                email: bootstrapEmail.trim(),
                password: bootstrapPassword,
                username: bootstrapUsername.trim() ? bootstrapUsername.trim() : undefined,
            });
            setBootstrapSuccess(`Superadmin created: ${res.email} (ID: ${res.id})`);
            setShowBootstrapModal(false);
            setBootstrapEmail('');
            setBootstrapPassword('');
            setBootstrapUsername('');
            await loadData(auditPage);
        } catch (err) {
            setBootstrapError(err);
            if (err instanceof KorganApiError && err.status === 409) {
                await loadData(auditPage);
            }
        } finally {
            if (mountedRef.current) {
                setBootstrapping(false);
            }
        }
    };

    const isExternalScale =
        status?.backend_mode === 'postgres_redis' || status?.storage === 'postgres+redis';
    const jwksKeyCount = jwks?.keys?.length ?? status?.jwks?.key_count ?? 0;

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', width: '100%' }}>
            {/* Header */}
            <div className="glass-panel" style={{ padding: '1.5rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
                    <FaUserShield style={{ color: 'var(--accent-color)', fontSize: '1.15rem', flexShrink: 0 }} aria-hidden="true" />
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', margin: 0 }}>
                        Zero-trust authentication engine, Ed25519 cryptographic tokens, and immutable audit logs.
                    </p>
                </div>
                <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
                    <a
                        href="/docs"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn-secondary"
                    >
                        <FaBook aria-hidden="true" />
                        <span>API Docs</span>
                    </a>
                    <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => void loadData(auditPage)}
                        disabled={loading}
                    >
                        <FaSync className={loading ? 'spin' : ''} aria-hidden="true" />
                        <span>Refresh</span>
                    </button>
                </div>
            </div>

            {/* Error or Success banners */}
            <ProblemAlert error={error} />
            {bootstrapSuccess && (
                <div
                    role="status"
                    aria-live="polite"
                    className="glass-panel"
                    style={{ padding: '1rem', borderLeft: '4px solid var(--success)', background: 'rgba(34, 197, 94, 0.1)', display: 'flex', alignItems: 'center', gap: '0.75rem' }}
                >
                    <FaCheckCircle style={{ color: 'var(--success)', flexShrink: 0 }} aria-hidden="true" />
                    <span style={{ fontSize: '0.9rem', color: '#86efac' }}>{bootstrapSuccess}</span>
                </div>
            )}

            {/* Quick Metrics Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(220px, 100%), 1fr))', gap: '1rem' }}>
                {/* Storage Mode */}
                <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', minWidth: 0 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.8rem', fontWeight: 600 }}>STORAGE ENGINE</span>
                        <FaShieldAlt style={{ color: 'var(--accent-color)' }} aria-hidden="true" />
                    </div>
                    <span style={{ fontSize: '1.35rem', fontWeight: 700, color: 'var(--text-primary, #fff)' }}>
                        {status ? status.backend_mode.toUpperCase() : loading ? 'Loading...' : 'Unavailable'}
                    </span>
                    <span style={{ fontSize: '0.75rem', color: status ? 'var(--success)' : 'var(--text-secondary, #94a3b8)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                        {status ? (
                            <>
                                <FaCheckCircle aria-hidden="true" />
                                <span>
                                    {isExternalScale
                                        ? 'PostgreSQL + Redis external scale mode'
                                        : 'Zero-external-dependency SQLite + memory'}
                                </span>
                            </>
                        ) : (
                            <span>{loading ? 'Checking storage backend...' : 'Storage status unavailable'}</span>
                        )}
                    </span>
                    {status && (
                        <span style={{ fontSize: '0.72rem', color: 'var(--text-secondary, #94a3b8)' }}>
                            Environment: {status.environment} &bull; Users: {status.user_count}
                        </span>
                    )}
                </div>

                {/* Status & Readiness */}
                <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', minWidth: 0 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.8rem', fontWeight: 600 }}>IAM READINESS</span>
                        {status?.ready === false ? (
                            <FaExclamationTriangle style={{ color: 'var(--danger)' }} aria-hidden="true" />
                        ) : (
                            <FaCheckCircle style={{ color: status?.ready ? 'var(--success)' : '#94a3b8' }} aria-hidden="true" />
                        )}
                    </div>
                    <span
                        style={{
                            fontSize: '1.35rem',
                            fontWeight: 700,
                            color: status?.ready ? 'var(--success)' : status?.ready === false ? 'var(--danger)' : '#94a3b8',
                        }}
                    >
                        {status
                            ? status.ready
                                ? 'READY / OPERATIONAL'
                                : 'NOT READY / DEGRADED'
                            : loading
                              ? 'Checking...'
                              : 'Unavailable'}
                    </span>
                    <span style={{ fontSize: '0.75rem', color: status?.ready === false ? '#fca5a5' : 'var(--text-secondary, #94a3b8)' }}>
                        {status?.ready === false
                            ? status.readiness_error || 'Readiness check reported a degraded backend state.'
                            : 'In-process bridge with HTTP/2 & WebSocket support'}
                    </span>
                </div>

                {/* Superadmin Bootstrap Status */}
                <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', minWidth: 0 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.8rem', fontWeight: 600 }}>BOOTSTRAP STATUS</span>
                        <FaUserShield style={{ color: 'var(--accent-color)' }} aria-hidden="true" />
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
                        <span style={{ fontSize: '1.05rem', fontWeight: 700, color: status?.bootstrapped ? 'var(--success)' : 'var(--warning)', wordBreak: 'break-word' }}>
                            {status ? (status.bootstrapped ? 'CONFIGURED' : 'UNBOOTSTRAPPED') : loading ? 'Checking...' : 'Unavailable'}
                        </span>
                        <button
                            type="button"
                            className="btn-primary"
                            disabled={loading || !status || Boolean(status.bootstrapped)}
                            onClick={() => {
                                setBootstrapError(null);
                                setShowBootstrapModal(true);
                            }}
                            style={{
                                padding: '0.3rem 0.6rem',
                                fontSize: '0.75rem',
                                borderRadius: '6px',
                                flexShrink: 0,
                            }}
                        >
                            Bootstrap
                        </button>
                    </div>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary, #94a3b8)' }}>
                        Atomic single-admin concurrency protection active
                    </span>
                </div>

                {/* Ed25519 JWKS Keys */}
                <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem', minWidth: 0 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.8rem', fontWeight: 600 }}>SIGNING KEYS (EdDSA)</span>
                        <FaKey style={{ color: '#eab308' }} aria-hidden="true" />
                    </div>
                    <span style={{ fontSize: '1.35rem', fontWeight: 700, color: 'var(--text-primary, #fff)' }}>
                        {jwksKeyCount} Active Key(s)
                    </span>
                    <a
                        href="/.well-known/jwks.json"
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ fontSize: '0.75rem', color: 'var(--accent-color)', textDecoration: 'none' }}
                    >
                        Inspect /.well-known/jwks.json &rarr;
                    </a>
                </div>
            </div>

            {/* Cryptographic Keys & Audit Chain Row */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(320px, 100%), 1fr))', gap: '1.5rem' }}>
                {/* JWKS Details */}
                <div className="glass-panel" style={{ padding: '1.5rem', minWidth: 0 }}>
                    <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: '0 0 1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <FaKey style={{ color: '#eab308' }} aria-hidden="true" />
                        <span>Public Key Store (JWKS)</span>
                    </h3>
                    {jwks?.keys && jwks.keys.length > 0 ? (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                            {jwks.keys.map((k, idx) => (
                                <div
                                    key={k.kid || `jwk-${idx}`}
                                    style={{
                                        padding: '0.75rem',
                                        background: 'rgba(15, 23, 42, 0.4)',
                                        border: '1px solid var(--glass-border, rgba(255,255,255,0.05))',
                                        borderRadius: '8px',
                                        fontSize: '0.8rem',
                                        fontFamily: 'monospace'
                                    }}
                                >
                                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                                        <span style={{ color: 'var(--accent-color)', fontWeight: 600 }}>kid: {k.kid}</span>
                                        <span style={{ color: 'var(--success)' }}>{k.alg || 'EdDSA'}</span>
                                    </div>
                                    <div style={{ color: 'var(--text-secondary, #94a3b8)', wordBreak: 'break-all' }}>
                                        x: {k.x}
                                    </div>
                                    <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary, #94a3b8)', marginTop: '0.25rem' }}>
                                        kty: {k.kty} | crv: {k.crv} | use: {k.use || 'sig'}
                                    </div>
                                </div>
                            ))}
                        </div>
                    ) : (
                        <p style={{ color: 'var(--text-secondary, #94a3b8)', fontSize: '0.85rem' }}>
                            {loading ? 'Loading JWKS keys...' : 'No JWKS keys available'}
                        </p>
                    )}
                </div>

                {/* Audit Chain Verifier */}
                <div className="glass-panel" style={{ padding: '1.5rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                        <h3 style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                            <FaShieldAlt style={{ color: 'var(--success)' }} aria-hidden="true" />
                            <span>SHA-256 Audit Chain Verifier</span>
                        </h3>
                        <button
                            type="button"
                            className="btn-primary"
                            onClick={() => void handleVerifyAuditChain()}
                            disabled={verifyingChain}
                            style={{ padding: '0.4rem 0.85rem', fontSize: '0.8rem', borderRadius: '6px' }}
                        >
                            {verifyingChain ? 'Verifying...' : 'Verify Audit Chain'}
                        </button>
                    </div>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)', margin: '0 0 1rem' }}>
                        Each audit event is linked to its predecessor via SHA-256 hash chains. Verification recomputes all blocks to detect any unauthorized database tampering.
                    </p>
                    {auditVerify ? (
                        <div style={{
                            padding: '1rem',
                            borderRadius: '8px',
                            background: auditVerify.valid ? 'rgba(34, 197, 94, 0.1)' : 'rgba(239, 68, 68, 0.1)',
                            border: `1px solid ${auditVerify.valid ? 'rgba(34, 197, 94, 0.3)' : 'rgba(239, 68, 68, 0.3)'}`
                        }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: auditVerify.valid ? 'var(--success)' : 'var(--danger)', marginBottom: '0.5rem' }}>
                                {auditVerify.valid ? <FaCheckCircle aria-hidden="true" /> : <FaExclamationTriangle aria-hidden="true" />}
                                <span>{auditVerify.valid ? 'INTEGRITY VERIFIED: NO TAMPERING DETECTED' : 'INTEGRITY CHECK FAILED'}</span>
                            </div>
                            <div style={{ fontSize: '0.75rem', fontFamily: 'monospace', color: 'var(--text-secondary, #94a3b8)', display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                                <span>Entries Verified: {auditVerify.verified_count}</span>
                                {auditVerify.broken_link && (
                                    <span style={{ color: 'var(--danger)' }}>
                                        Broken link at record #{auditVerify.broken_link.record_index} (Log ID: {auditVerify.broken_link.log_id}): {auditVerify.broken_link.reason}
                                    </span>
                                )}
                            </div>
                        </div>
                    ) : (
                        <div style={{ padding: '1rem', borderRadius: '8px', background: 'rgba(15, 23, 42, 0.4)', textAlign: 'center', color: 'var(--text-secondary, #94a3b8)', fontSize: '0.85rem' }}>
                            Click &quot;Verify Audit Chain&quot; to test audit hash chain.
                        </div>
                    )}
                </div>
            </div>

            {/* Audit Logs Table */}
            <div className="glass-panel" style={{ padding: '1.5rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                    <h3 id={auditHeadingId} style={{ fontSize: '1.1rem', fontWeight: 700, margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <FaHistory style={{ color: 'var(--accent-color)' }} aria-hidden="true" />
                        <span>Korgan Audit Events</span>
                    </h3>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}>
                        Total events: {auditTotal}
                    </span>
                </div>
                <div tabIndex={0} role="region" aria-labelledby={auditHeadingId} className="table-wrapper">
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem', textAlign: 'left' }}>
                        <caption className="visually-hidden">Korgan IAM Audit Events</caption>
                        <thead>
                            <tr style={{ borderBottom: '1px solid var(--glass-border, rgba(255,255,255,0.1))', color: 'var(--text-secondary, #94a3b8)' }}>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Event / Action</th>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Actor</th>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Request ID</th>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Status</th>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Client IP</th>
                                <th scope="col" style={{ padding: '0.5rem 0.75rem' }}>Timestamp</th>
                            </tr>
                        </thead>
                        <tbody>
                            {auditLogs.length === 0 ? (
                                <tr>
                                    <td colSpan={6} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                        No audit events recorded yet.
                                    </td>
                                </tr>
                            ) : (
                                auditLogs.map((log) => {
                                    const statusBadge = AUDIT_STATUS_BADGES[log.event_status] ?? {
                                        background: 'rgba(148, 163, 184, 0.15)',
                                        color: '#94a3b8',
                                    };
                                    return (
                                        <tr key={log.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
                                            <td style={{ padding: '0.5rem 0.75rem', fontWeight: 600, color: 'var(--text-primary, #fff)' }}>
                                                {log.event_type}
                                            </td>
                                            <td style={{ padding: '0.5rem 0.75rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                                {log.user_id || 'system'}
                                            </td>
                                            <td style={{ padding: '0.5rem 0.75rem', fontFamily: 'monospace', color: 'var(--text-secondary, #94a3b8)' }}>
                                                {log.request_id ? `${log.request_id.slice(0, 8)}...` : '-'}
                                            </td>
                                            <td style={{ padding: '0.5rem 0.75rem' }}>
                                                <span style={{
                                                    padding: '0.15rem 0.45rem',
                                                    borderRadius: '4px',
                                                    fontSize: '0.7rem',
                                                    fontWeight: 600,
                                                    background: statusBadge.background,
                                                    color: statusBadge.color,
                                                }}>
                                                    {log.event_status}
                                                </span>
                                            </td>
                                            <td style={{ padding: '0.5rem 0.75rem', fontFamily: 'monospace', color: 'var(--text-secondary, #94a3b8)' }}>
                                                {log.actor_ip || '-'}
                                            </td>
                                            <td style={{ padding: '0.5rem 0.75rem', color: 'var(--text-secondary, #94a3b8)' }}>
                                                {new Date(log.created_at).toLocaleString()}
                                            </td>
                                        </tr>
                                    );
                                })
                            )}
                        </tbody>
                    </table>
                </div>

                {/* Audit Log Pagination */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: '1rem', marginTop: '0.75rem', borderTop: '1px solid var(--glass-border, rgba(255,255,255,0.05))', flexWrap: 'wrap', gap: '0.75rem' }}>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}>
                        Showing {auditLogs.length} of {auditTotal} events
                    </span>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            aria-label="Previous Audit Page"
                            onClick={() => {
                                const prev = Math.max(1, auditPage - 1);
                                void loadData(prev);
                            }}
                            disabled={auditPage <= 1 || loading}
                            style={{ padding: '0.35rem 0.6rem', borderRadius: '6px' }}
                        >
                            <FaChevronLeft aria-hidden="true" />
                        </button>
                        <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary, #94a3b8)' }}>
                            Page {auditPage} of {auditTotalPages}
                        </span>
                        <button
                            type="button"
                            className="btn-secondary"
                            aria-label="Next Audit Page"
                            onClick={() => {
                                const next = Math.min(auditTotalPages, auditPage + 1);
                                void loadData(next);
                            }}
                            disabled={auditPage >= auditTotalPages || loading}
                            style={{ padding: '0.35rem 0.6rem', borderRadius: '6px' }}
                        >
                            <FaChevronRight aria-hidden="true" />
                        </button>
                    </div>
                </div>
            </div>

            {/* Bootstrap Superadmin Native <dialog> Modal */}
            {showBootstrapModal && (
                <BootstrapDialog
                    email={bootstrapEmail}
                    password={bootstrapPassword}
                    username={bootstrapUsername}
                    onEmailChange={setBootstrapEmail}
                    onPasswordChange={setBootstrapPassword}
                    onUsernameChange={setBootstrapUsername}
                    busy={bootstrapping}
                    error={bootstrapError}
                    onClose={closeBootstrapModal}
                    onSubmit={handleBootstrap}
                />
            )}
        </div>
    );
};

export default IamOverview;
