import { useId, useState } from 'react';
import type { FormEvent } from 'react';
import { FaEye, FaEyeSlash } from 'react-icons/fa';
import * as korganApi from '../../api/korgan';
import { useKorganAuth } from '../../context/KorganAuthContext';
import ProblemAlert from './ProblemAlert';

interface ResetPasswordViewProps {
    onNavigateLogin: () => void;
}

export default function ResetPasswordView({ onNavigateLogin }: ResetPasswordViewProps) {
    const { clearSession } = useKorganAuth();
    const token = new URLSearchParams(window.location.search).get('token')?.trim() ?? '';

    const [newPassword, setNewPassword] = useState('');
    const [showPwd, setShowPwd] = useState(false);
    const [loading, setLoading] = useState(false);
    const [successMessage, setSuccessMessage] = useState<string | null>(null);
    const [error, setError] = useState<unknown>(null);

    const passwordId = useId();

    const handleSubmit = async (e: FormEvent) => {
        e.preventDefault();
        if (!token) {
            setError('Invalid or missing password reset token.');
            return;
        }
        setLoading(true);
        setError(null);
        try {
            const res = await korganApi.resetPassword({
                token,
                new_password: newPassword,
            });
            clearSession();
            setSuccessMessage(
                res.message || 'Password reset successful. All existing sessions have been revoked.'
            );
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    return (
        <div
            style={{
                display: 'flex',
                justifyContent: 'center',
                alignItems: 'center',
                minHeight: '100vh',
                width: '100%',
                padding: '1.5rem',
                boxSizing: 'border-box',
                background: 'var(--bg-dark)',
            }}
        >
            <div
                className="glass-panel"
                style={{ width: '100%', maxWidth: '460px', padding: '2.25rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}
            >
                <h2 style={{ textAlign: 'center' }}>Set New Password</h2>

                {error !== null && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                        <div style={{ fontWeight: 600, color: 'var(--danger)' }}>Password reset failed</div>
                        <ProblemAlert error={error} />
                    </div>
                )}

                {successMessage ? (
                    <div
                        role="status"
                        aria-live="polite"
                        style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                    >
                        <div
                            style={{
                                padding: '1rem',
                                borderRadius: 'var(--radius-sm)',
                                background: 'rgba(52, 211, 153, 0.12)',
                                border: '1px solid rgba(52, 211, 153, 0.35)',
                                color: '#a7f3d0',
                            }}
                        >
                            {successMessage}
                        </div>
                        <button type="button" className="btn-primary" onClick={onNavigateLogin}>
                            Sign In
                        </button>
                    </div>
                ) : (
                    <form
                        noValidate
                        onSubmit={handleSubmit}
                        style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                    >
                        <div>
                            <label
                                htmlFor={passwordId}
                                style={{
                                    display: 'block',
                                    marginBottom: '0.45rem',
                                    color: 'var(--text-secondary)',
                                    fontSize: '0.9rem',
                                }}
                            >
                                New Password
                            </label>
                            <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                                <input
                                    id={passwordId}
                                    name="new_password"
                                    type={showPwd ? 'text' : 'password'}
                                    className="input-field"
                                    value={newPassword}
                                    onChange={(e) => setNewPassword(e.target.value)}
                                    autoComplete="new-password"
                                    minLength={8}
                                    maxLength={128}
                                    required
                                    autoFocus
                                    style={{ paddingRight: '2.75rem' }}
                                    placeholder="8–128 characters"
                                />
                                <button
                                    type="button"
                                    aria-pressed={showPwd}
                                    aria-label={showPwd ? 'Hide password' : 'Show password'}
                                    onClick={() => setShowPwd((v) => !v)}
                                    style={{
                                        position: 'absolute',
                                        right: '0.5rem',
                                        background: 'transparent',
                                        border: 'none',
                                        color: 'var(--text-secondary)',
                                        cursor: 'pointer',
                                        padding: '0.4rem',
                                        display: 'flex',
                                        alignItems: 'center',
                                    }}
                                >
                                    {showPwd ? <FaEyeSlash /> : <FaEye />}
                                </button>
                            </div>
                        </div>

                        <button type="submit" className="btn-primary" disabled={loading} style={{ width: '100%' }}>
                            {loading ? 'Resetting...' : 'Reset Password'}
                        </button>
                        <button type="button" className="btn-text" onClick={onNavigateLogin}>
                            Back to Sign In
                        </button>
                    </form>
                )}
            </div>
        </div>
    );
}
