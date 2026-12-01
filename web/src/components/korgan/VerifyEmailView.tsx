import { useEffect, useState } from 'react';
import * as korganApi from '../../api/korgan';
import type { MessageResponse } from '../../types/korgan';
import ProblemAlert from './ProblemAlert';

const verifyPromiseCache = new Map<string, Promise<MessageResponse>>();

function verifyEmailOnce(token: string): Promise<MessageResponse> {
    const cacheKey = `verify:${token}`;
    const existing = verifyPromiseCache.get(cacheKey);
    if (existing) {
        return existing;
    }
    const promise = korganApi.verifyEmail({ token });
    verifyPromiseCache.set(cacheKey, promise);
    return promise;
}

interface VerifyEmailViewProps {
    onNavigateLogin: () => void;
}

export default function VerifyEmailView({ onNavigateLogin }: VerifyEmailViewProps) {
    const token = new URLSearchParams(window.location.search).get('token')?.trim() ?? '';
    const [status, setStatus] = useState<'verifying' | 'success' | 'error'>(
        token ? 'verifying' : 'error'
    );
    const [message, setMessage] = useState<string>('');
    const [error, setError] = useState<unknown>(
        token ? null : 'Invalid or missing email verification token.'
    );

    useEffect(() => {
        if (!token) return;
        let active = true;

        verifyEmailOnce(token)
            .then((res) => {
                if (!active) return;
                setMessage(res.message || 'Email address verified successfully. Your account is now active.');
                setStatus('success');
            })
            .catch((err) => {
                if (!active) return;
                setError(err);
                setStatus('error');
            });

        return () => {
            active = false;
        };
    }, [token]);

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
                <h2 style={{ textAlign: 'center' }}>Email Verification</h2>

                {status === 'verifying' && (
                    <div
                        role="status"
                        aria-live="polite"
                        style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.85rem', padding: '1rem 0' }}
                    >
                        <div className="spinner" />
                        <span style={{ color: 'var(--text-secondary)' }}>Verifying your email address...</span>
                    </div>
                )}

                {status === 'success' && (
                    <div
                        role="status"
                        aria-live="polite"
                        style={{
                            padding: '1rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(52, 211, 153, 0.12)',
                            border: '1px solid rgba(52, 211, 153, 0.35)',
                            color: '#a7f3d0',
                        }}
                    >
                        <strong>Email verified successfully</strong>
                        <p style={{ margin: '0.5rem 0 0 0', fontSize: '0.92rem' }}>{message}</p>
                    </div>
                )}

                {status === 'error' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                        <div style={{ fontWeight: 600, color: 'var(--danger)' }}>Email verification failed</div>
                        <ProblemAlert error={error} />
                    </div>
                )}

                <button type="button" className="btn-primary" onClick={onNavigateLogin}>
                    {status === 'success' ? 'Sign In' : 'Back to Sign In'}
                </button>
            </div>
        </div>
    );
}
