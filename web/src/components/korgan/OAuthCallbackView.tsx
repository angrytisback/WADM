import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import * as korganApi from '../../api/korgan';
import { useKorganAuth } from '../../context/KorganAuthContext';
import { isMfaChallenge, type LoginResponse } from '../../types/korgan';
import ProblemAlert from './ProblemAlert';

const oauthCallbackCache = new Map<string, Promise<LoginResponse>>();

function executeOAuthCallbackOnce(
    provider: string,
    code: string,
    state: string
): Promise<LoginResponse> {
    const key = `oauth:${provider}:${code}:${state}`;
    const existing = oauthCallbackCache.get(key);
    if (existing) {
        return existing;
    }
    const promise = korganApi.oauthCallback({ provider, code, state });
    oauthCallbackCache.set(key, promise);
    return promise;
}

function resolveProviderFromLocation(): string {
    const path = window.location.pathname;
    const oauthPrefixMatch = path.match(/^\/oauth\/callback\/([^/]+)$/);
    if (oauthPrefixMatch?.[1]) {
        return decodeURIComponent(oauthPrefixMatch[1]);
    }
    const apiStyleMatch = path.match(/^\/auth\/oauth\/([^/]+)\/callback$/);
    if (apiStyleMatch?.[1]) {
        return decodeURIComponent(apiStyleMatch[1]);
    }
    const search = new URLSearchParams(window.location.search);
    const queryProvider = search.get('provider')?.trim();
    if (queryProvider) {
        return queryProvider;
    }
    try {
        return sessionStorage.getItem('korgan_oauth_provider') || 'google';
    } catch {
        return 'google';
    }
}

interface OAuthCallbackViewProps {
    onSuccess: () => void;
    onNavigateLogin: () => void;
}

export default function OAuthCallbackView({
    onSuccess,
    onNavigateLogin,
}: OAuthCallbackViewProps) {
    const { refreshProfile } = useKorganAuth();
    const [status, setStatus] = useState<'loading' | 'mfa' | 'error'>('loading');
    const [mfaTicket, setMfaTicket] = useState<string | null>(null);
    const [mfaCode, setMfaCode] = useState('');
    const [submittingMfa, setSubmittingMfa] = useState(false);
    const [error, setError] = useState<unknown>(null);
    const mfaCodeId = useId();
    const onSuccessRef = useRef(onSuccess);

    useEffect(() => {
        onSuccessRef.current = onSuccess;
    }, [onSuccess]);

    useEffect(() => {
        let active = true;
        const params = new URLSearchParams(window.location.search);
        const providerError = params.get('error');
        const providerErrorDesc = params.get('error_description');
        const code = params.get('code')?.trim() ?? '';
        const state = params.get('state')?.trim() ?? '';
        const provider = resolveProviderFromLocation();

        if (providerError) {
            setError(providerErrorDesc || `OAuth provider error: ${providerError}`);
            setStatus('error');
            return;
        }

        if (!code || !state) {
            setError('Invalid OAuth callback parameters: missing code or state.');
            setStatus('error');
            return;
        }

        executeOAuthCallbackOnce(provider, code, state)
            .then(async (res) => {
                if (!active) return;
                try {
                    sessionStorage.removeItem('korgan_oauth_provider');
                } catch {
                    // Ignore storage error
                }
                if (isMfaChallenge(res)) {
                    setMfaTicket(res.mfa_ticket);
                    setStatus('mfa');
                    return;
                }
                const profile = await refreshProfile();
                if (!active) return;
                if (!profile) {
                    setError('OAuth sign-in completed, but your account profile could not be loaded.');
                    setStatus('error');
                    return;
                }
                onSuccessRef.current();
            })
            .catch((err) => {
                if (!active) return;
                setError(err);
                setStatus('error');
            });

        return () => {
            active = false;
        };
    }, [refreshProfile]);

    const handleMfaSubmit = async (e: FormEvent) => {
        e.preventDefault();
        if (!mfaTicket) return;
        setSubmittingMfa(true);
        setError(null);
        try {
            await korganApi.verifyMfa({
                mfa_ticket: mfaTicket,
                code: mfaCode.trim(),
            });
            const profile = await refreshProfile();
            if (!profile) {
                setError('MFA verification succeeded, but your account profile could not be loaded.');
                return;
            }
            onSuccessRef.current();
        } catch (err) {
            setError(err);
        } finally {
            setSubmittingMfa(false);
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
                <h2 style={{ textAlign: 'center' }}>OAuth Sign-In</h2>

                {status === 'loading' && (
                    <div
                        role="status"
                        aria-live="polite"
                        style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.85rem', padding: '1rem 0' }}
                    >
                        <div className="spinner" />
                        <span style={{ color: 'var(--text-secondary)' }}>Completing OAuth sign-in...</span>
                    </div>
                )}

                {status === 'mfa' && (
                    <form
                        noValidate
                        onSubmit={handleMfaSubmit}
                        style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                    >
                        <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                            Enter your 6-digit authenticator code or an 8-character backup code to complete sign-in.
                        </p>
                        <ProblemAlert
                            error={error}
                            contextHint="Note: verification tickets are single-use. If your code failed, return to Sign In and restart OAuth sign-in."
                        />
                        <div>
                            <label
                                htmlFor={mfaCodeId}
                                style={{ display: 'block', marginBottom: '0.45rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}
                            >
                                Verification Code
                            </label>
                            <input
                                id={mfaCodeId}
                                name="code"
                                type="text"
                                inputMode="text"
                                className="input-field"
                                value={mfaCode}
                                onChange={(e) => setMfaCode(e.target.value)}
                                autoComplete="one-time-code"
                                spellCheck={false}
                                autoCorrect="off"
                                autoCapitalize="none"
                                minLength={6}
                                maxLength={8}
                                required
                                autoFocus
                                placeholder="6-digit TOTP or 8-char backup code"
                            />
                        </div>
                        <button type="submit" className="btn-primary" disabled={submittingMfa}>
                            {submittingMfa ? 'Verifying...' : 'Verify Code'}
                        </button>
                        <button type="button" className="btn-text" onClick={onNavigateLogin}>
                            Back to Sign In
                        </button>
                    </form>
                )}

                {status === 'error' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        <div style={{ fontWeight: 600, color: 'var(--danger)' }}>OAuth Sign-In Failed</div>
                        <ProblemAlert error={error} />
                        <button type="button" className="btn-primary" onClick={onNavigateLogin}>
                            Back to Sign In
                        </button>
                    </div>
                )}
            </div>
        </div>
    );
}
