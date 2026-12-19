import { useEffect, useState, useId } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { FaEye, FaEyeSlash, FaFingerprint, FaGithub, FaGoogle, FaApple } from 'react-icons/fa';
import { useKorganAuth } from '../../context/KorganAuthContext';
import * as korganApi from '../../api/korgan';
import type { OAuthProvider } from '../../types/korgan';
import ProblemAlert from './ProblemAlert';

type PortalTab = 'korgan_login' | 'korgan_register' | 'wadm_admin';
type KorganSubview = 'login' | 'mfa' | 'forgot';

interface AuthPortalProps {
    wadmLoginForm: ReactNode;
}

export default function AuthPortal({ wadmLoginForm }: AuthPortalProps) {
    const {
        error: authContextError,
        clearError,
        login,
        verifyMfa,
        loginWithPasskey,
        register,
        mfaPending,
        clearMfaPending,
    } = useKorganAuth();

    // Self-registration is opt-in on the server; until it confirms it is open, hide the tab.
    const [registrationOpen, setRegistrationOpen] = useState(false);
    useEffect(() => {
        let cancelled = false;
        korganApi
            .getRegistrationStatus()
            .then((status) => {
                if (!cancelled) setRegistrationOpen(status.registration_open === true);
            })
            .catch(() => {
                if (!cancelled) setRegistrationOpen(false);
            });
        return () => {
            cancelled = true;
        };
    }, []);

    const [activeTab, setActiveTab] = useState<PortalTab>('wadm_admin');
    const [subview, setSubview] = useState<KorganSubview>('login');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<unknown>(null);
    const [infoMessage, setInfoMessage] = useState<string | null>(null);

    // Login state
    const [loginEmail, setLoginEmail] = useState('');
    const [loginPassword, setLoginPassword] = useState('');
    const [showLoginPwd, setShowLoginPwd] = useState(false);

    // MFA state (6-digit TOTP or 8-char alphanumeric backup code)
    const [mfaCode, setMfaCode] = useState('');

    // Register state
    const [regEmail, setRegEmail] = useState('');
    const [regUsername, setRegUsername] = useState('');
    const [regPassword, setRegPassword] = useState('');
    const [showRegPwd, setShowRegPwd] = useState(false);
    const [registerDoneEmail, setRegisterDoneEmail] = useState<string | null>(null);

    // Forgot password state
    const [forgotEmail, setForgotEmail] = useState('');
    const [forgotSentMessage, setForgotSentMessage] = useState<string | null>(null);

    const loginEmailId = useId();
    const loginPasswordId = useId();
    const mfaCodeId = useId();
    const regEmailId = useId();
    const regUsernameId = useId();
    const regPasswordId = useId();
    const forgotEmailId = useId();

    const effectiveSubview: KorganSubview = mfaPending ? 'mfa' : subview;

    const switchTab = (tab: PortalTab) => {
        setActiveTab(tab);
        setError(null);
        clearError();
        setInfoMessage(null);
        if (tab === 'korgan_login') {
            setSubview('login');
        }
    };

    const handleKorganLogin = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        clearError();
        setInfoMessage(null);
        try {
            const result = await login(loginEmail.trim(), loginPassword);
            if (result === 'mfa_required') {
                setMfaCode('');
                setSubview('mfa');
            }
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    const handleMfaSubmit = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        clearError();
        try {
            await verifyMfa(mfaCode.trim());
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    const handleBackFromMfa = () => {
        clearMfaPending();
        setMfaCode('');
        setError(null);
        clearError();
        setSubview('login');
    };

    const handlePasskeyLogin = async () => {
        setLoading(true);
        setError(null);
        clearError();
        setInfoMessage(null);
        try {
            await loginWithPasskey();
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    const handleOAuthStart = async (provider: OAuthProvider) => {
        setLoading(true);
        setError(null);
        clearError();
        try {
            const { url } = await korganApi.getOAuthUrl(provider);
            try {
                sessionStorage.setItem('korgan_oauth_provider', provider);
            } catch {
                // Ignore storage errors
            }
            window.location.assign(url);
        } catch (err) {
            setError(err);
            setLoading(false);
        }
    };

    const handleRegister = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        clearError();
        setRegisterDoneEmail(null);
        try {
            const res = await register(regEmail.trim(), regPassword, regUsername);
            setRegisterDoneEmail(res.email);
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    const handleForgotPassword = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        clearError();
        setForgotSentMessage(null);
        try {
            const res = await korganApi.forgotPassword({ email: forgotEmail.trim() });
            setForgotSentMessage(
                res.message ||
                    'If an account with that email exists, a password reset link has been dispatched.'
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
                flex: 1,
                padding: '1.5rem',
                boxSizing: 'border-box',
                background: 'var(--bg-dark)',
                overflowY: 'auto',
            }}
        >
            <div className="glass-panel" style={{ width: '100%', maxWidth: '460px', padding: '2.25rem' }}>
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.65rem', marginBottom: '1.5rem' }}>
                    <div style={{
                        width: '44px', height: '44px', borderRadius: '10px',
                        display: 'flex', alignItems: 'center', justifyContent: 'center',
                        overflow: 'hidden', border: '1px solid var(--glass-border)',
                        padding: '4px', background: 'var(--surface-2)',
                    }}>
                        <img src="/logo.png" alt="WADM" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
                    </div>
                    <h2 style={{ margin: 0, textAlign: 'center', fontSize: '1.5rem', fontWeight: 700 }}>Sign in to WADM</h2>
                </div>

                <div className="auth-tabs" aria-label="Authentication mode">
                    <button
                        type="button"
                        aria-pressed={activeTab === 'wadm_admin'}
                        className={`auth-tab ${activeTab === 'wadm_admin' ? 'active' : ''}`}
                        onClick={() => switchTab('wadm_admin')}
                    >
                        System Admin
                    </button>
                    <button
                        type="button"
                        aria-pressed={activeTab === 'korgan_login'}
                        className={`auth-tab ${activeTab === 'korgan_login' ? 'active' : ''}`}
                        onClick={() => switchTab('korgan_login')}
                    >
                        IAM Account
                    </button>
                    {registrationOpen && (
                        <button
                            type="button"
                            aria-pressed={activeTab === 'korgan_register'}
                            className={`auth-tab ${activeTab === 'korgan_register' ? 'active' : ''}`}
                            onClick={() => switchTab('korgan_register')}
                        >
                            Create Account
                        </button>
                    )}
                </div>

                {activeTab === 'wadm_admin' && wadmLoginForm}

                {activeTab === 'korgan_login' && effectiveSubview === 'login' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>

                        {infoMessage && (
                            <div
                                role="status"
                                aria-live="polite"
                                style={{
                                    padding: '0.75rem 1rem',
                                    borderRadius: 'var(--radius-sm)',
                                    background: 'rgba(52, 211, 153, 0.12)',
                                    border: '1px solid rgba(52, 211, 153, 0.35)',
                                    color: '#a7f3d0',
                                    fontSize: '0.88rem',
                                }}
                            >
                                {infoMessage}
                            </div>
                        )}

                        <ProblemAlert error={error ?? authContextError} />

                        <form
                            onSubmit={handleKorganLogin}
                            style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                        >
                            <div>
                                <label
                                    htmlFor={loginEmailId}
                                    style={{
                                        display: 'block',
                                        marginBottom: '0.45rem',
                                        color: 'var(--text-secondary)',
                                        fontSize: '0.9rem',
                                    }}
                                >
                                    Email
                                </label>
                                <input
                                    id={loginEmailId}
                                    name="email"
                                    type="email"
                                    className="input-field"
                                    value={loginEmail}
                                    onChange={(e) => setLoginEmail(e.target.value)}
                                    autoComplete="username webauthn"
                                    spellCheck={false}
                                    autoCorrect="off"
                                    autoCapitalize="none"
                                    enterKeyHint="next"
                                    autoFocus
                                    required
                                    placeholder="you@example.com"
                                />
                            </div>

                            <div>
                                <div
                                    style={{
                                        display: 'flex',
                                        justifyContent: 'space-between',
                                        alignItems: 'center',
                                        marginBottom: '0.45rem',
                                    }}
                                >
                                    <label
                                        htmlFor={loginPasswordId}
                                        style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}
                                    >
                                        Password
                                    </label>
                                    <button
                                        type="button"
                                        className="btn-text"
                                        style={{ padding: '0.2rem 0.45rem', fontSize: '0.8rem' }}
                                        onClick={() => {
                                            setError(null);
                                            clearError();
                                            setForgotSentMessage(null);
                                            setForgotEmail(loginEmail);
                                            setSubview('forgot');
                                        }}
                                    >
                                        Forgot password?
                                    </button>
                                </div>
                                <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                                    <input
                                        id={loginPasswordId}
                                        name="password"
                                        type={showLoginPwd ? 'text' : 'password'}
                                        className="input-field"
                                        value={loginPassword}
                                        onChange={(e) => setLoginPassword(e.target.value)}
                                        autoComplete="current-password"
                                        enterKeyHint="done"
                                        required
                                        style={{ paddingRight: '2.75rem' }}
                                        placeholder="Enter your password"
                                    />
                                    <button
                                        type="button"
                                        aria-pressed={showLoginPwd}
                                        aria-label={showLoginPwd ? 'Hide password' : 'Show password'}
                                        onClick={() => setShowLoginPwd((v) => !v)}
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
                                        {showLoginPwd ? <FaEyeSlash /> : <FaEye />}
                                    </button>
                                </div>
                            </div>

                            <button
                                type="submit"
                                className="btn-primary"
                                disabled={loading}
                                style={{ width: '100%', marginTop: '0.25rem' }}
                            >
                                {loading ? 'Signing In...' : 'Sign In'}
                            </button>
                        </form>

                        <div
                            style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.75rem',
                                color: 'var(--text-secondary)',
                                fontSize: '0.8rem',
                            }}
                        >
                            <span style={{ flex: 1, height: '1px', background: 'var(--glass-border)' }} />
                            <span>or</span>
                            <span style={{ flex: 1, height: '1px', background: 'var(--glass-border)' }} />
                        </div>

                        <button
                            type="button"
                            className="btn-sm"
                            disabled={loading}
                            onClick={handlePasskeyLogin}
                            style={{
                                width: '100%',
                                padding: '0.7rem 1rem',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                gap: '0.55rem',
                                fontSize: '0.92rem',
                            }}
                        >
                            <FaFingerprint />
                            <span>Sign in with Passkey</span>
                        </button>

                        <div className="oauth-btn-group">
                            <button
                                type="button"
                                className="btn-sm"
                                disabled={loading}
                                onClick={() => handleOAuthStart('google')}
                                style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    justifyContent: 'center',
                                    gap: '0.45rem',
                                    padding: '0.6rem 0.75rem',
                                }}
                            >
                                <FaGoogle />
                                <span>Continue with Google</span>
                            </button>
                            <button
                                type="button"
                                className="btn-sm"
                                disabled={loading}
                                onClick={() => handleOAuthStart('github')}
                                style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    justifyContent: 'center',
                                    gap: '0.45rem',
                                    padding: '0.6rem 0.75rem',
                                }}
                            >
                                <FaGithub />
                                <span>Continue with GitHub</span>
                            </button>
                            <button
                                type="button"
                                className="btn-sm"
                                disabled={loading}
                                onClick={() => handleOAuthStart('apple')}
                                style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    justifyContent: 'center',
                                    gap: '0.45rem',
                                    padding: '0.6rem 0.75rem',
                                }}
                            >
                                <FaApple />
                                <span>Continue with Apple</span>
                            </button>
                        </div>
                    </div>
                )}

                {activeTab === 'korgan_login' && effectiveSubview === 'mfa' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
                        <h2 style={{ textAlign: 'center', fontSize: '1.5rem' }}>Two-Factor Authentication</h2>
                        <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem', textAlign: 'center' }}>
                            Enter your 6-digit authenticator code or an 8-character backup code.
                        </p>

                        <ProblemAlert
                            error={error}
                            contextHint="Note: verification tickets are single-use. If your code failed, return to Sign In and re-enter your credentials."
                        />

                        <form
                            noValidate
                            onSubmit={handleMfaSubmit}
                            style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                        >
                            <div>
                                <label
                                    htmlFor={mfaCodeId}
                                    style={{
                                        display: 'block',
                                        marginBottom: '0.45rem',
                                        color: 'var(--text-secondary)',
                                        fontSize: '0.9rem',
                                    }}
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
                                    autoFocus
                                    required
                                    placeholder="6-digit TOTP or 8-char backup code"
                                />
                            </div>
                            <button type="submit" className="btn-primary" disabled={loading} style={{ width: '100%' }}>
                                {loading ? 'Verifying...' : 'Verify Code'}
                            </button>
                            <button
                                type="button"
                                className="btn-text"
                                onClick={handleBackFromMfa}
                                style={{ width: '100%' }}
                            >
                                Back to Sign In
                            </button>
                        </form>
                    </div>
                )}

                {activeTab === 'korgan_login' && effectiveSubview === 'forgot' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
                        <h2 style={{ textAlign: 'center', fontSize: '1.5rem' }}>Reset Password</h2>
                        <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem', textAlign: 'center' }}>
                            Enter your account email and we will send a password reset link.
                        </p>

                        <ProblemAlert error={error} />

                        {forgotSentMessage && (
                            <div
                                role="status"
                                aria-live="polite"
                                style={{
                                    padding: '0.85rem 1rem',
                                    borderRadius: 'var(--radius-sm)',
                                    background: 'rgba(52, 211, 153, 0.12)',
                                    border: '1px solid rgba(52, 211, 153, 0.35)',
                                    color: '#a7f3d0',
                                    fontSize: '0.88rem',
                                }}
                            >
                                {forgotSentMessage}
                            </div>
                        )}

                        <form
                            onSubmit={handleForgotPassword}
                            style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                        >
                            <div>
                                <label
                                    htmlFor={forgotEmailId}
                                    style={{
                                        display: 'block',
                                        marginBottom: '0.45rem',
                                        color: 'var(--text-secondary)',
                                        fontSize: '0.9rem',
                                    }}
                                >
                                    Email
                                </label>
                                <input
                                    id={forgotEmailId}
                                    name="email"
                                    type="email"
                                    className="input-field"
                                    value={forgotEmail}
                                    onChange={(e) => setForgotEmail(e.target.value)}
                                    autoComplete="email"
                                    spellCheck={false}
                                    autoCorrect="off"
                                    autoCapitalize="none"
                                    required
                                    placeholder="you@example.com"
                                />
                            </div>
                            <button type="submit" className="btn-primary" disabled={loading} style={{ width: '100%' }}>
                                {loading ? 'Sending...' : 'Send Reset Link'}
                            </button>
                            <button
                                type="button"
                                className="btn-text"
                                onClick={() => {
                                    setError(null);
                                    clearError();
                                    setForgotSentMessage(null);
                                    setSubview('login');
                                }}
                                style={{ width: '100%' }}
                            >
                                Back to Sign In
                            </button>
                        </form>
                    </div>
                )}

                {activeTab === 'korgan_register' && registrationOpen && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.15rem' }}>
                        <h2 style={{ textAlign: 'center', fontSize: '1.5rem' }}>Create Korgan Account</h2>

                        <ProblemAlert error={error} />

                        {registerDoneEmail ? (
                            <div
                                role="status"
                                aria-live="polite"
                                style={{
                                    padding: '1rem',
                                    borderRadius: 'var(--radius-sm)',
                                    background: 'rgba(52, 211, 153, 0.12)',
                                    border: '1px solid rgba(52, 211, 153, 0.35)',
                                    color: '#a7f3d0',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    gap: '0.75rem',
                                }}
                            >
                                <strong>Verification required</strong>
                                <p style={{ margin: 0, fontSize: '0.9rem' }}>
                                    Your account for <strong>{registerDoneEmail}</strong> has been created. Please check
                                    your email to verify and activate your account before signing in.
                                </p>
                                <button
                                    type="button"
                                    className="btn-primary"
                                    onClick={() => {
                                        setRegisterDoneEmail(null);
                                        setLoginEmail(registerDoneEmail);
                                        switchTab('korgan_login');
                                    }}
                                >
                                    Back to Sign In
                                </button>
                            </div>
                        ) : (
                            <form
                                onSubmit={handleRegister}
                                style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}
                            >
                                <div>
                                    <label
                                        htmlFor={regEmailId}
                                        style={{
                                            display: 'block',
                                            marginBottom: '0.45rem',
                                            color: 'var(--text-secondary)',
                                            fontSize: '0.9rem',
                                        }}
                                    >
                                        Email
                                    </label>
                                    <input
                                        id={regEmailId}
                                        name="email"
                                        type="email"
                                        className="input-field"
                                        value={regEmail}
                                        onChange={(e) => setRegEmail(e.target.value)}
                                        autoComplete="username"
                                        spellCheck={false}
                                        autoCorrect="off"
                                        autoCapitalize="none"
                                        enterKeyHint="next"
                                        required
                                        placeholder="you@example.com"
                                    />
                                </div>

                                <div>
                                    <label
                                        htmlFor={regUsernameId}
                                        style={{
                                            display: 'block',
                                            marginBottom: '0.45rem',
                                            color: 'var(--text-secondary)',
                                            fontSize: '0.9rem',
                                        }}
                                    >
                                        Username (optional)
                                    </label>
                                    <input
                                        id={regUsernameId}
                                        name="username"
                                        type="text"
                                        className="input-field"
                                        value={regUsername}
                                        onChange={(e) => setRegUsername(e.target.value)}
                                        autoComplete="off"
                                        spellCheck={false}
                                        autoCorrect="off"
                                        autoCapitalize="none"
                                        minLength={3}
                                        maxLength={30}
                                        pattern="[A-Za-z0-9_]{3,30}"
                                        enterKeyHint="next"
                                        placeholder="letters, digits, underscore (3–30)"
                                    />
                                </div>

                                <div>
                                    <label
                                        htmlFor={regPasswordId}
                                        style={{
                                            display: 'block',
                                            marginBottom: '0.45rem',
                                            color: 'var(--text-secondary)',
                                            fontSize: '0.9rem',
                                        }}
                                    >
                                        Password
                                    </label>
                                    <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                                        <input
                                            id={regPasswordId}
                                            name="password"
                                            type={showRegPwd ? 'text' : 'password'}
                                            className="input-field"
                                            value={regPassword}
                                            onChange={(e) => setRegPassword(e.target.value)}
                                            autoComplete="new-password"
                                            minLength={8}
                                            maxLength={128}
                                            enterKeyHint="done"
                                            required
                                            style={{ paddingRight: '2.75rem' }}
                                            placeholder="Minimum 8 characters"
                                        />
                                        <button
                                            type="button"
                                            aria-pressed={showRegPwd}
                                            aria-label={showRegPwd ? 'Hide password' : 'Show password'}
                                            onClick={() => setShowRegPwd((v) => !v)}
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
                                            {showRegPwd ? <FaEyeSlash /> : <FaEye />}
                                        </button>
                                    </div>
                                    <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '0.35rem' }}>
                                        8–128 characters (NIST SP 800-63B; spaces and passphrases supported).
                                    </div>
                                </div>

                                <button type="submit" className="btn-primary" disabled={loading} style={{ width: '100%' }}>
                                    {loading ? 'Creating Account...' : 'Create Account'}
                                </button>
                            </form>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}
