import { useId, useState } from 'react';
import type { FormEvent } from 'react';
import { FaInfoCircle } from 'react-icons/fa';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import AuthPortal from './korgan/AuthPortal';

export default function Login() {
    const [username, setUsername] = useState('admin');
    const [password, setPassword] = useState('');
    const [code, setCode] = useState('');
    const { login } = useAuth();
    const { addToast } = useToast();
    const [loading, setLoading] = useState(false);

    const usernameId = useId();
    const passwordId = useId();
    const codeId = useId();

    const normalizedUsername = username.trim() || 'admin';
    const isAdminLogin = normalizedUsername.toLowerCase() === 'admin';

    const handleSubmit = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);

        try {
            const payload = isAdminLogin
                ? { username: normalizedUsername, password, code }
                : { username: normalizedUsername, password };
            const res = await fetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify(payload),
            });

            if (res.ok) {
                const data = await res.json();
                login(data.token, { username: data.username, role: data.role });
                addToast('Login successful', 'success');
            } else {
                const err = await res.json();
                addToast(typeof err === 'string' ? err : 'Login failed', 'error');
            }
        } catch {
            addToast('Login error', 'error');
        } finally {
            setLoading(false);
        }
    };

    const wadmLoginForm = (
        <div>
            <h2 style={{ textAlign: 'center', marginBottom: '1.5rem', fontSize: '1.55rem' }}>
                WADM Panel Login
            </h2>
            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                <div>
                    <label
                        htmlFor={usernameId}
                        style={{ display: 'block', marginBottom: '0.5rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}
                    >
                        Username
                    </label>
                    <input
                        id={usernameId}
                        type="text"
                        className="input-field"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        autoComplete="username"
                        required
                        placeholder="admin"
                    />
                </div>
                <div>
                    <label
                        htmlFor={passwordId}
                        style={{ display: 'block', marginBottom: '0.5rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}
                    >
                        Password
                    </label>
                    <input
                        id={passwordId}
                        type="password"
                        className="input-field"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="current-password"
                        required
                        placeholder="••••••••"
                    />
                </div>
                {isAdminLogin ? (
                    <div>
                        <label
                            htmlFor={codeId}
                            style={{ display: 'block', marginBottom: '0.5rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}
                        >
                            Authenticator Code
                        </label>
                        <input
                            id={codeId}
                            type="text"
                            inputMode="numeric"
                            className="input-field"
                            value={code}
                            onChange={(e) => {
                                const val = e.target.value.replace(/[^0-9]/g, '');
                                if (val.length <= 6) setCode(val);
                            }}
                            autoComplete="one-time-code"
                            placeholder="000 000"
                            required
                            maxLength={6}
                            style={{ textAlign: 'center', letterSpacing: '0.2em', fontSize: '1.2rem' }}
                        />
                    </div>
                ) : (
                    <div
                        style={{
                            fontSize: '0.8rem',
                            color: 'var(--text-secondary)',
                            padding: '0.55rem 0.75rem',
                            background: 'rgba(56, 189, 248, 0.08)',
                            borderRadius: '6px',
                            border: '1px solid rgba(56, 189, 248, 0.2)',
                        }}
                    >
                        Signing in as <strong>{normalizedUsername}</strong> (2FA code is only required for <code>admin</code>).
                    </div>
                )}

                <button type="submit" className="btn-primary" disabled={loading} style={{ marginTop: '0.5rem', width: '100%' }}>
                    {loading ? 'Verifying...' : 'Login'}
                </button>
                <div
                    style={{
                        marginTop: '0.5rem',
                        fontSize: '0.78rem',
                        color: 'var(--text-secondary)',
                        textAlign: 'center',
                        lineHeight: 1.4,
                        padding: '0.5rem',
                        background: 'rgba(255, 255, 255, 0.03)',
                        borderRadius: '6px',
                        border: '1px solid rgba(255, 255, 255, 0.06)',
                    }}
                >
                    <FaInfoCircle style={{ marginRight: '0.4rem', verticalAlign: '-2px', color: 'var(--accent-color)' }} aria-hidden="true" /><strong>Security policy:</strong> TOTP is set up only once. 2FA and passwords cannot be reset, and there is no recovery access.
                </div>
            </form>
        </div>
    );

    return <AuthPortal wadmLoginForm={wadmLoginForm} />;
}
