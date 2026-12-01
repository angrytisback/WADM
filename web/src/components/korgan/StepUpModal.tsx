import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { FaFingerprint, FaShieldAlt } from 'react-icons/fa';
import * as korganApi from '../../api/korgan';
import { useKorganAuth } from '../../context/KorganAuthContext';
import { isMfaChallenge } from '../../types/korgan';
import { getPasskeyAssertion, isWebAuthnSupported, signalUnknownPasskeyCredential } from '../../utils/webauthn';
import ProblemAlert from './ProblemAlert';

type PasswordSubstep = 'password' | 'mfa';

function StepUpDialogContent() {
    const {
        user,
        stepUpReason,
        completeStepUp,
        cancelStepUp,
    } = useKorganAuth();

    const [substep, setSubstep] = useState<PasswordSubstep>('password');
    const [email, setEmail] = useState<string>(user?.email ?? '');
    const [password, setPassword] = useState('');
    const [mfaTicket, setMfaTicket] = useState<string | null>(null);
    const [mfaCode, setMfaCode] = useState('');
    const [loading, setLoading] = useState(false);
    const [infoMessage, setInfoMessage] = useState<string | null>(null);
    const [error, setError] = useState<unknown>(null);

    const dialogRef = useRef<HTMLDialogElement | null>(null);
    const abortRef = useRef<AbortController | null>(null);
    const settledRef = useRef(false);
    const titleId = useId();
    const emailId = useId();
    const passwordId = useId();
    const codeId = useId();

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        settledRef.current = false;
        if (!dialog.open) {
            dialog.showModal();
        }
        return () => {
            settledRef.current = true;
            abortRef.current?.abort();
            if (dialog.open) {
                dialog.close();
            }
        };
    }, []);

    const handlePasskeyStepUp = async () => {
        setLoading(true);
        setError(null);
        setInfoMessage(null);
        abortRef.current?.abort();
        const controller = new AbortController();
        abortRef.current = controller;

        const expectedUserId = user?.id;
        let credentialId = '';
        let rpId: string | undefined;
        try {
            const start = await korganApi.startPasskeyLogin();
            const assertion = await getPasskeyAssertion(start.options, {
                signal: controller.signal,
            });
            credentialId = assertion.credential.id;
            rpId = assertion.rpId;

            await korganApi.finishPasskeyLogin({
                challenge_id: start.challenge_id,
                credential: assertion.credential,
            });
            await completeStepUp(expectedUserId);
            settledRef.current = true;
        } catch (err) {
            if (err instanceof korganApi.KorganApiError && err.status === 404 && credentialId) {
                await signalUnknownPasskeyCredential(rpId, credentialId);
            }
            if (
                !(err instanceof korganApi.KorganApiError) &&
                err instanceof Error &&
                /cancelled|timed out|aborted/i.test(err.message)
            ) {
                setInfoMessage(err.message);
            } else {
                setError(err);
            }
        } finally {
            setLoading(false);
        }
    };

    const handlePasswordStepUp = async (e: FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        setInfoMessage(null);

        const expectedUserId = user?.id;
        try {
            if (substep === 'password') {
                const targetEmail = (user?.email ?? email).trim();
                const res = await korganApi.login({
                    email: targetEmail,
                    password,
                });
                if (isMfaChallenge(res)) {
                    setMfaTicket(res.mfa_ticket);
                    setMfaCode('');
                    setSubstep('mfa');
                    return;
                }
                await completeStepUp(expectedUserId);
                settledRef.current = true;
            } else if (mfaTicket) {
                await korganApi.verifyMfa({
                    mfa_ticket: mfaTicket,
                    code: mfaCode.trim(),
                });
                await completeStepUp(expectedUserId);
                settledRef.current = true;
            }
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    };

    const webAuthnAvailable = isWebAuthnSupported();

    return (
        <dialog
            ref={dialogRef}
            data-testid="stepup-modal"
            className="korgan-modal glass-panel"
            aria-labelledby={titleId}
            {...({ closedby: 'closerequest' } as Record<string, string>)}
            onCancel={(e) => {
                e.preventDefault();
                settledRef.current = true;
                cancelStepUp();
            }}
            onClose={() => {
                if (!settledRef.current && !dialogRef.current?.open) {
                    settledRef.current = true;
                    abortRef.current?.abort();
                    cancelStepUp();
                }
            }}
        >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                    <FaShieldAlt style={{ color: 'var(--accent-color)', fontSize: '1.25rem' }} />
                    <h1 id={titleId} style={{ fontSize: '1.25rem', margin: 0 }}>
                        Step-Up Verification Required
                    </h1>
                </div>

                <p
                    role="status"
                    aria-live="polite"
                    style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem', lineHeight: 1.45 }}
                >
                    {stepUpReason || 'Please re-authenticate to continue this sensitive action.'}
                </p>

                {infoMessage && (
                    <div
                        role="status"
                        style={{
                            padding: '0.65rem 0.85rem',
                            borderRadius: 'var(--radius-sm)',
                            background: 'rgba(56, 189, 248, 0.12)',
                            border: '1px solid rgba(56, 189, 248, 0.3)',
                            color: '#bae6fd',
                            fontSize: '0.85rem',
                        }}
                    >
                        {infoMessage}
                    </div>
                )}

                <ProblemAlert error={error} />

                {webAuthnAvailable && (
                    <button
                        type="button"
                        className="btn-primary"
                        autoFocus
                        disabled={loading}
                        onClick={handlePasskeyStepUp}
                        style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            gap: '0.5rem',
                            width: '100%',
                        }}
                    >
                        <FaFingerprint />
                        <span>{loading ? 'Verifying...' : 'Verify with Passkey'}</span>
                    </button>
                )}

                <div
                    style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.75rem',
                        color: 'var(--text-secondary)',
                        fontSize: '0.78rem',
                    }}
                >
                    <span style={{ flex: 1, height: '1px', background: 'var(--glass-border)' }} />
                    <span>or verify with password</span>
                    <span style={{ flex: 1, height: '1px', background: 'var(--glass-border)' }} />
                </div>

                <form
                    noValidate
                    onSubmit={handlePasswordStepUp}
                    style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}
                >
                    {substep === 'password' ? (
                        <>
                            <div>
                                <label
                                    htmlFor={emailId}
                                    style={{ display: 'block', marginBottom: '0.35rem', color: 'var(--text-secondary)', fontSize: '0.85rem' }}
                                >
                                    Account Email
                                </label>
                                <input
                                    id={emailId}
                                    name="stepup_email"
                                    type="email"
                                    className="input-field"
                                    value={user?.email ?? email}
                                    readOnly={Boolean(user?.email)}
                                    onChange={(e) => setEmail(e.target.value)}
                                    autoComplete="username"
                                    required
                                />
                            </div>
                            <div>
                                <label
                                    htmlFor={passwordId}
                                    style={{ display: 'block', marginBottom: '0.35rem', color: 'var(--text-secondary)', fontSize: '0.85rem' }}
                                >
                                    Password
                                </label>
                                <input
                                    id={passwordId}
                                    name="stepup_password"
                                    type="password"
                                    className="input-field"
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    autoComplete="current-password"
                                    required
                                    autoFocus={!webAuthnAvailable}
                                    placeholder="Current password"
                                />
                            </div>
                            <button type="submit" className="btn-sm" disabled={loading} style={{ padding: '0.65rem 1rem' }}>
                                {loading ? 'Verifying...' : 'Verify Password'}
                            </button>
                        </>
                    ) : (
                        <>
                            <div>
                                <label
                                    htmlFor={codeId}
                                    style={{ display: 'block', marginBottom: '0.35rem', color: 'var(--text-secondary)', fontSize: '0.85rem' }}
                                >
                                    MFA / Backup Code
                                </label>
                                <input
                                    id={codeId}
                                    name="stepup_code"
                                    type="text"
                                    inputMode="text"
                                    className="input-field"
                                    value={mfaCode}
                                    onChange={(e) => setMfaCode(e.target.value)}
                                    autoComplete="one-time-code"
                                    autoCorrect="off"
                                    autoCapitalize="none"
                                    spellCheck={false}
                                    maxLength={8}
                                    required
                                    autoFocus
                                    placeholder="6-digit TOTP or 8-char backup code"
                                />
                            </div>
                            <button type="submit" className="btn-primary" disabled={loading}>
                                {loading ? 'Verifying...' : 'Verify Code'}
                            </button>
                            <button
                                type="button"
                                className="btn-text"
                                onClick={() => {
                                    setSubstep('password');
                                    setMfaTicket(null);
                                    setError(null);
                                }}
                            >
                                Re-enter Password
                            </button>
                        </>
                    )}
                </form>

                <button
                    type="button"
                    className="btn-text"
                    onClick={() => {
                        settledRef.current = true;
                        cancelStepUp();
                    }}
                    style={{ alignSelf: 'flex-end' }}
                >
                    Cancel
                </button>
            </div>
        </dialog>
    );
}

export default function StepUpModal() {
    const { stepUpOpen } = useKorganAuth();
    if (!stepUpOpen) {
        return null;
    }
    return <StepUpDialogContent />;
}
