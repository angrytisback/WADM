/* eslint-disable react-refresh/only-export-components */
import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import * as korganApi from '../api/korgan';
import { KorganApiError, StepUpCancelledError, isStepUpRequired } from '../api/korgan';
import {
    getPasskeyAssertion,
    signalUnknownPasskeyCredential,
} from '../utils/webauthn';
import {
    isMfaChallenge,
    type DeletionScheduledResponse,
    type LoginResponse,
    type MfaChallengeResponse,
    type OAuthProvider,
    type RegisterResponse,
    type UserProfileResponse,
} from '../types/korgan';

const SESSION_HINT_KEY = 'korgan_had_session';
const PENDING_DELETION_KEY = 'korgan_pending_deletion';

function setSessionHint(active: boolean): void {
    try {
        if (active) {
            localStorage.setItem(SESSION_HINT_KEY, '1');
        } else {
            localStorage.removeItem(SESSION_HINT_KEY);
            localStorage.removeItem(PENDING_DELETION_KEY);
        }
    } catch {
        // Ignore storage restrictions
    }
}

function hasSessionHint(): boolean {
    try {
        return localStorage.getItem(SESSION_HINT_KEY) === '1';
    } catch {
        return false;
    }
}

function loadPendingDeletionHint(): DeletionScheduledResponse | null {
    try {
        if (!hasSessionHint()) return null;
        const raw = localStorage.getItem(PENDING_DELETION_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw) as Partial<DeletionScheduledResponse>;
        if (
            typeof parsed.status === 'string' &&
            typeof parsed.deletion_scheduled_at === 'string' &&
            typeof parsed.grace_days === 'number'
        ) {
            return {
                status: parsed.status,
                deletion_scheduled_at: parsed.deletion_scheduled_at,
                grace_days: parsed.grace_days,
            };
        }
        return null;
    } catch {
        return null;
    }
}

function savePendingDeletionHint(state: DeletionScheduledResponse | null): void {
    try {
        if (state) {
            localStorage.setItem(PENDING_DELETION_KEY, JSON.stringify(state));
        } else {
            localStorage.removeItem(PENDING_DELETION_KEY);
        }
    } catch {
        // Ignore storage restrictions
    }
}

export type PendingDeletionState = DeletionScheduledResponse;

export interface KorganAuthContextType {
    user: UserProfileResponse | null;
    isAuthenticated: boolean;
    isLoading: boolean;
    error: KorganApiError | string | null;
    mfaPending: MfaChallengeResponse | null;
    pendingDeletion: DeletionScheduledResponse | null;
    stepUpOpen: boolean;
    stepUpReason: string | null;
    refreshProfile: () => Promise<UserProfileResponse | null>;
    refreshSession: () => Promise<void>;
    login: (
        email: string,
        password: string,
        deviceName?: string
    ) => Promise<'authenticated' | 'mfa_required'>;
    verifyMfa: (code: string, deviceName?: string) => Promise<void>;
    loginWithPasskey: () => Promise<void>;
    completeOAuthCallback: (
        provider: OAuthProvider | string,
        code: string,
        state: string
    ) => Promise<'authenticated' | 'mfa_required'>;
    register: (email: string, password: string, username?: string) => Promise<RegisterResponse>;
    logout: () => Promise<void>;
    clearSession: () => void;
    clearError: () => void;
    clearMfaPending: () => void;
    scheduleDeletion: () => Promise<DeletionScheduledResponse>;
    cancelDeletion: () => Promise<UserProfileResponse>;
    setPendingDeletion: (state: DeletionScheduledResponse | null) => void;
    executeWithStepUp: <T>(operation: () => Promise<T>, reason?: string) => Promise<T>;
    completeStepUp: (expectedUserId?: string) => Promise<void>;
    cancelStepUp: () => void;
}

const KorganAuthContext = createContext<KorganAuthContextType | undefined>(undefined);

export function useKorganAuth(): KorganAuthContextType {
    const ctx = useContext(KorganAuthContext);
    if (!ctx) {
        throw new Error('useKorganAuth must be used within a KorganAuthProvider');
    }
    return ctx;
}

interface PendingStepUpWaiter {
    resolve: () => void;
    reject: (err: Error) => void;
}

export function KorganAuthProvider({ children }: { children: ReactNode }) {
    const [user, setUser] = useState<UserProfileResponse | null>(null);
    const [isLoading, setIsLoading] = useState<boolean>(true);
    const [error, setError] = useState<KorganApiError | string | null>(null);
    const [mfaPending, setMfaPending] = useState<MfaChallengeResponse | null>(null);
    const [pendingDeletion, setPendingDeletionState] = useState<DeletionScheduledResponse | null>(
        () => loadPendingDeletionHint()
    );
    const [stepUpOpen, setStepUpOpen] = useState<boolean>(false);
    const [stepUpReason, setStepUpReason] = useState<string | null>(null);

    const userRef = useRef<UserProfileResponse | null>(user);
    const pendingDeletionRef = useRef<DeletionScheduledResponse | null>(pendingDeletion);
    const stepUpExpectedUserIdRef = useRef<string | null>(null);
    const stepUpWaiterRef = useRef<PendingStepUpWaiter | null>(null);
    const passkeyAbortRef = useRef<AbortController | null>(null);

    useEffect(() => {
        userRef.current = user;
    }, [user]);

    useEffect(() => {
        pendingDeletionRef.current = pendingDeletion;
    }, [pendingDeletion]);

    const setPendingDeletion = useCallback(
        (
            next:
                | DeletionScheduledResponse
                | null
                | ((prev: DeletionScheduledResponse | null) => DeletionScheduledResponse | null)
        ) => {
            setPendingDeletionState((prev) => {
                const resolved = typeof next === 'function' ? next(prev) : next;
                savePendingDeletionHint(resolved);
                return resolved;
            });
        },
        []
    );

    const clearSession = useCallback(() => {
        setSessionHint(false);
        setUser(null);
        setMfaPending(null);
        setPendingDeletion(null);
        setError(null);
        stepUpExpectedUserIdRef.current = null;
        if (stepUpWaiterRef.current) {
            stepUpWaiterRef.current.reject(new StepUpCancelledError());
            stepUpWaiterRef.current = null;
        }
        setStepUpOpen(false);
        setStepUpReason(null);
    }, [setPendingDeletion]);

    const refreshProfile = useCallback(async (): Promise<UserProfileResponse | null> => {
        try {
            const profile = await korganApi.getProfile({ skipRefresh: !hasSessionHint() });
            setUser(profile);
            if (profile.status === 'pending_deletion') {
                setPendingDeletion((prev) =>
                    prev ?? {
                        status: 'pending_deletion',
                        deletion_scheduled_at: new Date().toISOString(),
                        grace_days: 30,
                    }
                );
            } else {
                setPendingDeletion(null);
            }
            setSessionHint(true);
            setError(null);
            return profile;
        } catch (err) {
            if (err instanceof KorganApiError) {
                if (err.status === 403 && pendingDeletionRef.current !== null) {
                    // Retain pendingDeletion banner so the user can click Cancel Deletion
                    return null;
                }
                if (err.status === 401) {
                    setSessionHint(false);
                    setUser(null);
                    setPendingDeletion(null);
                    return null;
                }
            }
            return null;
        }
    }, [setPendingDeletion]);

    useEffect(() => {
        let mounted = true;
        const init = async () => {
            if (!hasSessionHint()) {
                setIsLoading(false);
                return;
            }
            try {
                await refreshProfile();
            } finally {
                if (mounted) {
                    setIsLoading(false);
                }
            }
        };
        init();
        return () => {
            mounted = false;
        };
    }, [refreshProfile]);

    const refreshSession = useCallback(async (): Promise<void> => {
        await korganApi.refreshSession();
        setSessionHint(true);
    }, []);

    const login = useCallback(
        async (
            email: string,
            password: string,
            deviceName?: string
        ): Promise<'authenticated' | 'mfa_required'> => {
            setError(null);
            try {
                const res: LoginResponse = await korganApi.login({
                    email,
                    password,
                    device_name: deviceName,
                });
                if (isMfaChallenge(res)) {
                    setMfaPending(res);
                    return 'mfa_required';
                }
                setMfaPending(null);
                setSessionHint(true);
                await refreshProfile();
                return 'authenticated';
            } catch (err) {
                const msg =
                    err instanceof KorganApiError
                        ? err.formatErrorMessage()
                        : err instanceof Error
                          ? err.message
                          : 'Sign in failed';
                setError(msg);
                throw err;
            }
        },
        [refreshProfile]
    );

    const verifyMfa = useCallback(
        async (code: string, deviceName?: string): Promise<void> => {
            if (!mfaPending) {
                throw new Error('No pending MFA challenge.');
            }
            setError(null);
            try {
                await korganApi.verifyMfa({
                    mfa_ticket: mfaPending.mfa_ticket,
                    code,
                    device_name: deviceName,
                });
                setMfaPending(null);
                setSessionHint(true);
                await refreshProfile();
            } catch (err) {
                const msg =
                    err instanceof KorganApiError
                        ? err.formatErrorMessage()
                        : err instanceof Error
                          ? err.message
                          : 'MFA verification failed';
                setError(msg);
                throw err;
            }
        },
        [mfaPending, refreshProfile]
    );

    const loginWithPasskey = useCallback(async (): Promise<void> => {
        setError(null);
        passkeyAbortRef.current?.abort();
        const controller = new AbortController();
        passkeyAbortRef.current = controller;

        const start = await korganApi.startPasskeyLogin();
        const { credential, rpId } = await getPasskeyAssertion(start.options, {
            signal: controller.signal,
        });

        try {
            await korganApi.finishPasskeyLogin({
                challenge_id: start.challenge_id,
                credential,
            });
            setMfaPending(null);
            setSessionHint(true);
            await refreshProfile();
        } catch (err) {
            if (err instanceof KorganApiError && err.status === 404) {
                await signalUnknownPasskeyCredential(rpId, credential.id);
            }
            const msg =
                err instanceof KorganApiError
                    ? err.formatErrorMessage()
                    : err instanceof Error
                      ? err.message
                      : 'Passkey sign-in failed';
            setError(msg);
            throw err;
        }
    }, [refreshProfile]);

    const completeOAuthCallback = useCallback(
        async (
            provider: OAuthProvider | string,
            code: string,
            state: string
        ): Promise<'authenticated' | 'mfa_required'> => {
            setError(null);
            try {
                const res = await korganApi.oauthCallback({ provider, code, state });
                if (isMfaChallenge(res)) {
                    setMfaPending(res);
                    return 'mfa_required';
                }
                setMfaPending(null);
                setSessionHint(true);
                await refreshProfile();
                return 'authenticated';
            } catch (err) {
                const msg =
                    err instanceof KorganApiError
                        ? err.formatErrorMessage()
                        : err instanceof Error
                          ? err.message
                          : 'OAuth sign-in failed';
                setError(msg);
                throw err;
            }
        },
        [refreshProfile]
    );

    const register = useCallback(
        async (email: string, password: string, username?: string): Promise<RegisterResponse> => {
            setError(null);
            const payload = username?.trim()
                ? { email, password, username: username.trim() }
                : { email, password };
            return korganApi.register(payload);
        },
        []
    );

    const logout = useCallback(async (): Promise<void> => {
        try {
            await korganApi.logout();
        } catch {
            // Clear client state even if server session was already invalidated
        } finally {
            clearSession();
        }
    }, [clearSession]);

    const scheduleDeletion = useCallback(async (): Promise<DeletionScheduledResponse> => {
        const res = await korganApi.scheduleDeletion();
        setPendingDeletion(res);
        setUser((prev) => (prev ? { ...prev, status: 'pending_deletion' } : prev));
        return res;
    }, [setPendingDeletion]);

    const cancelDeletion = useCallback(async (): Promise<UserProfileResponse> => {
        const profile = await korganApi.cancelDeletion();
        setPendingDeletion(null);
        setUser(profile);
        setSessionHint(true);
        return profile;
    }, [setPendingDeletion]);

    const completeStepUp = useCallback(
        async (explicitExpectedUserId?: string): Promise<void> => {
            const expectedUserId =
                explicitExpectedUserId ??
                stepUpExpectedUserIdRef.current ??
                userRef.current?.id ??
                null;
            setSessionHint(true);
            const profile = await refreshProfile();
            if (!profile || (expectedUserId && profile.id !== expectedUserId)) {
                const mismatchErr = new KorganApiError({
                    status: 403,
                    code: 'AUTH_FORBIDDEN',
                    title: 'Account Verification Mismatch',
                    detail: !profile
                        ? 'Unable to verify your active account after step-up authentication.'
                        : 'Passkey belongs to a different account. Step-up was cancelled and your session was cleared for safety.',
                });
                const waiter = stepUpWaiterRef.current;
                stepUpWaiterRef.current = null;
                stepUpExpectedUserIdRef.current = null;
                try {
                    await korganApi.logout();
                } catch {
                    // Best-effort revocation of unintended session
                }
                clearSession();
                setError(mismatchErr);
                waiter?.reject(mismatchErr);
                throw mismatchErr;
            }
            stepUpExpectedUserIdRef.current = null;
            setStepUpOpen(false);
            setStepUpReason(null);
            const waiter = stepUpWaiterRef.current;
            stepUpWaiterRef.current = null;
            waiter?.resolve();
        },
        [clearSession, refreshProfile]
    );

    const cancelStepUp = useCallback((): void => {
        stepUpExpectedUserIdRef.current = null;
        setStepUpOpen(false);
        setStepUpReason(null);
        const waiter = stepUpWaiterRef.current;
        stepUpWaiterRef.current = null;
        waiter?.reject(new StepUpCancelledError());
    }, []);

    const executeWithStepUp = useCallback(
        async <T,>(operation: () => Promise<T>, reason?: string): Promise<T> => {
            try {
                return await operation();
            } catch (err) {
                if (!isStepUpRequired(err)) {
                    throw err;
                }

                // Wait for user to complete step-up verification in StepUpModal
                await new Promise<void>((resolve, reject) => {
                    if (stepUpWaiterRef.current) {
                        stepUpWaiterRef.current.reject(new StepUpCancelledError());
                    }
                    stepUpExpectedUserIdRef.current = userRef.current?.id ?? null;
                    stepUpWaiterRef.current = { resolve, reject };
                    setStepUpReason(
                        (err instanceof KorganApiError ? err.detail : null) ||
                            reason ||
                            'Re-authentication required to perform this sensitive action.'
                    );
                    setStepUpOpen(true);
                });

                // Automatically retry the blocked operation once after step-up succeeds
                return await operation();
            }
        },
        []
    );

    const clearError = useCallback(() => setError(null), []);
    const clearMfaPending = useCallback(() => setMfaPending(null), []);

    const isAuthenticated = user !== null || pendingDeletion !== null;

    return (
        <KorganAuthContext.Provider
            value={{
                user,
                isAuthenticated,
                isLoading,
                error,
                mfaPending,
                pendingDeletion,
                stepUpOpen,
                stepUpReason,
                refreshProfile,
                refreshSession,
                login,
                verifyMfa,
                loginWithPasskey,
                completeOAuthCallback,
                register,
                logout,
                clearSession,
                clearError,
                clearMfaPending,
                scheduleDeletion,
                cancelDeletion,
                setPendingDeletion,
                executeWithStepUp,
                completeStepUp,
                cancelStepUp,
            }}
        >
            {children}
        </KorganAuthContext.Provider>
    );
}
