import type {
    AdminApiErrorBody,
    AuthTokensResponse,
    AuditVerifyResponse,
    BanUserRequest,
    BanUserResponse,
    BootstrapRequest,
    BootstrapResponse,
    ChangePasswordRequest,
    DeletionScheduledResponse,
    DisableTotpRequest,
    EnableTotpRequest,
    FieldError,
    ForgotPasswordRequest,
    HealthResponse,
    JwksDocument,
    KorganErrorCode,
    KorganStatusResponse,
    ListSessionsParams,
    ListUsersParams,
    LoginRequest,
    LoginResponse,
    MessageResponse,
    OAuthCallbackParams,
    OAuthProvider,
    OAuthUrlResponse,
    PaginatedAuditLogsResponse,
    PaginatedUsersResponse,
    PasskeyItemResponse,
    PasskeyLoginFinishRequest,
    PasskeyLoginStartResponse,
    PasskeyRegistrationFinishRequest,
    PasskeyRegistrationFinishResponse,
    PasskeyRegistrationStartResponse,
    ProblemDetails,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    SessionResponse,
    TotpEnabledResponse,
    TotpSetupResponse,
    UnbanUserResponse,
    UnlockUserResponse,
    UpdateProfileRequest,
    UserDataExportResponse,
    UserProfileResponse,
    VerifyEmailRequest,
    VerifyMfaRequest,
    WsTicketResponse,
} from '../types/korgan';

export interface KorganApiErrorInit {
    status: number;
    code: KorganErrorCode;
    title: string;
    detail: string;
    instance?: string;
    errors?: FieldError[];
    retryAfterSecs?: number;
    problem?: ProblemDetails;
}

export class KorganApiError extends Error {
    readonly status: number;
    readonly code: KorganErrorCode;
    readonly title: string;
    readonly detail: string;
    readonly instance?: string;
    readonly errors: FieldError[];
    readonly retryAfterSecs?: number;
    readonly problem?: ProblemDetails;
    readonly isStepUpRequired: boolean;

    constructor(init: KorganApiErrorInit) {
        super(init.detail || init.title || `Request failed (${init.status})`);
        this.name = 'KorganApiError';
        this.status = init.status;
        this.code = init.code;
        this.title = init.title;
        this.detail = init.detail;
        this.instance = init.instance;
        this.errors = init.errors ?? [];
        this.retryAfterSecs = init.retryAfterSecs;
        this.problem = init.problem;
        this.isStepUpRequired =
            init.status === 403 &&
            init.code === 'AUTH_FORBIDDEN' &&
            /step-up|re-auth|auth_time|amr/i.test(init.detail);
    }

    formatErrorMessage(): string {
        if (this.errors.length > 0) {
            return this.errors.map((e) => `${e.field}: ${e.reason}`).join('; ');
        }
        return this.detail || this.title;
    }

    static async fromResponse(res: Response): Promise<KorganApiError> {
        const retryHeader = res.headers.get('Retry-After');
        const parsedRetry = retryHeader ? Number.parseInt(retryHeader, 10) : Number.NaN;
        const retryAfterSecs = Number.isFinite(parsedRetry) && parsedRetry >= 0 ? parsedRetry : undefined;

        let rawText = '';
        try {
            rawText = await res.text();
        } catch {
            rawText = '';
        }

        if (rawText) {
            try {
                const json = JSON.parse(rawText) as Record<string, unknown>;
                // RFC 9457 ProblemDetails
                if (typeof json.detail === 'string' && typeof json.code === 'string' && 'status' in json) {
                    const problem = json as unknown as ProblemDetails;
                    return new KorganApiError({
                        status: typeof problem.status === 'number' ? problem.status : res.status,
                        code: problem.code,
                        title: problem.title || res.statusText || 'Error',
                        detail: problem.detail,
                        instance: problem.instance,
                        errors: Array.isArray(problem.errors) ? problem.errors : [],
                        retryAfterSecs,
                        problem,
                    });
                }
                // WADM /api/korgan/* AdminApiErrorBody
                if (typeof json.error === 'string' || typeof json.detail === 'string') {
                    const adminErr = json as unknown as AdminApiErrorBody;
                    return new KorganApiError({
                        status: res.status,
                        code: (adminErr.code || 'INTERNAL_ERROR') as KorganErrorCode,
                        title: adminErr.error || res.statusText || 'Error',
                        detail: adminErr.detail || adminErr.error || res.statusText || 'Request failed',
                        retryAfterSecs,
                    });
                }
            } catch {
                // Non-JSON response body
            }
        }

        return new KorganApiError({
            status: res.status,
            code: res.status === 429 ? 'RATE_LIMIT_EXCEEDED' : 'INTERNAL_ERROR',
            title: res.statusText || `HTTP ${res.status}`,
            detail: rawText || res.statusText || `Request failed with status ${res.status}`,
            retryAfterSecs,
        });
    }
}

export class StepUpCancelledError extends Error {
    constructor(message = 'Step-up verification was cancelled.') {
        super(message);
        this.name = 'StepUpCancelledError';
    }
}

export function isStepUpRequired(err: unknown): boolean {
    if (err instanceof KorganApiError) {
        return err.isStepUpRequired;
    }
    return false;
}

export interface KorganFetchOptions {
    method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
    body?: unknown;
    headers?: HeadersInit;
    skipRefresh?: boolean;
    signal?: AbortSignal;
}

const REFRESH_EXCLUDED_PATHS = [
    '/api/v1/auth/login',
    '/api/v1/auth/register',
    '/api/v1/auth/mfa/verify',
    '/api/v1/auth/refresh',
    '/api/v1/auth/logout',
    '/api/v1/auth/verify-email',
    '/api/v1/auth/passkeys/login/',
    '/api/v1/auth/oauth/',
    '/api/v1/password/forgot',
    '/api/v1/password/reset',
    '/api/v1/password/change',
    '/api/v1/mfa/disable',
    '/api/v1/mfa/enable',
    '/api/v1/mfa/setup',
];

const REFRESHABLE_401_CODES = new Set<string>([
    'AUTH_TOKEN_EXPIRED',
    'AUTH_UNAUTHENTICATED',
]);

function isRefreshExcluded(path: string): boolean {
    return REFRESH_EXCLUDED_PATHS.some((prefix) => path.startsWith(prefix));
}

let inflightRefresh: Promise<boolean> | null = null;

async function performSingleFlightRefresh(): Promise<boolean> {
    if (inflightRefresh) {
        return inflightRefresh;
    }
    inflightRefresh = (async () => {
        try {
            const res = await fetch('/api/v1/auth/refresh', {
                method: 'POST',
                credentials: 'include',
                headers: {
                    Accept: 'application/json',
                    'X-Client-Type': 'web',
                },
            });
            return res.ok;
        } catch {
            return false;
        } finally {
            inflightRefresh = null;
        }
    })();
    return inflightRefresh;
}

async function parseJsonOrEmpty<T>(res: Response): Promise<T> {
    if (res.status === 204 || res.status === 205) {
        return undefined as T;
    }
    const contentLength = res.headers.get('Content-Length');
    if (contentLength === '0') {
        return undefined as T;
    }
    const text = await res.text();
    if (!text) {
        return undefined as T;
    }
    return JSON.parse(text) as T;
}

function buildKorganHeaders(extra?: HeadersInit, hasBody?: boolean): Headers {
    const headers = new Headers(extra);
    // Strict Cookie-vs-Bearer rule: never send Authorization on Korgan /api/v1/* calls
    headers.delete('Authorization');
    headers.set('Accept', 'application/json');
    headers.set('X-Client-Type', 'web');
    if (hasBody) {
        if (!headers.has('Content-Type')) {
            headers.set('Content-Type', 'application/json');
        }
    } else {
        headers.delete('Content-Type');
    }
    return headers;
}

export async function korganFetch<T>(path: string, options: KorganFetchOptions = {}): Promise<T> {
    const method = options.method ?? 'GET';
    const hasBody = options.body !== undefined;
    const headers = buildKorganHeaders(options.headers, hasBody);

    const requestInit: RequestInit = {
        method,
        credentials: 'include',
        headers,
        signal: options.signal,
        body: hasBody ? JSON.stringify(options.body) : undefined,
    };

    let res: Response;
    try {
        res = await fetch(path, requestInit);
    } catch (err) {
        throw new KorganApiError({
            status: 0,
            code: 'NETWORK_ERROR',
            title: 'Network Error',
            detail: err instanceof Error ? err.message : 'Unable to reach Korgan service.',
        });
    }

    if (!res.ok) {
        const initialErr = await KorganApiError.fromResponse(res);
        if (
            res.status === 401 &&
            !options.skipRefresh &&
            !isRefreshExcluded(path) &&
            REFRESHABLE_401_CODES.has(initialErr.code)
        ) {
            const refreshed = await performSingleFlightRefresh();
            if (refreshed) {
                let retryRes: Response;
                try {
                    retryRes = await fetch(path, {
                        ...requestInit,
                        headers: buildKorganHeaders(options.headers, hasBody),
                    });
                } catch (err) {
                    throw new KorganApiError({
                        status: 0,
                        code: 'NETWORK_ERROR',
                        title: 'Network Error',
                        detail:
                            err instanceof Error
                                ? err.message
                                : 'Unable to reach Korgan service.',
                    });
                }
                if (!retryRes.ok) {
                    throw await KorganApiError.fromResponse(retryRes);
                }
                return parseJsonOrEmpty<T>(retryRes);
            }
        }
        throw initialErr;
    }

    return parseJsonOrEmpty<T>(res);
}

export async function wadmKorganFetch<T>(
    path: string,
    options: Omit<KorganFetchOptions, 'skipRefresh'> = {}
): Promise<T> {
    const method = options.method ?? 'GET';
    const hasBody = options.body !== undefined;
    const headers = new Headers(options.headers);
    headers.set('Accept', 'application/json');
    if (hasBody && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
    }

    let res: Response;
    try {
        res = await fetch(path, {
            method,
            credentials: 'include',
            headers,
            signal: options.signal,
            body: hasBody ? JSON.stringify(options.body) : undefined,
        });
    } catch (err) {
        throw new KorganApiError({
            status: 0,
            code: 'NETWORK_ERROR',
            title: 'Network Error',
            detail: err instanceof Error ? err.message : 'Unable to reach WADM Korgan admin API.',
        });
    }

    if (!res.ok) {
        throw await KorganApiError.fromResponse(res);
    }

    return parseJsonOrEmpty<T>(res);
}

// ---------------------------------------------------------------------------
// Auth & Session Endpoints (/api/v1/auth/*)
// ---------------------------------------------------------------------------

/** Whether anonymous visitors may create an account (`WADM_ALLOW_REGISTRATION`). */
export function getRegistrationStatus(): Promise<{ registration_open: boolean }> {
    return korganFetch<{ registration_open: boolean }>('/api/v1/auth/registration-status', {
        skipRefresh: true,
    });
}

export function register(payload: RegisterRequest): Promise<RegisterResponse> {
    return korganFetch<RegisterResponse>('/api/v1/auth/register', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

export function login(payload: LoginRequest): Promise<LoginResponse> {
    return korganFetch<LoginResponse>('/api/v1/auth/login', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

export function verifyMfa(payload: VerifyMfaRequest): Promise<AuthTokensResponse> {
    return korganFetch<AuthTokensResponse>('/api/v1/auth/mfa/verify', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

// IMPORTANT: Web clients MUST omit JSON body on /auth/refresh
export function refreshSession(): Promise<AuthTokensResponse> {
    return korganFetch<AuthTokensResponse>('/api/v1/auth/refresh', {
        method: 'POST',
        skipRefresh: true,
    });
}

export function verifyEmail(payload: VerifyEmailRequest): Promise<MessageResponse> {
    return korganFetch<MessageResponse>('/api/v1/auth/verify-email', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

// IMPORTANT: Web clients MUST omit JSON body on /auth/logout
export function logout(): Promise<void> {
    return korganFetch<void>('/api/v1/auth/logout', {
        method: 'POST',
        skipRefresh: true,
    });
}

export function issueWsTicket(): Promise<WsTicketResponse> {
    return korganFetch<WsTicketResponse>('/api/v1/auth/ws-ticket', {
        method: 'POST',
    });
}

// ---------------------------------------------------------------------------
// OAuth2 Endpoints (/api/v1/auth/oauth/*)
// ---------------------------------------------------------------------------

export function getOAuthUrl(provider: OAuthProvider | string): Promise<OAuthUrlResponse> {
    return korganFetch<OAuthUrlResponse>(
        `/api/v1/auth/oauth/${encodeURIComponent(provider)}/url`,
        {
            method: 'GET',
            skipRefresh: true,
        }
    );
}

export function oauthCallback(params: OAuthCallbackParams): Promise<LoginResponse> {
    const query = new URLSearchParams({
        code: params.code,
        state: params.state,
    });
    return korganFetch<LoginResponse>(
        `/api/v1/auth/oauth/${encodeURIComponent(params.provider)}/callback?${query.toString()}`,
        {
            method: 'GET',
            skipRefresh: true,
        }
    );
}

// ---------------------------------------------------------------------------
// Passkey / WebAuthn Endpoints (/api/v1/auth/passkeys/* & /users/me/passkeys*)
// ---------------------------------------------------------------------------

export function startPasskeyRegistration(): Promise<PasskeyRegistrationStartResponse> {
    return korganFetch<PasskeyRegistrationStartResponse>('/api/v1/auth/passkeys/register/start', {
        method: 'POST',
    });
}

export function finishPasskeyRegistration(
    payload: PasskeyRegistrationFinishRequest
): Promise<PasskeyRegistrationFinishResponse> {
    return korganFetch<PasskeyRegistrationFinishResponse>('/api/v1/auth/passkeys/register/finish', {
        method: 'POST',
        body: payload,
    });
}

export function startPasskeyLogin(): Promise<PasskeyLoginStartResponse> {
    return korganFetch<PasskeyLoginStartResponse>('/api/v1/auth/passkeys/login/start', {
        method: 'POST',
        skipRefresh: true,
    });
}

export function finishPasskeyLogin(
    payload: PasskeyLoginFinishRequest
): Promise<AuthTokensResponse> {
    return korganFetch<AuthTokensResponse>('/api/v1/auth/passkeys/login/finish', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

export function listPasskeys(): Promise<PasskeyItemResponse[]> {
    return korganFetch<PasskeyItemResponse[]>('/api/v1/users/me/passkeys', {
        method: 'GET',
    });
}

export function deletePasskey(id: string): Promise<void> {
    return korganFetch<void>(`/api/v1/users/me/passkeys/${encodeURIComponent(id)}`, {
        method: 'DELETE',
    });
}

// ---------------------------------------------------------------------------
// Password & MFA Endpoints (/api/v1/password/* & /api/v1/mfa/*)
// ---------------------------------------------------------------------------

export function forgotPassword(payload: ForgotPasswordRequest): Promise<MessageResponse> {
    return korganFetch<MessageResponse>('/api/v1/password/forgot', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

export function resetPassword(payload: ResetPasswordRequest): Promise<MessageResponse> {
    return korganFetch<MessageResponse>('/api/v1/password/reset', {
        method: 'POST',
        body: payload,
        skipRefresh: true,
    });
}

export function changePassword(payload: ChangePasswordRequest): Promise<MessageResponse> {
    return korganFetch<MessageResponse>('/api/v1/password/change', {
        method: 'POST',
        body: payload,
    });
}

export function setupMfa(): Promise<TotpSetupResponse> {
    return korganFetch<TotpSetupResponse>('/api/v1/mfa/setup', {
        method: 'POST',
    });
}

export function enableMfa(payload: EnableTotpRequest | string): Promise<TotpEnabledResponse> {
    const body: EnableTotpRequest =
        typeof payload === 'string' ? { code: payload } : payload;
    return korganFetch<TotpEnabledResponse>('/api/v1/mfa/enable', {
        method: 'POST',
        body,
    });
}

export function disableMfa(payload: DisableTotpRequest | string): Promise<MessageResponse> {
    const body: DisableTotpRequest =
        typeof payload === 'string' ? { current_password: payload } : payload;
    return korganFetch<MessageResponse>('/api/v1/mfa/disable', {
        method: 'POST',
        body,
    });
}

// ---------------------------------------------------------------------------
// Sessions Endpoints (/api/v1/sessions*)
// ---------------------------------------------------------------------------

export function listSessions(params?: ListSessionsParams): Promise<SessionResponse[]> {
    const query = new URLSearchParams();
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    if (params?.offset !== undefined) query.set('offset', String(params.offset));
    const qs = query.toString();
    return korganFetch<SessionResponse[]>(`/api/v1/sessions${qs ? `?${qs}` : ''}`, {
        method: 'GET',
    });
}

export function revokeSession(id: string): Promise<void> {
    return korganFetch<void>(`/api/v1/sessions/${encodeURIComponent(id)}`, {
        method: 'DELETE',
    });
}

export function revokeAllOtherSessions(): Promise<void> {
    return korganFetch<void>('/api/v1/sessions', {
        method: 'DELETE',
    });
}

export const revokeAllSessions = revokeAllOtherSessions;

// ---------------------------------------------------------------------------
// User Profile & KVKK / GDPR Endpoints (/api/v1/users/me*)
// ---------------------------------------------------------------------------

export function getProfile(options?: { skipRefresh?: boolean }): Promise<UserProfileResponse> {
    return korganFetch<UserProfileResponse>('/api/v1/users/me', {
        method: 'GET',
        skipRefresh: options?.skipRefresh,
    });
}

export function updateProfile(payload: UpdateProfileRequest): Promise<UserProfileResponse> {
    return korganFetch<UserProfileResponse>('/api/v1/users/me', {
        method: 'PATCH',
        body: payload,
    });
}

export function scheduleDeletion(): Promise<DeletionScheduledResponse> {
    return korganFetch<DeletionScheduledResponse>('/api/v1/users/me', {
        method: 'DELETE',
    });
}

export function cancelDeletion(): Promise<UserProfileResponse> {
    return korganFetch<UserProfileResponse>('/api/v1/users/me/deletion/cancel', {
        method: 'POST',
    });
}

export function exportUserData(): Promise<UserDataExportResponse> {
    return korganFetch<UserDataExportResponse>('/api/v1/users/me/export', {
        method: 'GET',
    });
}

export const exportMyData = exportUserData;

// ---------------------------------------------------------------------------
// Korgan Admin Endpoints (/api/v1/admin/users*)
// ---------------------------------------------------------------------------

export function adminListUsers(params?: ListUsersParams): Promise<PaginatedUsersResponse> {
    const query = new URLSearchParams();
    if (params?.page !== undefined) query.set('page', String(params.page));
    if (params?.per_page !== undefined) query.set('per_page', String(params.per_page));
    const qs = query.toString();
    return korganFetch<PaginatedUsersResponse>(`/api/v1/admin/users${qs ? `?${qs}` : ''}`, {
        method: 'GET',
    });
}

export function adminBanUser(id: string, payload?: BanUserRequest): Promise<BanUserResponse> {
    return korganFetch<BanUserResponse>(`/api/v1/admin/users/${encodeURIComponent(id)}/ban`, {
        method: 'POST',
        body: payload ?? {},
    });
}

export function adminUnbanUser(id: string): Promise<UnbanUserResponse> {
    return korganFetch<UnbanUserResponse>(`/api/v1/admin/users/${encodeURIComponent(id)}/unban`, {
        method: 'POST',
    });
}

// ---------------------------------------------------------------------------
// Korgan Health & Discovery (/health*, /.well-known/jwks.json)
// ---------------------------------------------------------------------------

export function getHealthLive(): Promise<HealthResponse> {
    return korganFetch<HealthResponse>('/health/live', {
        method: 'GET',
        skipRefresh: true,
    });
}

export function getHealthReady(): Promise<HealthResponse> {
    return korganFetch<HealthResponse>('/health/ready', {
        method: 'GET',
        skipRefresh: true,
    });
}

export function getJwks(): Promise<JwksDocument> {
    return korganFetch<JwksDocument>('/.well-known/jwks.json', {
        method: 'GET',
        skipRefresh: true,
    });
}

// ---------------------------------------------------------------------------
// WADM Korgan Admin Bridge Endpoints (/api/korgan/*)
// ---------------------------------------------------------------------------

export function getKorganStatus(): Promise<KorganStatusResponse> {
    return wadmKorganFetch<KorganStatusResponse>('/api/korgan/status', {
        method: 'GET',
    });
}

export function bootstrapSuperadmin(payload: BootstrapRequest): Promise<BootstrapResponse> {
    return wadmKorganFetch<BootstrapResponse>('/api/korgan/bootstrap', {
        method: 'POST',
        body: payload,
    });
}

export function verifyAuditChain(): Promise<AuditVerifyResponse> {
    return wadmKorganFetch<AuditVerifyResponse>('/api/korgan/audit/verify', {
        method: 'POST',
    });
}

export function listKorganAuditLogs(params?: {
    page?: number;
    per_page?: number;
}): Promise<PaginatedAuditLogsResponse> {
    const query = new URLSearchParams();
    if (params?.page !== undefined) query.set('page', String(params.page));
    if (params?.per_page !== undefined) query.set('per_page', String(params.per_page));
    const qs = query.toString();
    return wadmKorganFetch<PaginatedAuditLogsResponse>(
        `/api/korgan/audit-logs${qs ? `?${qs}` : ''}`,
        { method: 'GET' }
    );
}

export function unlockKorganUser(id: string): Promise<UnlockUserResponse> {
    return wadmKorganFetch<UnlockUserResponse>(
        `/api/korgan/users/${encodeURIComponent(id)}/unlock`,
        { method: 'POST' }
    );
}
