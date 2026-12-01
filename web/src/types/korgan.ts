// Korgan IAM & WADM Korgan Admin TypeScript types
// Strictly erasableSyntaxOnly-compliant (no enums, no namespaces).

export type AccountStatus =
    | 'unverified'
    | 'active'
    | 'suspended'
    | 'deactivated'
    | 'pending_deletion';

export type KorganUserRole = 'user' | 'admin' | 'superadmin';

export type OAuthProvider = 'google' | 'github' | 'apple';

export type AuditEventStatus = 'success' | 'failure' | 'blocked';

export type KorganErrorCode =
    | 'REQUEST_MALFORMED'
    | 'VALIDATION_FAILED'
    | 'AUTH_INVALID_CREDENTIALS'
    | 'AUTH_UNAUTHENTICATED'
    | 'AUTH_TOKEN_INVALID'
    | 'AUTH_TOKEN_EXPIRED'
    | 'AUTH_TOKEN_REUSE_DETECTED'
    | 'AUTH_FORBIDDEN'
    | 'RESOURCE_NOT_FOUND'
    | 'METHOD_NOT_ALLOWED'
    | 'REQUEST_TIMEOUT'
    | 'RESOURCE_CONFLICT'
    | 'PAYLOAD_TOO_LARGE'
    | 'UNSUPPORTED_MEDIA_TYPE'
    | 'RATE_LIMIT_EXCEEDED'
    | 'INTERNAL_ERROR'
    | 'SERVICE_UNAVAILABLE'
    | 'NETWORK_ERROR'
    | (string & {});

export interface FieldError {
    field: string;
    reason: string;
}

export interface ProblemDetails {
    type: string;
    title: string;
    status: number;
    detail: string;
    instance: string;
    code: KorganErrorCode;
    timestamp: string;
    errors?: FieldError[];
}

export interface AdminApiErrorBody {
    error: string;
    code: string;
    detail: string;
}

export interface RegisterRequest {
    email: string;
    password: string;
    username?: string;
}

export interface RegisterResponse {
    user_id: string;
    email: string;
    status: AccountStatus | string;
    verification_required: boolean;
}

export interface LoginRequest {
    email: string;
    password: string;
    device_name?: string;
}

export interface AuthTokensResponse {
    access_token?: string;
    refresh_token?: string;
    token_type: string;
    expires_in: number;
    session_id: string;
}

export interface MfaChallengeResponse {
    mfa_ticket: string;
    expires_in_secs: number;
}

export type LoginResponse = AuthTokensResponse | MfaChallengeResponse;

export function isMfaChallenge(res: LoginResponse): res is MfaChallengeResponse {
    return (
        typeof res === 'object' &&
        res !== null &&
        'mfa_ticket' in res &&
        typeof res.mfa_ticket === 'string'
    );
}

export interface VerifyMfaRequest {
    mfa_ticket: string;
    code: string;
    device_name?: string;
}

export interface VerifyEmailRequest {
    token: string;
}

export interface MessageResponse {
    message: string;
}

export interface WsTicketResponse {
    ticket: string;
    expires_in: number;
}

export interface OAuthUrlResponse {
    url: string;
    state: string;
}

export interface OAuthCallbackParams {
    provider: OAuthProvider | string;
    code: string;
    state: string;
}

// WebAuthn / Passkey JSON shapes (webauthn-rs CreationChallengeResponse / RequestChallengeResponse)
export interface WebAuthnCredentialDescriptorJSON {
    type: PublicKeyCredentialType;
    id: string;
    transports?: AuthenticatorTransport[];
}

export interface WebAuthnCreationOptionsJSON {
    rp: PublicKeyCredentialRpEntity;
    user: {
        id: string;
        name: string;
        displayName: string;
    };
    challenge: string;
    pubKeyCredParams: PublicKeyCredentialParameters[];
    timeout?: number;
    excludeCredentials?: WebAuthnCredentialDescriptorJSON[];
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    attestation?: AttestationConveyancePreference;
    extensions?: AuthenticationExtensionsClientInputs;
}

export interface WebAuthnRequestOptionsJSON {
    challenge: string;
    timeout?: number;
    rpId?: string;
    allowCredentials?: WebAuthnCredentialDescriptorJSON[];
    userVerification?: UserVerificationRequirement;
    extensions?: AuthenticationExtensionsClientInputs;
}

export interface CreationOptionsWrapper {
    publicKey: WebAuthnCreationOptionsJSON;
}

export interface RequestOptionsWrapper {
    publicKey: WebAuthnRequestOptionsJSON;
}

export interface RegisterPublicKeyCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    response: {
        attestationObject: string;
        clientDataJSON: string;
        transports?: string[];
    };
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
}

export interface PublicKeyCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    response: {
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
        userHandle: string | null;
    };
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
}

export interface PasskeyRegistrationStartResponse {
    challenge_id: string;
    options: CreationOptionsWrapper;
}

export interface PasskeyRegistrationFinishRequest {
    challenge_id: string;
    name?: string;
    credential: RegisterPublicKeyCredentialJSON;
}

export interface PasskeyRegistrationFinishResponse {
    id: string;
    name: string;
    created_at: string;
}

export interface PasskeyLoginStartResponse {
    challenge_id: string;
    options: RequestOptionsWrapper;
}

export interface PasskeyLoginFinishRequest {
    challenge_id: string;
    credential: PublicKeyCredentialJSON;
}

export interface PasskeyItemResponse {
    id: string;
    name: string;
    last_used_at: string | null;
    created_at: string;
}

export interface ForgotPasswordRequest {
    email: string;
}

export interface ResetPasswordRequest {
    token: string;
    new_password: string;
}

export interface ChangePasswordRequest {
    current_password: string;
    new_password: string;
}

export interface TotpSetupResponse {
    secret: string;
    qr_code_svg: string;
}

export interface EnableTotpRequest {
    code: string;
}

export interface TotpEnabledResponse {
    backup_codes: string[];
}

export interface DisableTotpRequest {
    current_password: string;
}

export interface ListSessionsParams {
    limit?: number;
    offset?: number;
}

export interface SessionResponse {
    id: string;
    device_name: string | null;
    user_agent: string | null;
    ip_address: string;
    is_current: boolean;
    last_active_at: string;
    created_at: string;
}

export interface UserProfileResponse {
    id: string;
    email: string;
    username: string | null;
    status: AccountStatus | string;
    mfa_enabled: boolean;
    created_at: string;
}

export interface UpdateProfileRequest {
    username: string | null;
}

export interface DeletionScheduledResponse {
    status: 'pending_deletion' | string;
    deletion_scheduled_at: string;
    grace_days: number;
}

export interface ExportedSessionResponse {
    id: string;
    ip_address: string;
    user_agent: string | null;
    device_name: string | null;
    amr: string[];
    created_at: string;
    last_active_at: string;
    expires_at: string;
    revoked_at: string | null;
}

export interface ExportedPasskeyResponse {
    id: string;
    name: string;
    last_used_at: string | null;
    created_at: string;
}

export interface ExportedOAuthAccountResponse {
    id: string;
    provider: string;
    provider_user_id: string;
    created_at: string;
}

export interface ExportedAuditLogResponse {
    id: string;
    event_type: string;
    event_status: AuditEventStatus | string;
    actor_ip: string | null;
    user_agent: string | null;
    metadata: Record<string, unknown>;
    created_at: string;
}

export interface UserDataExportResponse {
    exported_at: string;
    profile: UserProfileResponse;
    sessions: ExportedSessionResponse[];
    passkeys: ExportedPasskeyResponse[];
    oauth_accounts: ExportedOAuthAccountResponse[];
    audit_logs: ExportedAuditLogResponse[];
    truncated: boolean;
}

export interface ListUsersParams {
    page?: number;
    per_page?: number;
}

export interface AdminUserItemResponse {
    id: string;
    email: string;
    username: string | null;
    role: KorganUserRole | string;
    status: AccountStatus | string;
    email_verified: boolean;
    mfa_enabled: boolean;
    created_at: string;
    updated_at: string;
}

export interface PaginatedUsersResponse {
    items: AdminUserItemResponse[];
    total: number;
    page: number;
    per_page: number;
    total_pages: number;
}

export interface BanUserRequest {
    reason?: string;
}

export interface BanUserResponse {
    id: string;
    status: AccountStatus | string;
    banned: boolean;
}

export interface UnbanUserResponse {
    id: string;
    status: AccountStatus | string;
    unbanned: boolean;
}

export interface JwkKey {
    kty: string;
    crv?: string;
    alg?: string;
    kid?: string;
    use?: string;
    x?: string;
    [key: string]: unknown;
}

export interface JwksDocument {
    keys: JwkKey[];
}

export interface JwksSummary {
    key_count: number;
    algorithms: string[];
    kids: string[];
    keys: JwkKey[];
}

export interface KorganStatusResponse {
    backend_mode: string;
    storage: string;
    ready: boolean;
    readiness_error?: string;
    environment: string;
    bootstrapped: boolean;
    has_admin_user: boolean;
    user_count: number;
    audit_log_count: number;
    jwks: JwksSummary;
}

export interface BootstrapRequest {
    email: string;
    password: string;
    username?: string;
}

export interface BootstrapResponse {
    id: string;
    email: string;
    username: string | null;
    role: KorganUserRole | string;
    status: AccountStatus | string;
    created_at: string;
}

export interface BrokenAuditLinkResponse {
    record_index: number;
    log_id: string;
    reason: string;
}

export interface AuditVerifyResponse {
    valid: boolean;
    verified_count: number;
    broken_link?: BrokenAuditLinkResponse;
}

export interface KorganAuditLog {
    id: string;
    user_id: string | null;
    actor_ip: string | null;
    user_agent: string | null;
    request_id: string;
    event_type: string;
    event_status: AuditEventStatus | string;
    metadata: Record<string, unknown>;
    prev_hash: string | null;
    entry_hash: string | null;
    created_at: string;
}

export interface PaginatedAuditLogsResponse {
    items: KorganAuditLog[];
    total: number;
    page: number;
    per_page: number;
    total_pages: number;
}

export interface UnlockUserResponse {
    id: string;
    email: string;
    unlocked: boolean;
}

export interface HealthResponse {
    status: 'ok' | string;
}
