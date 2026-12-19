export interface DnsZone {
    id: string;
    name: string;
}

export interface DnsRecordView {
    id: string;
    type: string;
    name: string;
    content: string;
    ttl: number;
    priority: number | null;
    proxied: boolean;
    managed: boolean;
}

export interface DnsProviderStatus {
    provider: string;
    connected: boolean;
}

/** Error from the DNS API; `fix` tells the user what to do next. */
export class DnsApiError extends Error {
    readonly status: number;
    readonly fix?: string;

    constructor(message: string, status: number, fix?: string) {
        super(message);
        this.name = 'DnsApiError';
        this.status = status;
        this.fix = fix;
    }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(path, {
        ...init,
        headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    });
    let body: unknown = null;
    try {
        body = await res.json();
    } catch {
        body = null;
    }
    if (!res.ok) {
        const data = (body ?? {}) as { error?: string; fix?: string };
        throw new DnsApiError(data.error || `Request failed (${res.status})`, res.status, data.fix);
    }
    return body as T;
}

export function getProviders(): Promise<DnsProviderStatus[]> {
    return request<DnsProviderStatus[]>('/api/dns/providers');
}

export function connectProvider(provider: string, token: string): Promise<{ zones: DnsZone[] }> {
    return request<{ zones: DnsZone[] }>(`/api/dns/providers/${encodeURIComponent(provider)}`, {
        method: 'PUT',
        body: JSON.stringify({ token }),
    });
}

export function disconnectProvider(provider: string): Promise<{ status: string }> {
    return request<{ status: string }>(`/api/dns/providers/${encodeURIComponent(provider)}`, {
        method: 'DELETE',
    });
}

export function connectCloudflare(token: string): Promise<{ zones: DnsZone[] }> {
    return connectProvider('cloudflare', token);
}

export function disconnectCloudflare(): Promise<{ status: string }> {
    return disconnectProvider('cloudflare');
}

export function getZones(): Promise<DnsZone[]> {
    return request<DnsZone[]>('/api/dns/zones');
}

export function getRecords(zoneId: string): Promise<DnsRecordView[]> {
    return request<DnsRecordView[]>(`/api/dns/zones/${encodeURIComponent(zoneId)}/records`);
}

export type PlanKind = 'panel' | 'mail' | 'app';
export type PlanStatus = 'pending' | 'applying' | 'applied' | 'incomplete' | 'reverted';

export interface PlanItemView {
    index: number;
    desired: {
        type: string;
        name: string;
        content: string;
        ttl: number;
        priority: number | null;
        proxied: boolean;
    };
    action: { kind: 'create' } | { kind: 'unchanged' } | { kind: 'conflict'; existing: DnsRecordView[] };
    state: { kind: string; message?: string };
}

export interface StoredPlan {
    id: string;
    zone_id: string;
    zone_name: string;
    kind: PlanKind;
    app_id?: string;
    items: PlanItemView[];
    status: PlanStatus;
    expires_at: number;
}

export interface PlanRequest {
    kind: PlanKind;
    domain: string;
    app_id?: string;
    host?: string;
    ip?: string;
    ip6?: string;
}

export function createPlan(req: PlanRequest): Promise<StoredPlan> {
    return request<StoredPlan>('/api/dns/plans', { method: 'POST', body: JSON.stringify(req) });
}

export function getPlan(id: string): Promise<StoredPlan> {
    return request<StoredPlan>(`/api/dns/plans/${encodeURIComponent(id)}`);
}

export function applyPlan(id: string, overwrite: number[]): Promise<{ job_id: string }> {
    return request<{ job_id: string }>(`/api/dns/plans/${encodeURIComponent(id)}/apply`, {
        method: 'POST',
        body: JSON.stringify({ overwrite }),
    });
}

export function revertPlan(id: string): Promise<{ job_id: string }> {
    return request<{ job_id: string }>(`/api/dns/plans/${encodeURIComponent(id)}/revert`, {
        method: 'POST',
    });
}

export interface VerifyCheck {
    id: string;
    label: string;
    status: 'ok' | 'pending' | 'manual' | 'warn';
    fix?: string;
    link?: string;
}

export function verifyPlan(id: string): Promise<{ checks: VerifyCheck[] }> {
    return request<{ checks: VerifyCheck[] }>(`/api/dns/plans/${encodeURIComponent(id)}/verify`);
}

/** Adds the DKIM config volume to an installed mail stack and re-creates it. */
export function updateMailserverStack(): Promise<{ status: string; job_id?: string }> {
    return request<{ status: string; job_id?: string }>('/api/apps/mailserver/update-stack', {
        method: 'POST',
    });
}
