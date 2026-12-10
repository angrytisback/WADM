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

export function connectCloudflare(token: string): Promise<{ zones: DnsZone[] }> {
    return request<{ zones: DnsZone[] }>('/api/dns/providers/cloudflare', {
        method: 'PUT',
        body: JSON.stringify({ token }),
    });
}

export function disconnectCloudflare(): Promise<{ status: string }> {
    return request<{ status: string }>('/api/dns/providers/cloudflare', { method: 'DELETE' });
}

export function getZones(): Promise<DnsZone[]> {
    return request<DnsZone[]>('/api/dns/zones');
}

export function getRecords(zoneId: string): Promise<DnsRecordView[]> {
    return request<DnsRecordView[]>(`/api/dns/zones/${encodeURIComponent(zoneId)}/records`);
}
