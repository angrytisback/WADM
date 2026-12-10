import { useCallback, useEffect, useId, useState } from 'react';
import type { FormEvent } from 'react';
import { FaCloud, FaExternalLinkAlt, FaSyncAlt } from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useModal } from '../context/ModalContext';
import {
    DnsApiError,
    connectCloudflare,
    disconnectCloudflare,
    getProviders,
    getRecords,
    getZones,
} from '../api/dns';
import type { DnsRecordView, DnsZone } from '../api/dns';

const TOKEN_PAGE = 'https://dash.cloudflare.com/profile/api-tokens';

function describeError(err: unknown): { message: string; fix?: string } {
    if (err instanceof DnsApiError) return { message: err.message, fix: err.fix };
    return { message: 'Could not reach the WADM server' };
}

export default function DnsManagement() {
    const { addToast } = useToast();
    const { confirm } = useModal();
    const tokenId = useId();

    const [loading, setLoading] = useState(true);
    const [connected, setConnected] = useState(false);
    const [zones, setZones] = useState<DnsZone[]>([]);
    const [zoneId, setZoneId] = useState<string>('');
    const [records, setRecords] = useState<DnsRecordView[]>([]);
    const [token, setToken] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<{ message: string; fix?: string } | null>(null);

    const loadZones = useCallback(async () => {
        const list = await getZones();
        setZones(list);
        setZoneId((current) => (list.some((z) => z.id === current) ? current : (list[0]?.id ?? '')));
    }, []);

    useEffect(() => {
        let cancelled = false;
        (async () => {
            try {
                const providers = await getProviders();
                const isConnected = providers.some((p) => p.provider === 'cloudflare' && p.connected);
                if (cancelled) return;
                setConnected(isConnected);
                if (isConnected) await loadZones();
            } catch (err) {
                if (!cancelled) setError(describeError(err));
            } finally {
                if (!cancelled) setLoading(false);
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [loadZones]);

    useEffect(() => {
        if (!connected || !zoneId) {
            setRecords([]);
            return;
        }
        let cancelled = false;
        getRecords(zoneId)
            .then((list) => {
                if (!cancelled) setRecords(list);
            })
            .catch((err) => {
                if (!cancelled) setError(describeError(err));
            });
        return () => {
            cancelled = true;
        };
    }, [connected, zoneId]);

    const handleConnect = async (e: FormEvent) => {
        e.preventDefault();
        if (!token.trim()) return;
        setBusy(true);
        setError(null);
        try {
            const result = await connectCloudflare(token.trim());
            setToken('');
            setZones(result.zones);
            setZoneId(result.zones[0]?.id ?? '');
            setConnected(true);
            addToast('Cloudflare connected', 'success');
        } catch (err) {
            setError(describeError(err));
        } finally {
            setBusy(false);
        }
    };

    const handleDisconnect = async () => {
        const ok = await confirm({
            title: 'Disconnect Cloudflare',
            message:
                'WADM will forget the API token. DNS records that WADM already created stay in Cloudflare.',
            confirmText: 'Disconnect Cloudflare',
            type: 'danger',
        });
        if (!ok) return;
        setBusy(true);
        try {
            await disconnectCloudflare();
            setConnected(false);
            setZones([]);
            setRecords([]);
            setZoneId('');
            addToast('Cloudflare disconnected', 'success');
        } catch (err) {
            setError(describeError(err));
        } finally {
            setBusy(false);
        }
    };

    if (loading) {
        return (
            <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>
                <FaSyncAlt className="spin" /> Loading DNS settings...
            </div>
        );
    }

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            {error && (
                <div
                    role="alert"
                    className="glass-panel"
                    style={{ padding: '1rem 1.25rem', borderRadius: '12px', border: '1px solid var(--danger-color, #f87171)' }}
                >
                    <strong>{error.message}</strong>
                    {error.fix && <div style={{ marginTop: '0.35rem' }}>{error.fix}</div>}
                </div>
            )}

            {!connected ? (
                <form
                    onSubmit={handleConnect}
                    className="glass-panel"
                    style={{ padding: '1.75rem', borderRadius: '16px', display: 'flex', flexDirection: 'column', gap: '1rem', maxWidth: '640px' }}
                >
                    <h2 style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '1.2rem' }}>
                        <FaCloud /> Connect Cloudflare
                    </h2>
                    <p style={{ color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                        Connect once and WADM can set up DNS records and certificates for you. Create an API token
                        limited to your domain with these permissions: <strong>Zone → DNS → Edit</strong> and{' '}
                        <strong>Zone → Zone → Read</strong>.
                    </p>
                    <a href={TOKEN_PAGE} target="_blank" rel="noreferrer noopener" style={{ display: 'inline-flex', gap: '0.4rem', alignItems: 'center' }}>
                        Create a token in Cloudflare <FaExternalLinkAlt size={12} />
                    </a>
                    <label htmlFor={tokenId} style={{ fontWeight: 600 }}>
                        API token
                    </label>
                    <input
                        id={tokenId}
                        className="input-field"
                        type="password"
                        autoComplete="off"
                        spellCheck={false}
                        value={token}
                        onChange={(e) => setToken(e.target.value)}
                    />
                    <button type="submit" className="btn btn-primary" disabled={busy || !token.trim()}>
                        {busy ? 'Connecting...' : 'Connect'}
                    </button>
                </form>
            ) : (
                <>
                    <div className="glass-panel" style={{ padding: '1.25rem 1.5rem', borderRadius: '16px', display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
                        <FaCloud />
                        <strong>Cloudflare connected</strong>
                        <select
                            aria-label="Domain"
                            className="input-field"
                            style={{ maxWidth: '280px' }}
                            value={zoneId}
                            onChange={(e) => setZoneId(e.target.value)}
                        >
                            {zones.map((z) => (
                                <option key={z.id} value={z.id}>
                                    {z.name}
                                </option>
                            ))}
                        </select>
                        <span style={{ flex: 1 }} />
                        <button type="button" className="btn btn-secondary" onClick={handleDisconnect} disabled={busy}>
                            Disconnect
                        </button>
                    </div>

                    <div className="glass-panel" style={{ padding: '1rem', borderRadius: '16px', overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                            <thead>
                                <tr style={{ borderBottom: '1px solid var(--border-color)' }}>
                                    <th style={{ padding: '0.6rem 0.8rem' }}>Type</th>
                                    <th style={{ padding: '0.6rem 0.8rem' }}>Name</th>
                                    <th style={{ padding: '0.6rem 0.8rem' }}>Value</th>
                                    <th style={{ padding: '0.6rem 0.8rem' }}>TTL</th>
                                    <th style={{ padding: '0.6rem 0.8rem' }} />
                                </tr>
                            </thead>
                            <tbody>
                                {records.map((r) => (
                                    <tr key={r.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                                        <td style={{ padding: '0.6rem 0.8rem' }}>{r.type}</td>
                                        <td style={{ padding: '0.6rem 0.8rem' }}>{r.name}</td>
                                        <td style={{ padding: '0.6rem 0.8rem', wordBreak: 'break-all' }}>{r.content}</td>
                                        <td style={{ padding: '0.6rem 0.8rem' }}>{r.ttl === 1 ? 'auto' : r.ttl}</td>
                                        <td style={{ padding: '0.6rem 0.8rem' }}>
                                            {r.managed && (
                                                <span title="Created by WADM" style={{ padding: '0.1rem 0.5rem', borderRadius: '999px', background: 'rgba(56,189,248,0.15)', color: 'var(--accent-color)', fontSize: '0.72rem', fontWeight: 700 }}>
                                                    WADM
                                                </span>
                                            )}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </>
            )}
        </div>
    );
}
