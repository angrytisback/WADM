import { useState, useEffect, useCallback } from 'react';
import {
    FaHeartbeat, FaSync, FaServer, FaUserShield,
    FaCogs, FaHdd, FaTools, FaArrowRight
} from 'react-icons/fa';
import type { SystemStats, SystemInfo, DependencyReport } from '../types';

interface HealthCheckProps {
    onNavigate: (tab: string) => void;
}

type CheckSeverity = 'pass' | 'warn' | 'fail' | 'unknown';

interface EndpointResult<T> {
    ok: boolean;
    status: number;
    latencyMs: number;
    data: T | null;
    error: string | null;
}

interface ApiHealthPayload {
    status?: string;
}

interface IamReadyPayload {
    status?: string;
    ready?: boolean;
    checks?: Record<string, unknown>;
    error?: string;
    detail?: string;
    message?: string;
}

interface HealthCheckSnapshot {
    checkedAt: Date;
    apiHealth: EndpointResult<ApiHealthPayload>;
    iamReady: EndpointResult<IamReadyPayload>;
    systemStats: EndpointResult<SystemStats>;
    systemInfo: EndpointResult<SystemInfo>;
    dependencies: EndpointResult<DependencyReport>;
}

async function timedFetch<T>(url: string): Promise<EndpointResult<T>> {
    const start = performance.now();
    try {
        const res = await fetch(url);
        const latencyMs = Math.max(1, Math.round(performance.now() - start));
        let data: T | null = null;
        const text = await res.text();
        if (text) {
            try {
                data = JSON.parse(text) as T;
            } catch {
                data = null;
            }
        }
        return {
            ok: res.ok,
            status: res.status,
            latencyMs,
            data,
            error: res.ok ? null : `HTTP ${res.status}`,
        };
    } catch (err) {
        const latencyMs = Math.max(1, Math.round(performance.now() - start));
        return {
            ok: false,
            status: 0,
            latencyMs,
            data: null,
            error: err instanceof Error ? err.message : 'Network error',
        };
    }
}

function formatUptime(seconds: number): string {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return `${days}d ${hours}h ${minutes}m`;
}

function getBadgeProps(severity: CheckSeverity): { className: string; style?: React.CSSProperties } {
    if (severity === 'pass') return { className: 'badge success' };
    if (severity === 'warn') return { className: 'badge warning' };
    if (severity === 'fail') {
        return {
            className: 'badge',
            style: {
                background: 'rgba(217, 130, 130, 0.14)',
                color: 'var(--danger)',
                border: '1px solid rgba(217, 130, 130, 0.28)',
            },
        };
    }
    return { className: 'badge neutral' };
}

function getSeverityColor(severity: CheckSeverity): string {
    if (severity === 'pass') return 'var(--success)';
    if (severity === 'warn') return 'var(--warning)';
    if (severity === 'fail') return 'var(--danger)';
    return 'var(--text-secondary)';
}

async function fetchSnapshot(): Promise<HealthCheckSnapshot> {
    const [apiHealth, iamReady, systemStats, systemInfo, dependencies] = await Promise.all([
        timedFetch<ApiHealthPayload>('/api/health'),
        timedFetch<IamReadyPayload>('/health/ready'),
        timedFetch<SystemStats>('/api/system/stats'),
        timedFetch<SystemInfo>('/api/system/info'),
        timedFetch<DependencyReport>('/api/system/dependencies'),
    ]);
    return {
        checkedAt: new Date(),
        apiHealth,
        iamReady,
        systemStats,
        systemInfo,
        dependencies,
    };
}

export default function HealthCheck({ onNavigate }: HealthCheckProps) {
    const [snapshot, setSnapshot] = useState<HealthCheckSnapshot | null>(null);
    const [loading, setLoading] = useState<boolean>(true);

    const runChecks = useCallback(async () => {
        setLoading(true);
        const next = await fetchSnapshot();
        setSnapshot(next);
        setLoading(false);
    }, []);

    useEffect(() => {
        let cancelled = false;
        void fetchSnapshot().then((next) => {
            if (!cancelled) {
                setSnapshot(next);
                setLoading(false);
            }
        });
        return () => {
            cancelled = true;
        };
    }, []);

    const computeApiSeverity = (snap: HealthCheckSnapshot): { severity: CheckSeverity; label: string } => {
        if (!snap.apiHealth.ok) return { severity: 'fail', label: snap.apiHealth.error || 'Unreachable' };
        const statusText = snap.apiHealth.data?.status;
        if (statusText && statusText.toLowerCase() !== 'ok') {
            return { severity: 'warn', label: statusText };
        }
        return { severity: 'pass', label: statusText ? statusText.toUpperCase() : `HTTP ${snap.apiHealth.status}` };
    };

    const computeIamSeverity = (snap: HealthCheckSnapshot): { severity: CheckSeverity; label: string } => {
        if (!snap.iamReady.ok) {
            return { severity: 'fail', label: snap.iamReady.error || `HTTP ${snap.iamReady.status}` };
        }
        const d = snap.iamReady.data;
        if (d?.ready === false || (d?.status && d.status.toLowerCase() !== 'ok' && d.status.toLowerCase() !== 'ready')) {
            return { severity: 'fail', label: d.status || 'Not Ready' };
        }
        return { severity: 'pass', label: d?.status ? d.status.toUpperCase() : 'READY' };
    };

    const computeServicesSeverity = (snap: HealthCheckSnapshot): { severity: CheckSeverity; label: string } => {
        if (!snap.systemStats.ok || !snap.systemStats.data) {
            return { severity: 'fail', label: snap.systemStats.error || 'Unavailable' };
        }
        const s = snap.systemStats.data;
        if (s.failed_services > 0) {
            return { severity: 'fail', label: `${s.failed_services} Failed` };
        }
        const ramPct = s.ram_total > 0 ? (s.ram_used / s.ram_total) * 100 : 0;
        if (s.cpu_usage >= 90 || ramPct >= 90) {
            return { severity: 'warn', label: 'High Load' };
        }
        return { severity: 'pass', label: `${s.active_services} Active` };
    };

    const computeStorageSeverity = (snap: HealthCheckSnapshot): { severity: CheckSeverity; label: string } => {
        if (!snap.systemInfo.ok || !snap.systemInfo.data) {
            return { severity: 'fail', label: snap.systemInfo.error || 'Unavailable' };
        }
        const disks = snap.systemInfo.data.smart ?? [];
        const unhealthy = disks.filter((d) => {
            const h = d.health.toLowerCase();
            return h !== 'passed' && h !== 'ok' && h !== 'healthy';
        });
        if (unhealthy.length > 0) {
            return { severity: 'fail', label: `${unhealthy.length} SMART Alert` };
        }
        const stats = snap.systemStats.data;
        const diskPct = stats && stats.disk_total > 0 ? (stats.disk_used / stats.disk_total) * 100 : 0;
        if (diskPct >= 90) {
            return { severity: 'warn', label: `${Math.round(diskPct)}% Disk Used` };
        }
        if (disks.length > 0) {
            return { severity: 'pass', label: `${disks.length} Disks OK` };
        }
        return { severity: 'pass', label: `Uptime ${formatUptime(snap.systemInfo.data.uptime)}` };
    };

    const computeDepsSeverity = (snap: HealthCheckSnapshot): { severity: CheckSeverity; label: string } => {
        if (!snap.dependencies.ok || !snap.dependencies.data) {
            return { severity: 'fail', label: snap.dependencies.error || 'Unavailable' };
        }
        const rep = snap.dependencies.data;
        if (rep.critical_missing) {
            return { severity: 'fail', label: 'Critical Missing' };
        }
        const missingOptional = rep.dependencies.filter((d) => !d.installed).length;
        if (missingOptional > 0) {
            return { severity: 'warn', label: `${missingOptional} Optional Missing` };
        }
        return { severity: 'pass', label: `${rep.dependencies.length}/${rep.dependencies.length} Installed` };
    };

    const severities = snapshot
        ? [
              computeApiSeverity(snapshot),
              computeIamSeverity(snapshot),
              computeServicesSeverity(snapshot),
              computeStorageSeverity(snapshot),
              computeDepsSeverity(snapshot),
          ]
        : [];

    const failCount = severities.filter((s) => s.severity === 'fail').length;
    const warnCount = severities.filter((s) => s.severity === 'warn').length;
    const passCount = severities.filter((s) => s.severity === 'pass').length;

    const overallSeverity: CheckSeverity = !snapshot
        ? 'unknown'
        : failCount > 0
          ? 'fail'
          : warnCount > 0
            ? 'warn'
            : 'pass';

    const overallBadge = getBadgeProps(overallSeverity);

    const statsData = snapshot?.systemStats.data;
    const ramPct = statsData && statsData.ram_total > 0 ? Math.round((statsData.ram_used / statsData.ram_total) * 100) : null;
    const swapPct = statsData && statsData.swap_total > 0 ? Math.round((statsData.swap_used / statsData.swap_total) * 100) : null;
    const diskPct = statsData && statsData.disk_total > 0 ? Math.round((statsData.disk_used / statsData.disk_total) * 100) : null;

    const iamChecks = snapshot?.iamReady.data?.checks
        ? Object.entries(snapshot.iamReady.data.checks)
        : [];

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Summary Header */}
            <div
                className="glass-panel"
                style={{
                    padding: '1.5rem',
                    display: 'flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '1rem',
                }}
            >
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                    <div
                        style={{
                            padding: '0.85rem',
                            borderRadius: '10px',
                            background: 'rgba(122, 162, 196, 0.12)',
                            color: getSeverityColor(overallSeverity),
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            fontSize: '1.4rem',
                        }}
                    >
                        <FaHeartbeat />
                    </div>
                    <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                            <h2 style={{ margin: 0, fontSize: '1.25rem', color: 'var(--text-primary)' }}>
                                Live Health Diagnostics
                            </h2>
                            <span className={overallBadge.className} style={overallBadge.style}>
                                {loading && !snapshot
                                    ? 'Checking...'
                                    : `${passCount}/${severities.length} Passing${failCount > 0 ? ` · ${failCount} Failed` : ''}${warnCount > 0 ? ` · ${warnCount} Warning` : ''}`}
                            </span>
                        </div>
                        <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                            {snapshot
                                ? `Last checked: ${snapshot.checkedAt.toLocaleTimeString()}`
                                : 'Running live subsystem probes...'}
                        </div>
                    </div>
                </div>

                <button
                    type="button"
                    className="btn-primary"
                    onClick={() => void runChecks()}
                    disabled={loading}
                    style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
                >
                    <FaSync className={loading ? 'spin' : undefined} />
                    {loading ? 'Running...' : 'Run Check'}
                </button>
            </div>

            {snapshot && (
                <div
                    style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
                        gap: '1.25rem',
                    }}
                >
                    {/* 1. API Health */}
                    {(() => {
                        const res = computeApiSeverity(snapshot);
                        const badge = getBadgeProps(res.severity);
                        return (
                            <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                        <FaServer style={{ color: 'var(--accent-color)' }} />
                                        <span>WADM API</span>
                                    </div>
                                    <span className={badge.className} style={badge.style}>{res.label}</span>
                                </div>
                                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                                    <div>Endpoint: <code>/api/health</code></div>
                                    <div>HTTP Status: <strong style={{ color: 'var(--text-primary)' }}>{snapshot.apiHealth.status || 'ERR'}</strong></div>
                                    <div>Latency: <strong style={{ color: 'var(--text-primary)' }}>{snapshot.apiHealth.latencyMs} ms</strong></div>
                                    {snapshot.apiHealth.error && (
                                        <div style={{ color: 'var(--danger)' }}>Error: {snapshot.apiHealth.error}</div>
                                    )}
                                </div>
                            </div>
                        );
                    })()}

                    {/* 2. IAM Readiness */}
                    {(() => {
                        const res = computeIamSeverity(snapshot);
                        const badge = getBadgeProps(res.severity);
                        const detail =
                            snapshot.iamReady.data?.error ||
                            snapshot.iamReady.data?.detail ||
                            snapshot.iamReady.data?.message ||
                            snapshot.iamReady.error;
                        return (
                            <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                        <FaUserShield style={{ color: 'var(--accent-color)' }} />
                                        <span>IAM Readiness</span>
                                    </div>
                                    <span className={badge.className} style={badge.style}>{res.label}</span>
                                </div>
                                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                                    <div>Endpoint: <code>/health/ready</code></div>
                                    <div>HTTP Status: <strong style={{ color: 'var(--text-primary)' }}>{snapshot.iamReady.status || 'ERR'}</strong></div>
                                    <div>Latency: <strong style={{ color: 'var(--text-primary)' }}>{snapshot.iamReady.latencyMs} ms</strong></div>
                                    {iamChecks.length > 0 && (
                                        <div style={{ marginTop: '0.25rem', display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                                            {iamChecks.map(([k, v]) => (
                                                <span key={k} className="badge neutral">
                                                    {k}: {String(v)}
                                                </span>
                                            ))}
                                        </div>
                                    )}
                                    {detail && (
                                        <div style={{ color: res.severity === 'fail' ? 'var(--danger)' : 'var(--warning)' }}>
                                            {detail}
                                        </div>
                                    )}
                                </div>
                                {res.severity !== 'pass' && (
                                    <button
                                        type="button"
                                        className="btn-sm"
                                        onClick={() => onNavigate('users')}
                                        style={{ alignSelf: 'flex-start', display: 'flex', alignItems: 'center', gap: '0.4rem', marginTop: 'auto' }}
                                    >
                                        <span>Inspect IAM Overview</span>
                                        <FaArrowRight size={11} />
                                    </button>
                                )}
                            </div>
                        );
                    })()}

                    {/* 3. Services & Compute */}
                    {(() => {
                        const res = computeServicesSeverity(snapshot);
                        const badge = getBadgeProps(res.severity);
                        return (
                            <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                        <FaCogs style={{ color: 'var(--accent-color)' }} />
                                        <span>Services &amp; Resources</span>
                                    </div>
                                    <span className={badge.className} style={badge.style}>{res.label}</span>
                                </div>
                                {statsData ? (
                                    <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.4rem' }}>
                                        <div>Active Services: <strong style={{ color: 'var(--text-primary)' }}>{statsData.active_services}</strong></div>
                                        <div>
                                            Failed Services:{' '}
                                            <strong style={{ color: statsData.failed_services > 0 ? 'var(--danger)' : 'var(--success)' }}>
                                                {statsData.failed_services}
                                            </strong>
                                        </div>
                                        <div>CPU Usage: <strong style={{ color: 'var(--text-primary)' }}>{Math.round(statsData.cpu_usage)}%</strong></div>
                                        <div>RAM Usage: <strong style={{ color: 'var(--text-primary)' }}>{ramPct !== null ? `${ramPct}%` : 'N/A'}</strong></div>
                                        {swapPct !== null && (
                                            <div>Swap Usage: <strong style={{ color: 'var(--text-primary)' }}>{swapPct}%</strong></div>
                                        )}
                                    </div>
                                ) : (
                                    <div style={{ fontSize: '0.85rem', color: 'var(--danger)' }}>
                                        {snapshot.systemStats.error || 'Failed to load system stats'}
                                    </div>
                                )}
                                {res.severity !== 'pass' && (
                                    <button
                                        type="button"
                                        className="btn-sm"
                                        onClick={() => onNavigate(statsData && statsData.failed_services > 0 ? 'services' : 'usage')}
                                        style={{ alignSelf: 'flex-start', display: 'flex', alignItems: 'center', gap: '0.4rem', marginTop: 'auto' }}
                                    >
                                        <span>{statsData && statsData.failed_services > 0 ? 'Open Services' : 'Open System Usage'}</span>
                                        <FaArrowRight size={11} />
                                    </button>
                                )}
                            </div>
                        );
                    })()}

                    {/* 4. Storage & SMART */}
                    {(() => {
                        const res = computeStorageSeverity(snapshot);
                        const badge = getBadgeProps(res.severity);
                        const info = snapshot.systemInfo.data;
                        const disks = info?.smart ?? [];
                        return (
                            <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                        <FaHdd style={{ color: 'var(--accent-color)' }} />
                                        <span>Storage &amp; S.M.A.R.T.</span>
                                    </div>
                                    <span className={badge.className} style={badge.style}>{res.label}</span>
                                </div>
                                {info ? (
                                    <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                                        <div>Host: <strong style={{ color: 'var(--text-primary)' }}>{info.host_name}</strong> · Uptime: <strong style={{ color: 'var(--text-primary)' }}>{formatUptime(info.uptime)}</strong></div>
                                        {diskPct !== null && (
                                            <div>Root Disk Usage: <strong style={{ color: 'var(--text-primary)' }}>{diskPct}%</strong></div>
                                        )}
                                        {disks.length > 0 ? (
                                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginTop: '0.25rem' }}>
                                                {disks.map((d) => {
                                                    const ok = ['passed', 'ok', 'healthy'].includes(d.health.toLowerCase());
                                                    return (
                                                        <div key={d.serial || d.name} style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
                                                            <span style={{ color: 'var(--text-primary)' }}>{d.name} ({d.model})</span>
                                                            <span style={{ color: ok ? 'var(--success)' : 'var(--danger)', fontWeight: 600 }}>
                                                                {d.health}{d.temperature !== null ? ` · ${d.temperature}°C` : ''}
                                                            </span>
                                                        </div>
                                                    );
                                                })}
                                            </div>
                                        ) : (
                                            <div>No S.M.A.R.T. disks reported</div>
                                        )}
                                    </div>
                                ) : (
                                    <div style={{ fontSize: '0.85rem', color: 'var(--danger)' }}>
                                        {snapshot.systemInfo.error || 'Failed to load system info'}
                                    </div>
                                )}
                                {res.severity !== 'pass' && (
                                    <button
                                        type="button"
                                        className="btn-sm"
                                        onClick={() => onNavigate('info')}
                                        style={{ alignSelf: 'flex-start', display: 'flex', alignItems: 'center', gap: '0.4rem', marginTop: 'auto' }}
                                    >
                                        <span>Open System Info</span>
                                        <FaArrowRight size={11} />
                                    </button>
                                )}
                            </div>
                        );
                    })()}
                </div>
            )}

            {/* 5. Hardware & Dependencies */}
            {snapshot && (() => {
                const res = computeDepsSeverity(snapshot);
                const badge = getBadgeProps(res.severity);
                const rep = snapshot.dependencies.data;
                return (
                    <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                                <FaTools style={{ color: 'var(--accent-color)' }} />
                                <span>Hardware &amp; System Dependencies</span>
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                                <span className={badge.className} style={badge.style}>{res.label}</span>
                                {res.severity !== 'pass' && (
                                    <button
                                        type="button"
                                        className="btn-sm"
                                        onClick={() => onNavigate('settings')}
                                        style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
                                    >
                                        <span>Open Settings</span>
                                        <FaArrowRight size={11} />
                                    </button>
                                )}
                            </div>
                        </div>

                        {rep ? (
                            <div
                                style={{
                                    display: 'grid',
                                    gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
                                    gap: '0.75rem',
                                }}
                            >
                                {rep.dependencies.map((dep) => {
                                    const depSeverity: CheckSeverity = dep.installed ? 'pass' : dep.optional ? 'warn' : 'fail';
                                    const depBadge = getBadgeProps(depSeverity);
                                    return (
                                        <div
                                            key={dep.command}
                                            style={{
                                                padding: '0.75rem',
                                                borderRadius: 'var(--radius-sm)',
                                                background: 'var(--surface-2)',
                                                border: '1px solid var(--glass-border)',
                                                display: 'flex',
                                                flexDirection: 'column',
                                                gap: '0.35rem',
                                            }}
                                        >
                                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
                                                <strong style={{ color: 'var(--text-primary)', fontSize: '0.9rem' }}>{dep.name}</strong>
                                                <span className={depBadge.className} style={depBadge.style}>
                                                    {dep.installed ? 'Installed' : dep.optional ? 'Optional Missing' : 'Missing'}
                                                </span>
                                            </div>
                                            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                                Command: <code>{dep.command}</code>
                                            </div>
                                            {!dep.installed && dep.install_hint && (
                                                <div style={{ fontSize: '0.78rem', color: 'var(--warning)' }}>
                                                    Hint: <code>{dep.install_hint}</code>
                                                </div>
                                            )}
                                        </div>
                                    );
                                })}
                            </div>
                        ) : (
                            <div style={{ fontSize: '0.85rem', color: 'var(--danger)' }}>
                                {snapshot.dependencies.error || 'Failed to load dependency report'}
                            </div>
                        )}
                    </div>
                );
            })()}
        </div>
    );
}
