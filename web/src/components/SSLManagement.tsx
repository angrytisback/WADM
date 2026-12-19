import { useState, useEffect, useCallback } from 'react';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { useJobs } from '../context/JobContext';
import DnsSetupButton from './DnsSetupButton';
import { getProviders } from '../api/dns';
import type { SslStatusResponse, SslMode } from '../types';
import {
    FaShieldAlt,
    FaLock,
    FaCheckCircle,
    FaExclamationTriangle,
    FaSyncAlt,
    FaGlobe,
    FaKey,
    FaFileAlt,
    FaInfoCircle,
    FaServer,
    FaTrash,
    FaPlus
} from 'react-icons/fa';

interface DomainCertificate {
    id: string;
    domain: string;
    mode: string;
    email?: string | null;
    cert_path: string;
    key_path: string;
    issuer?: string | null;
    expires_at?: number | null;
    challenge: string;
    auto_renew: boolean;
    created_at: string;
    updated_at: string;
}

export default function SSLManagement() {
    const [sslData, setSslData] = useState<SslStatusResponse | null>(null);
    const [loading, setLoading] = useState<boolean>(true);
    const [actionLoading, setActionLoading] = useState<boolean>(false);
    const [activeTab, setActiveTab] = useState<SslMode>('lets_encrypt');

    // Form inputs
    const [leDomain, setLeDomain] = useState<string>('');
    const [leEmail, setLeEmail] = useState<string>('');
    const [dnsConnected, setDnsConnected] = useState<boolean>(false);
    const [useDns01, setUseDns01] = useState<boolean>(false);
    const [wildcard, setWildcard] = useState<boolean>(false);

    const [customDomain, setCustomDomain] = useState<string>('');
    const [customCertPem, setCustomCertPem] = useState<string>('');
    const [customKeyPem, setCustomKeyPem] = useState<string>('');

    const [selfSignedDomain, setSelfSignedDomain] = useState<string>(
        window.location.hostname || 'localhost'
    );

    // Per-domain SNI certificates
    const [domainCerts, setDomainCerts] = useState<DomainCertificate[]>([]);
    const [sniDomain, setSniDomain] = useState<string>('');
    const [sniMode, setSniMode] = useState<'self_signed' | 'custom_cert' | 'lets_encrypt'>('self_signed');
    const [sniEmail, setSniEmail] = useState<string>('');
    const [sniChallenge, setSniChallenge] = useState<'http-01' | 'dns-01'>('http-01');
    const [sniCertPem, setSniCertPem] = useState<string>('');
    const [sniKeyPem, setSniKeyPem] = useState<string>('');
    const [sniLoading, setSniLoading] = useState<boolean>(false);

    const { addToast } = useToast();
    const { isAdmin } = useAuth();
    const { openJobModal, trackJob } = useJobs();

    const fetchDomainCerts = useCallback(async () => {
        try {
            const res = await fetch('/api/ssl/certificates');
            if (res.ok) {
                const data: DomainCertificate[] = await res.json();
                setDomainCerts(Array.isArray(data) ? data : []);
            }
        } catch {
            // Silently ignore so panel status still renders cleanly.
        }
    }, []);

    const fetchSslStatus = useCallback(async () => {
        setLoading(true);
        try {
            const res = await fetch('/api/ssl/config');
            if (res.ok) {
                const data: SslStatusResponse = await res.json();
                setSslData(data);
                if (data.config.domain) {
                    const stored = data.config.domain;
                    const isWildcard = stored.startsWith('*.');
                    setLeDomain(isWildcard ? stored.slice(2) : stored);
                    setCustomDomain(stored);
                    setWildcard(isWildcard);
                }
                setUseDns01(data.config.challenge === 'dns-01');
                if (data.config.email) {
                    setLeEmail(data.config.email);
                }
                if (data.config.mode) {
                    setActiveTab(data.config.mode);
                }
            } else {
                addToast('Failed to load SSL configuration', 'error');
            }
        } catch {
            addToast('Error communicating with SSL engine', 'error');
        } finally {
            setLoading(false);
        }
    }, [addToast]);

    useEffect(() => {
        let alive = true;
        getProviders()
            .then((list) => {
                if (alive) setDnsConnected(list.some((p) => p.provider === 'cloudflare' && p.connected));
            })
            .catch(() => {
                if (alive) setDnsConnected(false);
            });
        return () => {
            alive = false;
        };
    }, []);

    useEffect(() => {
        fetchSslStatus();
        fetchDomainCerts();
    }, [fetchSslStatus, fetchDomainCerts]);

    const handleAddDomainCert = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!isAdmin()) return;
        const domain = sniDomain.trim();
        if (!domain) {
            addToast('Please enter a domain name', 'warning');
            return;
        }
        if (sniMode === 'custom_cert' && (!sniCertPem.trim() || !sniKeyPem.trim())) {
            addToast('Both Certificate and Private Key PEM contents are required', 'warning');
            return;
        }
        if (sniMode === 'lets_encrypt' && !sniEmail.trim()) {
            addToast('Please enter a contact email for Let\'s Encrypt', 'warning');
            return;
        }

        setSniLoading(true);
        try {
            if (sniMode === 'lets_encrypt') {
                const res = await fetch('/api/ssl/letsencrypt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        domain,
                        email: sniEmail.trim(),
                        challenge: sniChallenge,
                        per_domain: true,
                    }),
                });
                if (res.ok) {
                    const data = await res.json();
                    addToast(`Let's Encrypt job enqueued for ${domain}`, 'info');
                    if (data.job_id) {
                        trackJob(data.job_id, `Let's Encrypt Issue: ${domain}`);
                    }
                    setSniDomain('');
                    setSniEmail('');
                    await fetchDomainCerts();
                } else {
                    const err = await res.json().catch(() => ({}));
                    addToast(err.error || "Failed to start Let's Encrypt job", 'error');
                }
                return;
            }
            const payload: Record<string, unknown> = { domain, mode: sniMode };
            if (sniMode === 'custom_cert') {
                payload.cert_pem = sniCertPem.trim();
                payload.key_pem = sniKeyPem.trim();
            }
            const res = await fetch('/api/ssl/certificates', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            if (res.ok) {
                addToast(`Saved SNI certificate for ${domain}`, 'success');
                setSniDomain('');
                setSniCertPem('');
                setSniKeyPem('');
                await fetchDomainCerts();
            } else {
                const err = await res.json().catch(() => ({}));
                addToast(err.error || 'Failed to save domain certificate', 'error');
            }
        } catch {
            addToast('Error saving domain certificate', 'error');
        } finally {
            setSniLoading(false);
        }
    };

    const handleDeleteDomainCert = async (cert: DomainCertificate) => {
        if (!isAdmin()) return;
        setSniLoading(true);
        try {
            const res = await fetch(`/api/ssl/certificates/${encodeURIComponent(cert.id)}`, {
                method: 'DELETE',
            });
            if (res.ok) {
                addToast(`Deleted SNI certificate for ${cert.domain}`, 'success');
                await fetchDomainCerts();
            } else {
                const err = await res.json().catch(() => ({}));
                addToast(err.error || 'Failed to delete domain certificate', 'error');
            }
        } catch {
            addToast('Error deleting domain certificate', 'error');
        } finally {
            setSniLoading(false);
        }
    };

    const formatCertMode = (mode: string) =>
        mode === 'lets_encrypt'
            ? "Let's Encrypt"
            : mode === 'custom_cert'
            ? 'Custom Certificate'
            : mode === 'self_signed'
            ? 'Self-Signed'
            : mode;

    const formatExpiry = (expiresAt?: number | null) => {
        if (expiresAt == null) return '-';
        try {
            return new Date(expiresAt * 1000).toISOString().slice(0, 10);
        } catch {
            return '-';
        }
    };

    const handleToggleSsl = async (enable: boolean, forceHttps: boolean, autoRenew?: boolean) => {
        if (!isAdmin()) {
            addToast('Admin privilege required to modify SSL configuration', 'error');
            return;
        }

        setActionLoading(true);
        try {
            const res = await fetch('/api/ssl/toggle', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    enabled: enable,
                    force_https: forceHttps,
                    auto_renew: autoRenew ?? sslData?.config.auto_renew ?? true
                })
            });

            if (res.ok) {
                const data = await res.json();
                addToast(data.message || 'SSL configuration updated', 'success');
                fetchSslStatus();
            } else {
                const err = await res.json();
                addToast(err.error || 'Failed to update SSL state', 'error');
            }
        } catch {
            addToast('Network error while updating SSL', 'error');
        } finally {
            setActionLoading(false);
        }
    };

    // A wildcard can only be validated through DNS.
    const dns01Selected = dnsConnected && (wildcard || useDns01);
    const requestDomain = (() => {
        const typed = leDomain.trim();
        return wildcard && !typed.startsWith('*.') ? `*.${typed}` : typed;
    })();

    const handleRequestLetsEncrypt = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!isAdmin()) return;

        if (!leDomain.trim() || !leEmail.trim()) {
            addToast('Please enter both domain and email', 'warning');
            return;
        }

        setActionLoading(true);
        try {
            const res = await fetch('/api/ssl/letsencrypt', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain: requestDomain,
                    email: leEmail.trim(),
                    ...(dns01Selected ? { challenge: 'dns-01' } : {})
                })
            });

            if (res.ok) {
                const data = await res.json();
                addToast("Let's Encrypt job enqueued!", 'info');
                if (data.job_id) {
                    openJobModal(data.job_id, `Let's Encrypt Issue: ${requestDomain}`);
                }
                fetchSslStatus();
            } else {
                const err = await res.json();
                addToast(err.error || "Failed to start Let's Encrypt job", 'error');
            }
        } catch {
            addToast("Failed to request Let's Encrypt certificate", 'error');
        } finally {
            setActionLoading(false);
        }
    };

    const handleUploadCustomCert = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!isAdmin()) return;

        if (!customCertPem.trim() || !customKeyPem.trim()) {
            addToast('Both Certificate and Private Key PEM contents are required', 'warning');
            return;
        }

        setActionLoading(true);
        try {
            const res = await fetch('/api/ssl/custom', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    cert_pem: customCertPem.trim(),
                    key_pem: customKeyPem.trim(),
                    domain: customDomain.trim() || undefined
                })
            });

            if (res.ok) {
                const data = await res.json();
                addToast(data.message || 'Custom certificate applied', 'success');
                setCustomCertPem('');
                setCustomKeyPem('');
                fetchSslStatus();
            } else {
                const err = await res.json();
                addToast(err.error || 'Failed to save custom certificate', 'error');
            }
        } catch {
            addToast('Error uploading custom certificate', 'error');
        } finally {
            setActionLoading(false);
        }
    };

    const handleGenerateSelfSigned = async () => {
        if (!isAdmin()) return;

        setActionLoading(true);
        try {
            const res = await fetch('/api/ssl/self-signed', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    domain: selfSignedDomain.trim() || undefined
                })
            });

            if (res.ok) {
                const data = await res.json();
                addToast(data.message || 'Self-signed certificate generated', 'success');
                fetchSslStatus();
            } else {
                const err = await res.json();
                addToast(err.error || 'Failed to generate self-signed certificate', 'error');
            }
        } catch {
            addToast('Error generating self-signed certificate', 'error');
        } finally {
            setActionLoading(false);
        }
    };

    if (loading) {
        return (
            <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                <FaSyncAlt className="spin" style={{ fontSize: '1.5rem', marginBottom: '0.5rem' }} />
                <div>Loading SSL / TLS configuration...</div>
            </div>
        );
    }

    const config = sslData?.config;
    const certExists = sslData?.cert_exists ?? false;
    const isSslActive = config?.enabled && certExists;

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem', maxWidth: '1000px', margin: '0 auto' }}>
            {/* Header */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                    <FaShieldAlt style={{ color: 'var(--accent-color)', fontSize: '1.15rem', flexShrink: 0 }} />
                    <p style={{ color: 'var(--text-secondary)', margin: 0, fontSize: '0.9rem' }}>
                        Direct Rustls TLS termination and automated Let&apos;s Encrypt ACME engine without external reverse proxies.
                    </p>
                </div>
                <button
                    onClick={fetchSslStatus}
                    disabled={actionLoading}
                    className="btn btn-secondary"
                    style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.5rem 1rem' }}
                >
                    <FaSyncAlt className={actionLoading ? 'spin' : ''} /> Refresh
                </button>
            </div>

            {/* Live Status Card */}
            <div className="glass-panel" style={{ padding: '1.75rem', borderRadius: '16px', border: '1px solid var(--border-color)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1.5rem', borderBottom: '1px solid rgba(255,255,255,0.08)', paddingBottom: '1.5rem' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                        <div style={{
                            width: '48px', height: '48px', borderRadius: '12px',
                            display: 'flex', alignItems: 'center', justifyContent: 'center',
                            background: isSslActive ? 'rgba(124, 196, 160, 0.14)' : 'rgba(217, 130, 130, 0.14)',
                            color: isSslActive ? 'var(--success)' : 'var(--danger)',
                            fontSize: '1.5rem'
                        }}>
                            {isSslActive ? <FaLock /> : <FaExclamationTriangle />}
                        </div>
                        <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                                <span style={{ fontSize: '1.2rem', fontWeight: 700 }}>
                                    {isSslActive ? 'HTTPS Active' : 'HTTPS Inactive'}
                                </span>
                                <span style={{
                                    fontSize: '0.75rem', fontWeight: 600, padding: '0.2rem 0.6rem', borderRadius: '20px',
                                    background: isSslActive ? 'rgba(16, 185, 129, 0.2)' : 'rgba(148, 163, 184, 0.2)',
                                    color: isSslActive ? 'var(--success)' : '#94a3b8',
                                    border: isSslActive ? '1px solid rgba(16, 185, 129, 0.4)' : '1px solid rgba(148, 163, 184, 0.3)'
                                }}>
                                    {config?.mode === 'lets_encrypt' ? "Let's Encrypt" : config?.mode === 'self_signed' ? 'Self-Signed' : config?.mode === 'custom_cert' ? 'Custom Certificate' : 'Disabled'}
                                </span>
                            </div>
                            <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginTop: '0.25rem' }}>
                                {config?.domain ? `Domain: ${config.domain}` : 'No specific domain configured'} • Port {config?.https_port || 8168}
                            </div>
                        </div>
                    </div>

                    {/* Expiration and Provider Details */}
                    {certExists && (
                        <div style={{ display: 'flex', gap: '2rem', alignItems: 'center' }}>
                            <div>
                                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                                    Issuer
                                </div>
                                <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>
                                    {config?.issuer || 'Unknown'}
                                </div>
                            </div>
                            <div>
                                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                                    Validity
                                </div>
                                <div style={{
                                    fontWeight: 600, fontSize: '0.95rem',
                                    color: sslData?.is_expired ? 'var(--danger)' : (sslData?.days_left ?? 100) < 30 ? 'var(--warning)' : 'var(--success)'
                                }}>
                                    {sslData?.is_expired
                                        ? 'Expired'
                                        : sslData?.days_left != null
                                        ? `${sslData.days_left} days remaining`
                                        : 'Permanent / Custom'}
                                </div>
                            </div>
                        </div>
                    )}
                </div>

                {/* Quick Toggles */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1.25rem', marginTop: '1.5rem' }}>
                    {/* Enable SSL */}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '1rem', background: 'rgba(255,255,255,0.03)', borderRadius: '12px' }}>
                        <div>
                            <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>Enable SSL (HTTPS)</div>
                            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                {certExists ? 'Serve traffic over TLS' : 'Requires certificate first'}
                            </div>
                        </div>
                        <button
                            onClick={() => handleToggleSsl(!config?.enabled, config?.force_https || false)}
                            disabled={!certExists || actionLoading || !isAdmin()}
                            style={{
                                background: config?.enabled ? 'var(--success)' : '#374151',
                                color: 'white', border: 'none', padding: '0.4rem 0.9rem',
                                borderRadius: '8px', cursor: (!certExists || actionLoading || !isAdmin()) ? 'not-allowed' : 'pointer',
                                fontWeight: 600, fontSize: '0.85rem'
                            }}
                        >
                            {config?.enabled ? 'Enabled' : 'Disabled'}
                        </button>
                    </div>

                    {/* Force HTTPS */}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '1rem', background: 'rgba(255,255,255,0.03)', borderRadius: '12px' }}>
                        <div>
                            <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>Force HTTPS Redirect</div>
                            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                Redirect port {config?.http_port || 80} to HTTPS
                            </div>
                        </div>
                        <button
                            onClick={() => handleToggleSsl(config?.enabled || false, !config?.force_https)}
                            disabled={!config?.enabled || actionLoading || !isAdmin()}
                            style={{
                                background: config?.force_https ? 'var(--accent-color)' : '#374151',
                                color: 'white', border: 'none', padding: '0.4rem 0.9rem',
                                borderRadius: '8px', cursor: (!config?.enabled || actionLoading || !isAdmin()) ? 'not-allowed' : 'pointer',
                                fontWeight: 600, fontSize: '0.85rem'
                            }}
                        >
                            {config?.force_https ? 'Forced' : 'Off'}
                        </button>
                    </div>

                    {/* Auto-Renew */}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '1rem', background: 'rgba(255,255,255,0.03)', borderRadius: '12px' }}>
                        <div>
                            <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>Daily Auto-Renewal</div>
                            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                                Renew when &lt; 30 days remaining
                            </div>
                        </div>
                        <button
                            onClick={() => handleToggleSsl(config?.enabled || false, config?.force_https || false, !config?.auto_renew)}
                            disabled={actionLoading || !isAdmin()}
                            style={{
                                background: config?.auto_renew ? '#6366f1' : '#374151',
                                color: 'white', border: 'none', padding: '0.4rem 0.9rem',
                                borderRadius: '8px', cursor: (actionLoading || !isAdmin()) ? 'not-allowed' : 'pointer',
                                fontWeight: 600, fontSize: '0.85rem'
                            }}
                        >
                            {config?.auto_renew ? 'Active' : 'Off'}
                        </button>
                    </div>
                </div>
            </div>

            {/* Mode Configuration Tabs */}
            <div className="glass-panel" style={{ padding: '2rem', borderRadius: '16px' }}>
                <div style={{ display: 'flex', gap: '0.75rem', borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: '1rem', marginBottom: '1.5rem', flexWrap: 'wrap' }}>
                    {[
                        { id: 'lets_encrypt', label: "Let's Encrypt (Automated)", icon: FaGlobe },
                        { id: 'custom_cert', label: 'Custom Certificate', icon: FaFileAlt },
                        { id: 'self_signed', label: 'Self-Signed (Local)', icon: FaKey },
                    ].map((tab) => (
                        <button
                            key={tab.id}
                            onClick={() => setActiveTab(tab.id as SslMode)}
                            style={{
                                display: 'flex', alignItems: 'center', gap: '0.5rem',
                                padding: '0.6rem 1.2rem', borderRadius: '10px', border: '1px solid var(--border-color)',
                                background: activeTab === tab.id ? 'var(--accent-solid)' : 'rgba(255,255,255,0.05)',
                                color: activeTab === tab.id ? '#0f172a' : 'white',
                                fontWeight: 600, cursor: 'pointer', transition: 'all 0.2s',
                                fontSize: '0.9rem'
                            }}
                        >
                            <tab.icon /> {tab.label}
                        </button>
                    ))}
                </div>

                {/* Tab 1: Let's Encrypt */}
                {activeTab === 'lets_encrypt' && (
                    <form onSubmit={handleRequestLetsEncrypt} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                        <div style={{ background: 'rgba(56, 189, 248, 0.08)', padding: '1rem', borderRadius: '10px', border: '1px solid rgba(56, 189, 248, 0.2)', display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
                            <FaInfoCircle style={{ color: 'var(--accent-color)', marginTop: '0.2rem', flexShrink: 0 }} />
                            <div style={{ fontSize: '0.85rem', lineHeight: 1.5 }}>
                                {dns01Selected ? (
                                    <>
                                        <strong>DNS validation:</strong> WADM creates a temporary TXT record in Cloudflare to prove you own the domain and removes it afterwards. Port 80 does not need to be open.
                                    </>
                                ) : (
                                    <>
                                        <strong>HTTP-01 Challenge Requirements:</strong> Let&apos;s Encrypt will verify ownership by sending an HTTP request to <code>http://&lt;domain&gt;/.well-known/acme-challenge/*</code> on port 80. Ensure your domain&apos;s DNS A-record points to this server&apos;s public IP address before issuing.
                                    </>
                                )}
                            </div>
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1rem', width: '100%' }}>
                            <div>
                                <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                    Domain / Hostname
                                </label>
                                <input
                                    type="text"
                                    placeholder="panel.example.com"
                                    value={leDomain}
                                    onChange={(e) => setLeDomain(e.target.value)}
                                    required
                                    className="input-field"
                                    style={{ width: '100%', padding: '0.65rem 1rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                                />
                            </div>

                            <div>
                                <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                    Contact Email (Expiry Alerts)
                                </label>
                                <input
                                    type="email"
                                    placeholder="admin@example.com"
                                    value={leEmail}
                                    onChange={(e) => setLeEmail(e.target.value)}
                                    required
                                    className="input-field"
                                    style={{ width: '100%', padding: '0.65rem 1rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                                />
                            </div>
                        </div>

                        {dnsConnected && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                <label style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontWeight: 600, fontSize: '0.9rem' }}>
                                    <input
                                        type="checkbox"
                                        checked={dns01Selected}
                                        disabled={wildcard}
                                        onChange={(e) => setUseDns01(e.target.checked)}
                                    />
                                    Use Cloudflare to validate (no open port 80 needed)
                                </label>
                                <details>
                                    <summary style={{ cursor: 'pointer', fontSize: '0.85rem' }}>Advanced</summary>
                                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginTop: '0.6rem', fontSize: '0.85rem' }}>
                                        <input
                                            type="checkbox"
                                            checked={wildcard}
                                            onChange={(e) => setWildcard(e.target.checked)}
                                        />
                                        Wildcard certificate (*.domain)
                                    </label>
                                </details>
                            </div>
                        )}

                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '0.5rem' }}>
                            {isAdmin() && (
                                <DnsSetupButton
                                    domain={leDomain}
                                    onApplied={(jobId) => openJobModal(jobId, `DNS setup: ${leDomain.trim()}`)}
                                />
                            )}
                            <button
                                type="submit"
                                disabled={actionLoading || !isAdmin()}
                                className="btn btn-primary"
                                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.75rem 1.5rem', fontWeight: 600, borderRadius: '8px' }}
                            >
                                <FaCheckCircle /> Issue Let&apos;s Encrypt Certificate
                            </button>
                        </div>
                    </form>
                )}

                {/* Tab 2: Custom Certificate */}
                {activeTab === 'custom_cert' && (
                    <form onSubmit={handleUploadCustomCert} style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                        <div>
                            <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                Domain / Common Name (Optional Label)
                            </label>
                            <input
                                type="text"
                                placeholder="my-custom-domain.com"
                                value={customDomain}
                                onChange={(e) => setCustomDomain(e.target.value)}
                                className="input-field"
                                style={{ width: '100%', padding: '0.65rem 1rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                            />
                        </div>

                        <div>
                            <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                Certificate Fullchain (PEM Format)
                            </label>
                            <textarea
                                rows={5}
                                placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                                value={customCertPem}
                                onChange={(e) => setCustomCertPem(e.target.value)}
                                required
                                style={{ width: '100%', padding: '0.75rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.3)', color: 'white', fontFamily: 'monospace', fontSize: '0.8rem' }}
                            />
                        </div>

                        <div>
                            <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                Private Key (PEM Format)
                            </label>
                            <textarea
                                rows={5}
                                placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
                                value={customKeyPem}
                                onChange={(e) => setCustomKeyPem(e.target.value)}
                                required
                                style={{ width: '100%', padding: '0.75rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.3)', color: 'white', fontFamily: 'monospace', fontSize: '0.8rem' }}
                            />
                        </div>

                        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                            <button
                                type="submit"
                                disabled={actionLoading || !isAdmin()}
                                className="btn btn-primary"
                                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.75rem 1.5rem', fontWeight: 600, borderRadius: '8px' }}
                            >
                                <FaCheckCircle /> Validate &amp; Apply Certificate
                            </button>
                        </div>
                    </form>
                )}

                {/* Tab 3: Self-Signed */}
                {activeTab === 'self_signed' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                        <div style={{ background: 'rgba(245, 158, 11, 0.08)', padding: '1rem', borderRadius: '10px', border: '1px solid rgba(245, 158, 11, 0.2)', display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
                            <FaExclamationTriangle style={{ color: 'var(--warning)', marginTop: '0.2rem', flexShrink: 0 }} />
                            <div style={{ fontSize: '0.85rem', lineHeight: 1.5 }}>
                                <strong>Browser Notice:</strong> Self-signed certificates provide end-to-end TLS encryption with Rustls, but web browsers will display an initial security warning (e.g. &quot;Your connection is not private&quot;) until the certificate is trusted in the OS or browser keystore.
                            </div>
                        </div>

                        <div>
                            <label style={{ display: 'block', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem' }}>
                                Hostname / IP (Included in SANs)
                            </label>
                            <input
                                type="text"
                                placeholder="localhost or server IP"
                                value={selfSignedDomain}
                                onChange={(e) => setSelfSignedDomain(e.target.value)}
                                className="input-field"
                                style={{ width: '100%', padding: '0.65rem 1rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                            />
                        </div>

                        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '0.5rem' }}>
                            <button
                                onClick={handleGenerateSelfSigned}
                                disabled={actionLoading || !isAdmin()}
                                className="btn btn-primary"
                                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.75rem 1.5rem', fontWeight: 600, borderRadius: '8px' }}
                            >
                                <FaKey /> Generate 10-Year Self-Signed Certificate
                            </button>
                        </div>
                    </div>
                )}
            </div>

            {/* Domain Certificates (SNI) */}
            <div className="glass-panel" style={{ padding: '1.75rem', borderRadius: '16px', border: '1px solid var(--border-color)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem', marginBottom: '1.25rem' }}>
                    <div>
                        <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700 }}>
                            Domain Certificates (SNI)
                        </h3>
                        <p style={{ margin: '0.25rem 0 0', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                            Per-domain and wildcard TLS certificates served via SNI with live hot-reload.
                        </p>
                    </div>
                </div>

                {domainCerts.length === 0 ? (
                    <div style={{ padding: '1rem', borderRadius: '10px', background: 'rgba(255,255,255,0.03)', color: 'var(--text-secondary)', fontSize: '0.88rem', marginBottom: isAdmin() ? '1.25rem' : 0 }}>
                        No per-domain certificates configured yet.
                    </div>
                ) : (
                    <div style={{ overflowX: 'auto', marginBottom: isAdmin() ? '1.5rem' : 0 }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.88rem' }}>
                            <thead>
                                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.1)', textAlign: 'left', color: 'var(--text-secondary)' }}>
                                    <th style={{ padding: '0.6rem 0.5rem' }}>Domain</th>
                                    <th style={{ padding: '0.6rem 0.5rem' }}>Mode</th>
                                    <th style={{ padding: '0.6rem 0.5rem' }}>Issuer</th>
                                    <th style={{ padding: '0.6rem 0.5rem' }}>Expires</th>
                                    {isAdmin() && <th style={{ padding: '0.6rem 0.5rem', textAlign: 'right' }}>Actions</th>}
                                </tr>
                            </thead>
                            <tbody>
                                {domainCerts.map((cert) => (
                                    <tr key={cert.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }}>
                                        <td style={{ padding: '0.65rem 0.5rem', fontWeight: 600 }}>{cert.domain}</td>
                                        <td style={{ padding: '0.65rem 0.5rem' }}>{formatCertMode(cert.mode)}</td>
                                        <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-secondary)' }}>{cert.issuer || '-'}</td>
                                        <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-secondary)' }}>{formatExpiry(cert.expires_at)}</td>
                                        {isAdmin() && (
                                            <td style={{ padding: '0.65rem 0.5rem', textAlign: 'right' }}>
                                                <button
                                                    type="button"
                                                    onClick={() => handleDeleteDomainCert(cert)}
                                                    disabled={sniLoading}
                                                    aria-label={`Delete ${cert.domain}`}
                                                    className="btn btn-secondary"
                                                    style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.35rem 0.7rem', fontSize: '0.8rem', color: 'var(--danger)' }}
                                                >
                                                    <FaTrash /> Delete
                                                </button>
                                            </td>
                                        )}
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {isAdmin() && (
                    <form onSubmit={handleAddDomainCert} style={{ display: 'flex', flexDirection: 'column', gap: '1rem', paddingTop: '1rem', borderTop: '1px solid rgba(255,255,255,0.08)' }}>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.9rem' }}>
                            <div>
                                <label htmlFor="sni-domain-input" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                    SNI Domain
                                </label>
                                <input
                                    id="sni-domain-input"
                                    type="text"
                                    placeholder="app.example.com"
                                    value={sniDomain}
                                    onChange={(e) => setSniDomain(e.target.value)}
                                    required
                                    className="input-field"
                                    style={{ width: '100%', padding: '0.6rem 0.85rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                                />
                            </div>
                            <div>
                                <label htmlFor="sni-mode-select" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                    Certificate Mode
                                </label>
                                <select
                                    id="sni-mode-select"
                                    value={sniMode}
                                    onChange={(e) => setSniMode(e.target.value as 'self_signed' | 'custom_cert' | 'lets_encrypt')}
                                    className="input-field"
                                    style={{ width: '100%', padding: '0.6rem 0.85rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.25)', color: 'white' }}
                                >
                                    <option value="self_signed">Self-Signed</option>
                                    <option value="custom_cert">Custom Certificate</option>
                                    <option value="lets_encrypt">Let&apos;s Encrypt</option>
                                </select>
                            </div>
                        </div>

                        {sniMode === 'lets_encrypt' && (
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.9rem' }}>
                                <div>
                                    <label htmlFor="sni-email-input" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                        Contact Email
                                    </label>
                                    <input
                                        id="sni-email-input"
                                        type="email"
                                        placeholder="ops@example.com"
                                        value={sniEmail}
                                        onChange={(e) => setSniEmail(e.target.value)}
                                        required
                                        className="input-field"
                                        style={{ width: '100%', padding: '0.6rem 0.85rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.2)', color: 'white' }}
                                    />
                                </div>
                                <div>
                                    <label htmlFor="sni-challenge-select" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                        Challenge Type
                                    </label>
                                    <select
                                        id="sni-challenge-select"
                                        value={sniChallenge}
                                        onChange={(e) => setSniChallenge(e.target.value as 'http-01' | 'dns-01')}
                                        className="input-field"
                                        style={{ width: '100%', padding: '0.6rem 0.85rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.25)', color: 'white' }}
                                    >
                                        <option value="http-01">HTTP-01</option>
                                        <option value="dns-01">DNS-01</option>
                                    </select>
                                </div>
                            </div>
                        )}

                        {sniMode === 'custom_cert' && (
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '0.9rem' }}>
                                <div>
                                    <label htmlFor="sni-cert-pem" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                        Domain Certificate PEM
                                    </label>
                                    <textarea
                                        id="sni-cert-pem"
                                        rows={4}
                                        placeholder="-----BEGIN CERTIFICATE-----"
                                        value={sniCertPem}
                                        onChange={(e) => setSniCertPem(e.target.value)}
                                        required
                                        style={{ width: '100%', padding: '0.6rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.3)', color: 'white', fontFamily: 'monospace', fontSize: '0.78rem' }}
                                    />
                                </div>
                                <div>
                                    <label htmlFor="sni-key-pem" style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.4rem' }}>
                                        Domain Private Key PEM
                                    </label>
                                    <textarea
                                        id="sni-key-pem"
                                        rows={4}
                                        placeholder="-----BEGIN PRIVATE KEY-----"
                                        value={sniKeyPem}
                                        onChange={(e) => setSniKeyPem(e.target.value)}
                                        required
                                        style={{ width: '100%', padding: '0.6rem', borderRadius: '8px', border: '1px solid var(--border-color)', background: 'rgba(0,0,0,0.3)', color: 'white', fontFamily: 'monospace', fontSize: '0.78rem' }}
                                    />
                                </div>
                            </div>
                        )}

                        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                            <button
                                type="submit"
                                disabled={sniLoading}
                                className="btn btn-primary"
                                style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', padding: '0.6rem 1.2rem', fontWeight: 600, borderRadius: '8px' }}
                            >
                                <FaPlus /> Add Domain Certificate
                            </button>
                        </div>
                    </form>
                )}
            </div>

            {/* Network & Port Architecture Info */}
            <div className="glass-panel" style={{ padding: '1.5rem', borderRadius: '16px', display: 'flex', gap: '1rem', alignItems: 'flex-start' }}>
                <FaServer style={{ fontSize: '1.4rem', color: 'var(--accent-color)', marginTop: '0.2rem', flexShrink: 0 }} />
                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                    <div style={{ fontWeight: 600, color: 'white', marginBottom: '0.25rem' }}>Standalone Architecture Notice</div>
                    When SSL is enabled, WADM binds pure Rust TLS directly on <code>0.0.0.0:{config?.https_port || 8168}</code> using <code>rustls 0.20</code>. When <strong>Force HTTPS</strong> is active, an auxiliary HTTP listener runs on port <code>80</code> to answer Let&apos;s Encrypt HTTP-01 challenges and 301-redirect all other web requests to HTTPS. If port 80 is occupied or restricted, panel traffic remains safely accessible on the HTTPS port.
                </div>
            </div>
        </div>
    );
}
