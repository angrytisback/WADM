import { useState, useEffect } from 'react';
import { useToast } from '../context/ToastContext';
import { useStats } from '../context/StatsContext';
import { useAuth } from '../context/AuthContext';
import { FaTools, FaClock, FaShieldAlt, FaInfoCircle } from 'react-icons/fa';

interface Config {
    developer_mode: boolean;
}

export default function Settings() {
    const [config, setConfig] = useState<Config | null>(null);
    const [loading, setLoading] = useState(false);
    const { addToast } = useToast();
    const { refreshInterval, setRefreshInterval } = useStats();
    const { isAdmin } = useAuth();

    useEffect(() => {
        fetch('/api/config')
            .then(res => res.json())
            .then(setConfig)
            .catch(() => addToast('Failed to load settings', 'error'));
    }, [addToast]);

    const toggleDevMode = async () => {
        if (!config) return;
        setLoading(true);
        try {
            const res = await fetch('/api/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ developer_mode: !config.developer_mode }),
            });
            if (res.ok) {
                const newConfig = await res.json();
                setConfig(newConfig);
                // Let other parts of the UI (e.g. the terminal) react to the new mode.
                window.dispatchEvent(new CustomEvent('wadm:config-changed', { detail: newConfig }));
                addToast(
                    `Developer Mode ${newConfig.developer_mode ? 'Enabled' : 'Disabled'}`,
                    'success'
                );
            } else {
                throw new Error('Failed to update');
            }
        } catch {
            addToast('Failed to update settings', 'error');
        } finally {
            setLoading(false);
        }
    };

    if (!config) return <div style={{ padding: '2rem' }}>Loading settings...</div>;

    return (
        <div style={{ padding: '0.25rem 0', maxWidth: '1000px', width: '100%', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Performance & Polling Interval */}
            <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <h2 style={{ fontSize: '1.15rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <FaClock /> Metric Refresh Frequency
                </h2>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <p style={{ color: 'var(--text-secondary)', margin: 0, fontSize: '0.9rem', lineHeight: 1.5 }}>
                        Select how frequently the dashboard collects and streams CPU, RAM, and network statistics. Lower intervals provide real-time resolution, while higher intervals conserve CPU on low-power devices.
                    </p>
                    <div style={{ display: 'flex', gap: '0.75rem', marginTop: '0.25rem', flexWrap: 'wrap' }}>
                        {[
                            { label: '1s (High Precision)', value: 1000 },
                            { label: '2s (Default)', value: 2000 },
                            { label: '5s (Resource Saver)', value: 5000 },
                        ].map((option) => (
                            <button
                                key={option.value}
                                onClick={() => {
                                    setRefreshInterval(option.value);
                                    addToast(`Refresh rate set to ${option.label}`, 'info');
                                }}
                                style={{
                                    padding: '0.55rem 1.1rem',
                                    borderRadius: '6px',
                                    border: `1px solid ${refreshInterval === option.value ? 'var(--accent-color)' : 'var(--glass-border)'}`,
                                    background: refreshInterval === option.value ? 'var(--accent-solid)' : 'var(--surface-2)',
                                    color: 'var(--text-primary)',
                                    fontWeight: refreshInterval === option.value ? 600 : 400,
                                    cursor: 'pointer',
                                    transition: 'background-color 0.15s ease, border-color 0.15s ease'
                                }}
                            >
                                {option.label}
                            </button>
                        ))}
                    </div>
                </div>
            </div>

            {/* Developer Mode */}
            <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <h2 style={{ fontSize: '1.15rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <FaTools /> Developer Options
                </h2>

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '1rem', padding: '1.25rem', background: 'var(--surface-2)', border: '1px solid var(--glass-border)', borderRadius: '8px' }}>
                    <div>
                        <div style={{ fontWeight: 600, fontSize: '1.05rem', marginBottom: '0.35rem' }}>Developer Mode</div>
                        <div style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', maxWidth: '520px' }}>
                            Enables advanced features including the Web Terminal (SSH-like access).
                            <br />
                            <span style={{ color: 'var(--danger)', fontWeight: 500 }}>Warning: Enabling this exposes full system shell access via the web interface.</span>
                        </div>
                    </div>

                    <button
                        onClick={toggleDevMode}
                        disabled={loading || !isAdmin()}
                        title={!isAdmin() ? "Admin role required to toggle developer mode" : ""}
                        style={{
                            background: config.developer_mode ? 'rgba(124, 196, 160, 0.2)' : 'var(--surface-3)',
                            color: config.developer_mode ? 'var(--success)' : 'var(--text-primary)',
                            border: `1px solid ${config.developer_mode ? 'rgba(124, 196, 160, 0.4)' : 'var(--glass-border)'}`,
                            padding: '0.65rem 1.35rem',
                            borderRadius: '6px',
                            cursor: (loading || !isAdmin()) ? 'not-allowed' : 'pointer',
                            fontWeight: 600,
                            transition: 'all 0.15s',
                            opacity: loading ? 0.7 : !isAdmin() ? 0.5 : 1
                        }}
                    >
                        {config.developer_mode ? 'Enabled' : 'Disabled'}
                    </button>
                </div>
            </div>

            {/* Security & System Info */}
            <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <h2 style={{ fontSize: '1.15rem', fontWeight: 600, marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <FaShieldAlt /> Security &amp; System Hardening
                </h2>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', color: 'var(--text-secondary)', fontSize: '0.9rem', lineHeight: 1.6 }}>
                    <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem' }}>
                        <FaInfoCircle style={{ marginTop: '0.2rem', color: 'var(--accent-color)', flexShrink: 0 }} />
                        <div>
                            WADM should run under a dedicated, non-root system user. System actions (reboot, service controls) should be delegated via <code>/etc/sudoers.d/wadm</code> with exact command whitelisting.
                        </div>
                    </div>
                </div>
            </div>
        </div>
    );
}
