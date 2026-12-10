import { useState, useEffect, useCallback, useRef, useId } from 'react';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { useAuth } from '../context/AuthContext';

interface Service {
    name: string;
    status: string;
    description: string;
}

export default function Services() {
    const [services, setServices] = useState<Service[]>([]);
    const [loading, setLoading] = useState(true);
    const { systemInfo } = useSystem();
    const { canOperate } = useAuth();
    const hasSudo = systemInfo?.is_root || systemInfo?.has_sudo;
    const canManage = hasSudo && canOperate();
    const privilegeHint = !canOperate()
        ? "Operator role required for service control"
        : !hasSudo
            ? "Root or Sudo privileges required for this action"
            : "";
    const [searchQuery, setSearchQuery] = useState('');
    const [logs, setLogs] = useState<string | null>(null);
    const [viewingLogs, setViewingLogs] = useState<string | null>(null);
    const [actionState, setActionState] = useState<{ name: string, action: string } | null>(null);
    const { addToast } = useToast();
    const logsDialogRef = useRef<HTMLDialogElement>(null);
    const logsTitleId = useId();

    useEffect(() => {
        const dlg = logsDialogRef.current;
        if (!dlg) return;
        if (viewingLogs && !dlg.open) {
            dlg.showModal();
        } else if (!viewingLogs && dlg.open) {
            dlg.close();
        }
    }, [viewingLogs]);

    const fetchServices = useCallback(async () => {
        try {
            const res = await fetch('/api/services');
            const data = await res.json();
            setServices(data);
        } catch {
            addToast("Failed to toggle service", "error");
        } finally {
            setLoading(false);
        }
    }, [addToast]);

    useEffect(() => {
        fetchServices();
    }, [fetchServices]);

    const handleAction = async (name: string, action: string) => {
        setActionState({ name, action });
        try {
            const res = await fetch(`/api/services/${name}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action }),
            });
            if (res.ok) {
                addToast(`Service ${name} ${action}ed`, 'success');

                fetchServices();
                setTimeout(fetchServices, 1000);
                setTimeout(fetchServices, 3000);
            } else {
                const errorText = await res.text();
                addToast(`Action failed: ${errorText}`, 'error');
            }
        } catch (err) {
            console.error(err);
            addToast('Network error', 'error');
        } finally {
            setActionState(null);
        }
    };

    const fetchLogs = async (name: string) => {
        setViewingLogs(name);
        setLogs('Loading logs...');
        try {
            const res = await fetch(`/api/services/${name}/logs`);
            if (res.ok) {
                const text = await res.json();
                setLogs(text);
            } else {
                setLogs('Failed to load logs');
                addToast('Failed to load logs', 'error');
            }
        } catch {
            setLogs('Network error');
            addToast('Network error loading logs', 'error');
        }
    };

    const filteredServices = services.filter(svc =>
        svc.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        svc.description.toLowerCase().includes(searchQuery.toLowerCase())
    );

    if (loading) return <div className="glass-panel" style={{ padding: '2rem' }}>Loading services...</div>;

    return (
        <div className="glass-panel" style={{ padding: '2rem', height: '100%', display: 'flex', flexDirection: 'column', position: 'relative' }}>
            <header style={{ marginBottom: '1.5rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <h3 style={{ margin: 0 }}>System Services</h3>
                <div style={{ display: 'flex', gap: '1rem' }}>
                    <input
                        type="text"
                        className="input-field"
                        placeholder="Search services..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        style={{ minWidth: '250px' }}
                    />
                    <button onClick={fetchServices} className="btn-primary">Refresh</button>
                </div>
            </header>

            <div style={{ overflowX: 'auto', flex: 1 }}>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                    <thead>
                        <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--glass-border)' }}>
                            <th style={{ padding: '1rem' }}>Name</th>
                            <th style={{ padding: '1rem' }}>Status</th>
                            <th style={{ padding: '1rem' }}>Description</th>
                            <th style={{ padding: '1rem' }}>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filteredServices.map((svc) => (
                            <tr key={svc.name} style={{ borderBottom: '1px solid var(--glass-border)' }}>
                                <td style={{ padding: '1rem', fontWeight: 500 }}>{svc.name}</td>
                                <td style={{ padding: '1rem' }}>
                                    <span className={`badge ${svc.status.toLowerCase().includes('active') ? 'success' : svc.status.includes('Failed') ? 'error' : 'neutral'}`}>
                                        {svc.status}
                                    </span>
                                </td>
                                <td style={{ padding: '1rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}>{svc.description}</td>
                                <td style={{ padding: '1rem', display: 'flex', gap: '0.5rem' }}>
                                    <button
                                        className="btn-sm"
                                        onClick={() => fetchLogs(svc.name)}
                                        style={{ background: 'rgba(255,255,255,0.1)' }}
                                    >
                                        Logs
                                    </button>
                                    <div style={{ width: '1px', background: 'var(--glass-border)', margin: '0 0.2rem' }}></div>
                                    {svc.status.toLowerCase().includes('active') ? (
                                        <>
                                            <button
                                                className="btn-sm warning"
                                                onClick={() => handleAction(svc.name, 'restart')}
                                                disabled={!!actionState || !canManage}
                                                title={privilegeHint}
                                                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: !canManage ? 0.5 : 1 }}
                                            >
                                                {actionState?.name === svc.name && actionState.action === 'restart' && <span className="spinner" style={{ width: '0.7rem', height: '0.7rem' }}></span>}
                                                {actionState?.name === svc.name && actionState.action === 'restart' ? 'Restarting...' : 'Restart'}
                                            </button>
                                            <button
                                                className="btn-sm error"
                                                onClick={() => handleAction(svc.name, 'stop')}
                                                disabled={!!actionState || !canManage}
                                                title={privilegeHint}
                                                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: !canManage ? 0.5 : 1 }}
                                            >
                                                {actionState?.name === svc.name && actionState.action === 'stop' && <span className="spinner" style={{ width: '0.7rem', height: '0.7rem' }}></span>}
                                                {actionState?.name === svc.name && actionState.action === 'stop' ? 'Stopping...' : 'Stop'}
                                            </button>
                                        </>
                                    ) : (
                                        <>
                                            <button
                                                className="btn-sm success"
                                                onClick={() => handleAction(svc.name, 'start')}
                                                disabled={!!actionState || !canManage}
                                                title={privilegeHint}
                                                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: !canManage ? 0.5 : 1 }}
                                            >
                                                {actionState?.name === svc.name && actionState.action === 'start' && <span className="spinner" style={{ width: '0.7rem', height: '0.7rem' }}></span>}
                                                {actionState?.name === svc.name && actionState.action === 'start' ? 'Starting...' : 'Start'}
                                            </button>
                                            <button
                                                className="btn-sm"
                                                onClick={() => handleAction(svc.name, 'enable')}
                                                disabled={!!actionState || !canManage}
                                                title={privilegeHint}
                                                style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: !canManage ? 0.5 : 1 }}
                                            >
                                                {actionState?.name === svc.name && actionState.action === 'enable' && <span className="spinner" style={{ width: '0.7rem', height: '0.7rem' }}></span>}
                                                {actionState?.name === svc.name && actionState.action === 'enable' ? 'Enabling...' : 'Enable'}
                                            </button>
                                        </>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>

            {/* Log Viewer Modal */}
            {viewingLogs && (
                <dialog
                    ref={logsDialogRef}
                    className="korgan-modal"
                    aria-labelledby={logsTitleId}
                    onCancel={(e) => {
                        e.preventDefault();
                        setViewingLogs(null);
                    }}
                    onClick={(e) => {
                        if (e.target === logsDialogRef.current) setViewingLogs(null);
                    }}
                    style={{
                        width: 'min(92vw, 900px)',
                        height: 'min(84vh, 640px)',
                        padding: 0,
                        display: 'flex',
                        flexDirection: 'column',
                        overflow: 'hidden',
                    }}
                >
                    <header style={{ padding: '1rem 1.25rem', borderBottom: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: 'var(--surface-2)' }}>
                        <h3 id={logsTitleId} style={{ margin: 0, fontSize: '1.05rem', color: 'var(--text-primary)' }}>Logs: {viewingLogs}</h3>
                        <div style={{ display: 'flex', gap: '0.6rem' }}>
                            <button type="button" onClick={() => fetchLogs(viewingLogs)} className="btn-secondary" style={{ padding: '0.35rem 0.8rem', fontSize: '0.82rem' }}>Refresh</button>
                            <button type="button" autoFocus onClick={() => setViewingLogs(null)} className="btn-secondary" style={{ padding: '0.35rem 0.8rem', fontSize: '0.82rem' }}>Close</button>
                        </div>
                    </header>
                    <div style={{ flex: 1, overflow: 'auto', padding: '1rem 1.25rem', fontFamily: 'monospace', fontSize: '0.84rem', whiteSpace: 'pre-wrap', color: 'var(--text-primary)', background: 'var(--bg-dark)' }}>
                        {logs || 'No log output.'}
                    </div>
                </dialog>
            )}
        </div>
    );
}
