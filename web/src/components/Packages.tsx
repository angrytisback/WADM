import { useState, useEffect, useCallback, useId, useRef } from 'react';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { useAuth } from '../context/AuthContext';
import { useJobs } from '../context/JobContext';

interface Package {
    name: string;
    version: string;
    status: string;
}





export default function Packages() {
    const [activeTab, setActiveTab] = useState<'updates' | 'installed'>('updates');
    const [packages, setPackages] = useState<Package[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const { systemInfo } = useSystem();
    const { isAdmin } = useAuth();
    const hasSudo = systemInfo?.is_root || systemInfo?.has_sudo;
    const canManage = hasSudo && isAdmin();
    const privilegeHint = !isAdmin()
        ? "Admin role required for package management"
        : !hasSudo
            ? "Root or Sudo privileges required for this action"
            : "";

    // Replaced single boolean with specific action tracking
    const [actionState, setActionState] = useState<{ type: 'update' | 'install' | 'remove', target?: string } | null>(null);

    const [installPackageName, setInstallPackageName] = useState('');


    const [pendingRemove, setPendingRemove] = useState<string | null>(null);
    const [dryRunOutput, setDryRunOutput] = useState<string | null>(null);

    const [searchQuery, setSearchQuery] = useState('');
    const { addToast } = useToast();
    const { trackJob } = useJobs();
    const removeDialogRef = useRef<HTMLDialogElement | null>(null);
    const removeTitleId = useId();

    useEffect(() => {
        const dialog = removeDialogRef.current;
        if (!dialog) return;
        if (pendingRemove) {
            if (!dialog.open) dialog.showModal();
        } else if (dialog.open) {
            dialog.close();
        }
    }, [pendingRemove]);

    const fetchPackages = useCallback(async () => {
        setLoading(true);
        setError(null);
        try {
            const endpoint = activeTab === 'updates' ? '/api/packages' : '/api/packages/installed';
            const res = await fetch(endpoint, { credentials: 'include' });
            if (res.ok) {
                const data = await res.json();
                if (Array.isArray(data)) {
                    setPackages(data);
                } else {
                    setPackages([]);
                    console.error('Unexpected data:', data);
                }
            } else {
                throw new Error('Failed to fetch');
            }
        } catch (err) {
            console.error(err);
            setError('Failed to load packages.');
        } finally {
            setLoading(false);
        }
    }, [activeTab]);

    useEffect(() => {
        fetchPackages();
    }, [fetchPackages]);

    const handleUpdate = async (name: string) => {
        setActionState({ type: 'update', target: name });
        try {
            const res = await fetch('/api/packages/upgrade', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name })
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.error || `Failed to update ${name}`);
            }
            addToast(`Updated ${name}`, 'success');
            fetchPackages();
        } catch (err) {
            addToast(err instanceof Error ? err.message : `Failed to update ${name}`, 'error');
        } finally {
            setActionState(null);
        }
    };

    const handleInstall = async () => {
        const pkgName = installPackageName.trim();
        if (!pkgName) return;
        setActionState({ type: 'install' });
        try {
            const res = await fetch('/api/packages/install', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: pkgName })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                throw new Error(data.error || (typeof data === 'string' ? data : 'Failed to install package'));
            }
            if (data && data.job_id) {
                trackJob(data.job_id, `Install package: ${pkgName}`);
                addToast(`Installation of ${pkgName} started`, 'info');
            } else {
                addToast(`Installed ${pkgName}`, 'success');
            }
            setInstallPackageName('');
            if (activeTab === 'installed') fetchPackages();
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to install', 'error');
        } finally {
            setActionState(null);
        }
    };

    const initiateRemove = async (name: string) => {
        setPendingRemove(name);
        setDryRunOutput(null);

        try {
            const res = await fetch('/api/packages/remove-dry-run', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name })
            });
            const text = await res.json();
            setDryRunOutput(typeof text === 'string' ? text : text?.error || 'Could not determine dependencies.');
        } catch {
            setDryRunOutput('Could not determine dependencies. Be careful.');
        }
    };

    const confirmRemove = async () => {
        if (!pendingRemove) return;
        setActionState({ type: 'remove', target: pendingRemove });
        try {
            const res = await fetch('/api/packages/remove', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: pendingRemove })
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.error || `Failed to remove ${pendingRemove}`);
            }
            addToast(`Removed ${pendingRemove}`, 'success');
            fetchPackages();
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to remove', 'error');
        } finally {
            setPendingRemove(null);
            setDryRunOutput(null);
            setActionState(null);
        }
    };

    const filteredPackages = packages.filter(pkg =>
        pkg.name.toLowerCase().includes(searchQuery.toLowerCase())
    );

    if (loading) return <div className="glass-panel" style={{ padding: '2rem' }}>Loading packages...</div>;

    if (error) {
        return (
            <div className="glass-panel" style={{ padding: '2rem', height: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
                <h3 style={{ color: 'var(--danger)' }}>Error Loading Packages</h3>
                <p style={{ color: 'var(--text-secondary)', marginBottom: '1rem' }}>{error}</p>
                <button onClick={fetchPackages} className="btn-primary">Retry</button>
            </div>
        );
    }

    return (
        <div className="glass-panel" style={{ padding: '0', height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            {/* Header */}
            <div style={{ padding: '1rem 1.5rem', borderBottom: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', background: 'var(--surface-2)', border: '1px solid var(--glass-border)', borderRadius: '8px', padding: '0.25rem' }}>
                        <button
                            onClick={() => setActiveTab('updates')}
                            style={{
                                background: activeTab === 'updates' ? 'var(--accent-solid)' : 'transparent',
                                color: activeTab === 'updates' ? '#f8fafc' : 'var(--text-secondary)',
                                border: 'none', padding: '0.45rem 0.95rem', borderRadius: '6px', cursor: 'pointer', fontWeight: 500
                            }}
                        >
                            Updates
                        </button>
                        <button
                            onClick={() => setActiveTab('installed')}
                            style={{
                                background: activeTab === 'installed' ? 'var(--accent-solid)' : 'transparent',
                                color: activeTab === 'installed' ? '#f8fafc' : 'var(--text-secondary)',
                                border: 'none', padding: '0.45rem 0.95rem', borderRadius: '6px', cursor: 'pointer', fontWeight: 500
                            }}
                        >
                            Installed
                        </button>
                    </div>
                </div>

                <div style={{ display: 'flex', gap: '1rem' }}>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                        <input
                            type="text"
                            className="input-field"
                            placeholder="Package name..."
                            value={installPackageName}
                            onChange={(e) => setInstallPackageName(e.target.value)}
                            style={{ width: '150px', padding: '0.5rem' }}
                        />
                        <button onClick={handleInstall} className="btn-primary" disabled={!!actionState || !installPackageName || !canManage} title={privilegeHint} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', opacity: !canManage ? 0.5 : 1 }}>
                            {actionState?.type === 'install' && <span className="spinner" style={{ width: '0.8rem', height: '0.8rem' }}></span>}
                            {actionState?.type === 'install' ? 'Installing...' : 'Install'}
                        </button>
                    </div>
                    <input
                        type="text"
                        className="input-field"
                        placeholder="Search..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        style={{ padding: '0.5rem' }}
                    />
                    <button onClick={fetchPackages} className="btn-secondary">Refresh</button>
                </div>
            </div>

            {/* List */}
            <div style={{ flex: 1, overflow: 'auto', padding: '0' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                    <thead style={{ background: 'rgba(0,0,0,0.1)', position: 'sticky', top: 0 }}>
                        <tr style={{ textAlign: 'left' }}>
                            <th style={{ padding: '1rem' }}>Name</th>
                            <th style={{ padding: '1rem' }}>Version</th>
                            <th style={{ padding: '1rem' }}>Status</th>
                            <th style={{ padding: '1rem', width: '100px' }}>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filteredPackages.map((pkg) => (
                            <tr key={pkg.name} style={{ borderBottom: '1px solid var(--glass-border)' }}>
                                <td style={{ padding: '1rem' }}>{pkg.name}</td>
                                <td style={{ padding: '1rem', fontFamily: 'monospace' }}>{pkg.version}</td>
                                <td style={{ padding: '1rem' }}>
                                    <span className={`badge ${activeTab === 'updates' ? 'warning' : 'success'}`}>
                                        {activeTab === 'updates' ? 'Update Available' : 'Installed'}
                                    </span>
                                </td>
                                <td style={{ padding: '1rem' }}>
                                    {activeTab === 'updates' ? (
                                        <button
                                            className="btn-sm"
                                            onClick={() => handleUpdate(pkg.name)}
                                            disabled={!!actionState || !canManage}
                                            title={privilegeHint}
                                            style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', opacity: !canManage ? 0.5 : 1 }}
                                        >
                                            {actionState?.type === 'update' && actionState.target === pkg.name && <span className="spinner" style={{ width: '0.8rem', height: '0.8rem' }}></span>}
                                            {actionState?.type === 'update' && actionState.target === pkg.name ? 'Updating...' : 'Update'}
                                        </button>
                                    ) : (
                                        <button
                                            className="btn-sm danger"
                                            onClick={() => initiateRemove(pkg.name)}
                                            disabled={!!actionState || !canManage}
                                            title={privilegeHint}
                                            style={{ opacity: !canManage ? 0.5 : 1 }}
                                        >
                                            Remove
                                        </button>
                                    )}
                                </td>
                            </tr>
                        ))}
                        {filteredPackages.length === 0 && (
                            <tr>
                                <td colSpan={4} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                                    {activeTab === 'updates' ? 'No updates available.' : 'No packages found.'}
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            {/* Removal Confirmation Native Top-Layer <dialog> */}
            {pendingRemove && (
                <dialog
                    ref={removeDialogRef}
                    className="korgan-modal glass-panel"
                    aria-labelledby={removeTitleId}
                    {...({ closedby: 'closerequest' } as Record<string, string>)}
                    onCancel={(e) => {
                        e.preventDefault();
                        if (actionState?.type !== 'remove') setPendingRemove(null);
                    }}
                    style={{
                        maxWidth: '520px',
                        padding: '1.75rem',
                        maxHeight: '85vh',
                        display: 'flex',
                        flexDirection: 'column',
                        border: '1px solid rgba(239, 68, 68, 0.35)',
                    }}
                >
                    <h1
                        id={removeTitleId}
                        style={{
                            marginTop: 0,
                            marginBottom: '0.75rem',
                            fontSize: '1.25rem',
                            background: 'none',
                            WebkitTextFillColor: 'var(--danger)',
                            color: 'var(--danger)',
                        }}
                    >
                        Confirm Removal
                    </h1>
                    <p style={{ margin: '0 0 1rem 0' }}>
                        Are you sure you want to remove <strong>{pendingRemove}</strong>?
                    </p>

                    <div style={{ background: 'rgba(0,0,0,0.35)', padding: '1rem', borderRadius: '8px', flex: 1, overflow: 'auto', maxHeight: '42vh', marginBottom: '1.5rem' }}>
                        <div style={{ fontWeight: 600, marginBottom: '0.5rem', color: 'var(--warning)' }}>Impact Analysis (Dry Run):</div>
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontSize: '0.85rem', fontFamily: 'monospace', color: 'var(--text-primary)' }}>
                            {dryRunOutput || 'Calculating dependencies...'}
                        </pre>
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '1rem' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            autoFocus
                            onClick={() => setPendingRemove(null)}
                            disabled={actionState?.type === 'remove'}
                        >
                            Cancel
                        </button>
                        <button
                            type="button"
                            className="btn-primary danger"
                            onClick={confirmRemove}
                            disabled={actionState?.type === 'remove'}
                            style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.5rem',
                                background: 'var(--danger-solid)',
                                borderColor: 'var(--danger-solid)',
                                color: '#f8fafc',
                                textShadow: 'none',
                            }}
                        >
                            {actionState?.type === 'remove' && <span className="spinner" style={{ width: '0.8rem', height: '0.8rem' }}></span>}
                            {actionState?.type === 'remove' ? 'Removing...' : 'Confirm Remove'}
                        </button>
                    </div>
                </dialog>
            )}
        </div>
    );
}
