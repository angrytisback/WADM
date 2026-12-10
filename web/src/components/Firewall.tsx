import { useState, useEffect, useCallback, useRef, useId } from 'react';
import { FaTrash } from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { useModal } from '../context/ModalContext';
import { useAuth } from '../context/AuthContext';


interface FirewallStatus {
    active: boolean;
    rules: string[];
    installed?: boolean;
    permission_error?: string;
}

function extractRuleDeleteTarget(rawRule: string): string {
    const match = rawRule.trim().match(/^\[\s*(\d+)\s*\]/);
    if (match) {
        return match[1];
    }
    return rawRule.trim();
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
    try {
        const text = await res.text();
        if (!text) return fallback;
        try {
            const parsed = JSON.parse(text);
            if (typeof parsed === 'string') return parsed;
            if (parsed && typeof parsed.error === 'string') return parsed.error;
            if (parsed && typeof parsed.message === 'string') return parsed.message;
        } catch {
            return text;
        }
        return text;
    } catch {
        return fallback;
    }
}

function Firewall() {
    const { confirm } = useModal();
    const [status, setStatus] = useState<FirewallStatus | null>(null);
    const [loading, setLoading] = useState(false);
    const [newRule, setNewRule] = useState('');
    const [processingRule, setProcessingRule] = useState<string | 'adding' | null>(null);
    const [showReboot, setShowReboot] = useState(false);
    const rebootDialogRef = useRef<HTMLDialogElement>(null);
    const rebootTitleId = useId();
    const { addToast } = useToast();

    useEffect(() => {
        const dlg = rebootDialogRef.current;
        if (!dlg) return;
        if (showReboot && !dlg.open) {
            dlg.showModal();
        } else if (!showReboot && dlg.open) {
            dlg.close();
        }
    }, [showReboot]);
    const { systemInfo } = useSystem();
    const { isAdmin } = useAuth();
    const hasSudo = systemInfo?.is_root || systemInfo?.has_sudo;
    const canManage = hasSudo && isAdmin();
    const privilegeHint = !isAdmin()
        ? "Admin role required for firewall management"
        : !hasSudo
            ? "Root or Sudo privileges required for this action"
            : "";

    const fetchStatus = useCallback(async () => {
        setLoading(true);
        try {
            const res = await fetch('/api/firewall');
            if (!res.ok) {
                const msg = await readErrorMessage(res, 'Failed to fetch firewall status');
                addToast(msg, 'error');
                setLoading(false);
                return;
            }
            const data: FirewallStatus = await res.json();
            setStatus(data);
        } catch (err) {
            console.error(err);
            addToast('Failed to fetch firewall status', 'error');
        } finally {
            setLoading(false);
        }
    }, [addToast]);

    useEffect(() => {
        fetchStatus();
    }, [fetchStatus]);

    const installFirewall = async () => {
        setLoading(true);
        try {
            const res = await fetch('/api/firewall/install', { method: 'POST' });
            if (res.ok) {
                addToast('Firewall installed successfully', 'success');
                fetchStatus();
            } else {
                const err = await res.json();
                addToast(`Installation failed: ${err}`, 'error');
            }
        } catch {
            addToast('Installation request failed', 'error');
        } finally {
            setLoading(false);
        }
    };

    const panelPort = window.location.port || (window.location.protocol === 'https:' ? '443' : '80');

    const toggleFirewall = async () => {
        if (!status) return;
        const action = status.active ? 'disable' : 'enable';

        if (action === 'enable') {
            const ok = await confirm({
                title: 'Enable Firewall',
                message: `Are you sure you want to enable the firewall? Ensure both SSH (22/tcp) and the WADM panel port (${panelPort}/tcp) are allowed so you do not lose access.`,
                type: 'warning'
            });
            if (!ok) return;
        }

        try {
            const res = await fetch('/api/firewall/action', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action })
            });
            if (!res.ok) {
                throw new Error(await readErrorMessage(res, 'Failed to toggle firewall'));
            }

            addToast(`Firewall ${action}d`, 'success');
            if (action === 'enable') {
                setShowReboot(true);
            }
            fetchStatus();
        } catch (err) {
            addToast(err instanceof Error ? err.message : "Failed to update firewall status", "error");
        }
    };

    const rebootSystem = async () => {
        try {
            await fetch('/api/system/reboot', { method: 'POST' });
            addToast('Rebooting system...', 'success');
            setShowReboot(false);
        } catch {
            addToast('Failed to reboot system', 'error');
        }
    };

    const addRule = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!newRule.trim()) return;

        setProcessingRule('adding');
        try {
            const res = await fetch('/api/firewall/rules', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ rule: newRule })
            });
            if (!res.ok) {
                throw new Error(await readErrorMessage(res, 'Failed to add rule'));
            }

            addToast("Rule added successfully", "success");
            await fetchStatus();
            setNewRule('');
        } catch (err) {
            addToast(err instanceof Error ? err.message : "Failed to add rule", "error");
        } finally {
            setProcessingRule(null);
        }
    };

    const deleteRule = async (rule: string) => {
        const ok = await confirm({
            title: 'Delete Rule',
            message: `Delete rule: ${rule}?`,
            type: 'danger'
        });
        if (!ok) return;

        setProcessingRule(rule);
        try {
            const target = extractRuleDeleteTarget(rule);
            const res = await fetch('/api/firewall/rules', {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ rule: target })
            });
            if (!res.ok) {
                throw new Error(await readErrorMessage(res, 'Failed to delete rule'));
            }

            addToast("Rule deleted successfully", "success");
            await fetchStatus();
        } catch (err) {
            addToast(err instanceof Error ? err.message : "Failed to delete rule", "error");
        } finally {
            setProcessingRule(null);
        }
    };

    if (status && status.installed === false) {
        return (
            <div className="firewall-container fade-in">
                <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '1rem' }}>
                    <h2 style={{ color: 'var(--warning)' }}>Firewall Not Installed</h2>
                    <p style={{ color: 'var(--text-secondary)' }}>
                        UFW (Uncomplicated Firewall) was not found on this system.
                        Would you like to install it now?
                    </p>
                    <button
                        className="btn-primary"
                        onClick={installFirewall}
                        disabled={loading || !canManage}
                        title={privilegeHint}
                        style={{ display: 'flex', alignItems: 'center', gap: '0.8rem', opacity: !canManage ? 0.5 : 1 }}
                    >
                        {loading && <span className="spinner"></span>}
                        {loading ? 'Installing...' : 'Install Firewall (UFW)'}
                    </button>
                </div>
            </div>
        );
    }

    return (
        <div className="firewall-container fade-in">
            <div className="glass-panel" style={{
                marginBottom: '2rem',
                padding: '1.5rem',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: '1rem'
            }}>
                <div>
                    <h3 style={{ margin: 0, fontSize: '1.05rem', color: 'var(--text-primary)' }}>UFW Status</h3>
                    <div style={{
                        marginTop: '0.45rem',
                        color: status?.permission_error ? 'var(--warning)' : status?.active ? 'var(--success)' : 'var(--danger)',
                        fontWeight: 600,
                        fontSize: '0.9rem'
                    }}>
                        {status
                            ? status.permission_error
                                ? 'INSUFFICIENT PRIVILEGES'
                                : status.active
                                    ? 'ACTIVE'
                                    : 'INACTIVE'
                            : 'Loading...'}
                    </div>
                </div>
                <button
                    type="button"
                    className={`btn ${status?.active ? 'btn-danger' : 'btn-primary'}`}
                    onClick={toggleFirewall}
                    disabled={loading || !status || !canManage || Boolean(status?.permission_error)}
                    title={status?.permission_error || privilegeHint}
                    style={{ display: 'flex', alignItems: 'center', gap: '0.8rem', opacity: (!canManage || status?.permission_error) ? 0.5 : 1 }}
                >
                    {loading && <span className="spinner"></span>}
                    {loading ? (status?.active ? 'Disabling...' : 'Enabling...') : (status?.active ? 'Disable Firewall' : 'Enable Firewall')}
                </button>
            </div>

            {status?.permission_error && (
                <div
                    role="status"
                    style={{
                        marginBottom: '1.5rem',
                        padding: '0.9rem 1.15rem',
                        background: 'rgba(217, 181, 116, 0.1)',
                        border: '1px solid rgba(217, 181, 116, 0.3)',
                        borderRadius: '10px',
                        color: 'var(--warning)',
                        fontSize: '0.88rem',
                        lineHeight: 1.5,
                    }}
                >
                    {status.permission_error}
                </div>
            )}

            <div className="glass-panel">
                <h3>Rules</h3>

                <form onSubmit={addRule} style={{ display: 'flex', gap: '1rem', marginBottom: '0.75rem', flexWrap: 'wrap' }}>
                    <input
                        type="text"
                        className="input-field"
                        placeholder="e.g. allow 80/tcp"
                        value={newRule}
                        onChange={e => setNewRule(e.target.value)}
                        style={{ flex: 1, minWidth: '220px' }}
                    />
                    <button type="submit" className="btn btn-primary" disabled={loading || processingRule === 'adding' || !canManage} title={privilegeHint} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', opacity: !canManage ? 0.5 : 1 }}>
                        {processingRule === 'adding' && <span className="spinner" style={{ width: '0.8rem', height: '0.8rem' }}></span>}
                        {processingRule === 'adding' ? 'Adding...' : 'Add Rule'}
                    </button>
                </form>

                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '1.5rem', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Quick presets:</span>
                    <button
                        type="button"
                        className="btn-sm"
                        disabled={!canManage}
                        onClick={() => setNewRule('allow 22/tcp')}
                    >
                        Allow SSH (22/tcp)
                    </button>
                    <button
                        type="button"
                        className="btn-sm"
                        disabled={!canManage}
                        onClick={() => setNewRule(`allow ${panelPort}/tcp`)}
                    >
                        Allow WADM Panel ({panelPort}/tcp)
                    </button>
                </div>

                <div className="rules-list">
                    {status?.rules && status.rules.length > 0 ? (
                        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                            <thead>
                                <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--glass-border)' }}>
                                    <th style={{ padding: '1rem' }}>Rule</th>
                                    <th style={{ padding: '1rem', textAlign: 'right' }}>Action</th>
                                </tr>
                            </thead>
                            <tbody>
                                {status.rules.map((rule, idx) => (
                                    <tr key={idx} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                                        <td style={{ padding: '1rem', fontFamily: 'monospace' }}>{rule}</td>
                                        <td style={{ padding: '1rem', textAlign: 'right' }}>
                                            <button
                                                onClick={() => deleteRule(rule)}
                                                className="btn-text item-action danger"
                                                title={privilegeHint || "Delete Rule"}
                                                disabled={!!processingRule || !canManage}
                                                style={{ opacity: !canManage ? 0.5 : 1 }}
                                            >
                                                {processingRule === rule ? <span className="spinner" style={{ width: '0.8rem', height: '0.8rem' }}></span> : <FaTrash />}
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    ) : (
                        <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                            No rules found.
                        </div>
                    )}
                </div>
            </div>


            {showReboot && (
                <dialog
                    ref={rebootDialogRef}
                    className="korgan-modal"
                    aria-labelledby={rebootTitleId}
                    onCancel={(e) => {
                        e.preventDefault();
                        setShowReboot(false);
                    }}
                    onClick={(e) => {
                        if (e.target === rebootDialogRef.current) setShowReboot(false);
                    }}
                    style={{ width: 'min(92vw, 420px)', padding: '1.75rem' }}
                >
                    <h3 id={rebootTitleId} style={{ margin: '0 0 0.75rem 0', color: 'var(--warning)', fontSize: '1.1rem' }}>
                        System Reboot Required
                    </h3>
                    <p style={{ color: 'var(--text-secondary)', margin: '0 0 1.5rem 0', lineHeight: 1.6, fontSize: '0.92rem' }}>
                        Enabling the firewall requires a system reboot to ensure all network rules are correctly applied and secure.
                    </p>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
                        <button type="button" autoFocus className="btn-secondary" onClick={() => setShowReboot(false)}>
                            Later
                        </button>
                        <button
                            type="button"
                            className="btn-primary"
                            style={{ background: 'var(--warning)', borderColor: 'var(--warning)', color: '#111827', fontWeight: 600 }}
                            onClick={rebootSystem}
                        >
                            Reboot Now
                        </button>
                    </div>
                </dialog>
            )}
        </div >
    );
}

export default Firewall;
