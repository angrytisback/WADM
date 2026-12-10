import { useState, useEffect, useRef, useId } from 'react';
import { useDependencies } from '../context/DependencyContext';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { FaDownload, FaSync } from 'react-icons/fa';

export function DependencyModal() {
    const { report, loading, refreshDependencies } = useDependencies();
    const [isOpen, setIsOpen] = useState(true);
    const [installing, setInstalling] = useState<string | null>(null);
    const { addToast } = useToast();
    const { systemInfo } = useSystem();
    const canManage = systemInfo?.is_root || systemInfo?.has_sudo;
    const privilegeHint = !canManage ? "Root or Sudo privileges required for this action" : "";
    const dialogRef = useRef<HTMLDialogElement>(null);
    const titleId = useId();

    // Check strict dismissal preference
    useEffect(() => {
        const dismissed = localStorage.getItem('dependency_modal_dismissed');
        if (dismissed === 'true') {
            setIsOpen(false);
        }
    }, []);

    // Also close if all resolved
    useEffect(() => {
        if (report && !loading) {
            const hasMissing = report.dependencies.some(d => !d.installed);
            if (!hasMissing) {
                setIsOpen(false);
            }
        }
    }, [report, loading]);

    const missing = report ? report.dependencies.filter(d => !d.installed) : [];
    const shouldShow = !loading && Boolean(report) && isOpen && missing.length > 0;

    useEffect(() => {
        const dlg = dialogRef.current;
        if (!dlg) return;
        if (shouldShow && !dlg.open) {
            dlg.showModal();
        } else if (!shouldShow && dlg.open) {
            dlg.close();
        }
    }, [shouldShow]);

    const handleDismiss = () => {
        localStorage.setItem('dependency_modal_dismissed', 'true');
        setIsOpen(false);
    };

    const handleInstall = async (depName: string) => {
        setInstalling(depName);
        try {
            const res = await fetch('/api/system/dependencies/install', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: depName })
            });

            if (res.ok) {
                addToast(`${depName} installed successfully`, "success");
                await refreshDependencies();
            } else {
                addToast(`Failed to install ${depName}`, "error");
            }
        } catch {
            addToast(`Error installing ${depName}`, "error");
        } finally {
            setInstalling(null);
        }
    };

    if (!shouldShow) return null;

    return (
        <dialog
            ref={dialogRef}
            className="korgan-modal"
            aria-labelledby={titleId}
            onCancel={(e) => {
                e.preventDefault();
                setIsOpen(false);
            }}
            onClick={(e) => {
                if (e.target === dialogRef.current) setIsOpen(false);
            }}
            style={{
                width: 'min(92vw, 500px)',
                maxHeight: '82vh',
                padding: '1.75rem',
                display: 'flex',
                flexDirection: 'column',
                position: 'relative',
            }}
        >
            <button
                type="button"
                className="btn-text"
                onClick={() => setIsOpen(false)}
                aria-label="Close"
                title="Close (shown again next time)"
                style={{ position: 'absolute', top: '0.75rem', right: '0.75rem', color: 'var(--text-secondary)', fontSize: '1.4rem', lineHeight: 1 }}
            >
                &times;
            </button>
            <h2 id={titleId} style={{ marginTop: 0, color: 'var(--text-primary)', textAlign: 'center', fontSize: '1.2rem' }}>
                Available System Updates
            </h2>
            <p style={{ color: 'var(--text-secondary)', textAlign: 'center', marginBottom: '1.5rem', fontSize: '0.9rem' }}>
                The following system components are missing and required for full functionality.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', overflowY: 'auto', minHeight: 0 }}>
                {missing.map((dep, idx) => (
                    <div key={idx} style={{
                        padding: '1rem 1.15rem',
                        background: 'var(--surface-2)',
                        borderRadius: '10px',
                        border: '1px solid var(--glass-border)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '0.75rem'
                    }}>
                        <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
                                <strong style={{ fontSize: '1rem', color: 'var(--text-primary)' }}>{dep.name}</strong>
                                <span className="badge" style={{
                                    background: dep.optional ? 'rgba(217, 181, 116, 0.14)' : 'rgba(217, 130, 130, 0.14)',
                                    border: `1px solid ${dep.optional ? 'rgba(217, 181, 116, 0.3)' : 'rgba(217, 130, 130, 0.3)'}`,
                                    color: dep.optional ? 'var(--warning)' : 'var(--danger)',
                                    fontSize: '0.72rem'
                                }}>
                                    {dep.optional ? 'Optional' : 'Critical'}
                                </span>
                            </div>
                            <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                                Required system package
                            </div>
                        </div>

                        <button
                            type="button"
                            className="btn-primary"
                            onClick={() => handleInstall(dep.name)}
                            disabled={installing !== null || !canManage}
                            title={privilegeHint}
                            style={{
                                padding: '0.45rem 0.9rem',
                                display: 'flex',
                                alignItems: 'center',
                                gap: '0.5rem',
                                minWidth: '100px',
                                justifyContent: 'center',
                                opacity: !canManage ? 0.5 : 1
                            }}
                        >
                            {installing === dep.name ? (
                                <FaSync className="spin" />
                            ) : (
                                <FaDownload />
                            )}
                            {installing === dep.name ? 'Installing...' : 'Install'}
                        </button>
                    </div>
                ))}
            </div>

            <div style={{ marginTop: '1.25rem', display: 'flex', justifyContent: 'center', gap: '0.75rem', flexShrink: 0 }}>
                <button type="button" autoFocus className="btn-secondary" onClick={handleDismiss}>
                    Dismiss (Don&apos;t show again)
                </button>
            </div>
        </dialog>
    );
}
