import { useState, useEffect, useRef, useId } from 'react';
import { FaShieldAlt, FaExclamationTriangle } from 'react-icons/fa';

interface RootWarningModalProps {
    isRoot: boolean;
    hasSudo: boolean;
}

export function RootWarningModal({ isRoot, hasSudo }: RootWarningModalProps) {
    const [isOpen, setIsOpen] = useState(() => {
        const dismissed = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('root_warning_dismissed') : 'true';
        return !isRoot && dismissed !== 'true';
    });
    const dialogRef = useRef<HTMLDialogElement>(null);
    const titleId = useId();

    const handleDismiss = () => {
        sessionStorage.setItem('root_warning_dismissed', 'true');
        setIsOpen(false);
    };

    useEffect(() => {
        const dlg = dialogRef.current;
        if (!dlg) return;
        if (!isRoot && isOpen && !dlg.open) {
            dlg.showModal();
        } else if ((isRoot || !isOpen) && dlg.open) {
            dlg.close();
        }
    }, [isRoot, isOpen]);

    if (isRoot || !isOpen) return null;

    return (
        <dialog
            ref={dialogRef}
            className="korgan-modal"
            aria-labelledby={titleId}
            onCancel={(e) => {
                e.preventDefault();
                handleDismiss();
            }}
            onClick={(e) => {
                if (e.target === dialogRef.current) handleDismiss();
            }}
            style={{
                width: 'min(92vw, 440px)',
                padding: '2rem',
                textAlign: 'center',
                border: '1px solid rgba(217, 181, 116, 0.3)',
            }}
        >
            <div style={{ fontSize: '3rem', color: 'var(--warning)', marginBottom: '1rem' }}>
                <FaShieldAlt aria-hidden="true" />
            </div>

            <h2 id={titleId} style={{ marginTop: 0, color: 'var(--warning)', fontSize: '1.35rem', marginBottom: '0.75rem' }}>
                Insufficient Privileges
            </h2>
            <p style={{ color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: '1.5rem', fontSize: '0.92rem' }}>
                WADM is currently running without <strong>root</strong> privileges.
                Many features like service management, package installation, and firewall configuration may not function correctly.
            </p>

            {!hasSudo && (
                <div style={{
                    background: 'rgba(217, 130, 130, 0.1)',
                    border: '1px solid rgba(217, 130, 130, 0.25)',
                    padding: '0.9rem 1rem',
                    borderRadius: '10px',
                    marginBottom: '1.5rem',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.85rem',
                    textAlign: 'left',
                }}>
                    <FaExclamationTriangle style={{ color: 'var(--danger)', fontSize: '1.25rem', flexShrink: 0 }} aria-hidden="true" />
                    <span style={{ fontSize: '0.86rem', color: 'var(--danger)' }}>
                        Sudo access was also not detected for the current user.
                    </span>
                </div>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                <button
                    type="button"
                    autoFocus
                    className="btn-primary"
                    onClick={handleDismiss}
                    style={{ background: 'var(--warning)', borderColor: 'var(--warning)', color: '#111827', fontWeight: 600 }}
                >
                    I Understand
                </button>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: 0 }}>
                    To run as root, restart the application using <code>sudo</code>.
                </p>
            </div>
        </dialog>
    );
}
