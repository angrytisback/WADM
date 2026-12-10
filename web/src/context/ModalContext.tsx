/* eslint-disable react-refresh/only-export-components */
import { createContext, useContext, useState, useEffect, useId, useRef, type ReactNode, useCallback } from 'react';

interface ModalOptions {
    title?: string;
    message: string;
    confirmText?: string;
    cancelText?: string;
    type?: 'danger' | 'info' | 'warning';
}

interface ModalContextType {
    confirm: (options: ModalOptions) => Promise<boolean>;
}

const ModalContext = createContext<ModalContextType | undefined>(undefined);

export function useModal() {
    const context = useContext(ModalContext);
    if (!context) {
        throw new Error('useModal must be used within a ModalProvider');
    }
    return context;
}

export function ModalProvider({ children }: { children: ReactNode }) {
    const [config, setConfig] = useState<ModalOptions | null>(null);
    const [resolver, setResolver] = useState<((value: boolean) => void) | null>(null);
    const dialogRef = useRef<HTMLDialogElement | null>(null);
    const titleId = useId();

    const confirm = useCallback((options: ModalOptions) => {
        setConfig(options);
        return new Promise<boolean>((resolve) => {
            setResolver(() => resolve);
        });
    }, []);

    const handleConfirm = useCallback(() => {
        resolver?.(true);
        setConfig(null);
        setResolver(null);
    }, [resolver]);

    const handleCancel = useCallback(() => {
        resolver?.(false);
        setConfig(null);
        setResolver(null);
    }, [resolver]);

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        if (config) {
            if (!dialog.open) {
                dialog.showModal();
            }
        } else if (dialog.open) {
            dialog.close();
        }
    }, [config]);

    const isDestructive = config?.type === 'danger' || config?.type === 'warning';

    return (
        <ModalContext.Provider value={{ confirm }}>
            {children}
            {config && (
                <dialog
                    ref={dialogRef}
                    className="korgan-modal glass-panel"
                    aria-labelledby={titleId}
                    {...({ closedby: 'closerequest' } as Record<string, string>)}
                    onCancel={(e) => {
                        e.preventDefault();
                        handleCancel();
                    }}
                    style={{
                        maxWidth: '420px',
                        padding: '2rem',
                        textAlign: 'center',
                        border: `1px solid ${config.type === 'danger' ? 'rgba(239, 68, 68, 0.35)' : 'var(--glass-border)'}`,
                    }}
                >
                    <h1
                        id={titleId}
                        style={{
                            marginTop: 0,
                            marginBottom: '1rem',
                            fontSize: '1.25rem',
                            background: 'none',
                            WebkitTextFillColor: config.type === 'danger' ? 'var(--danger)' : 'var(--text-primary)',
                            color: config.type === 'danger' ? 'var(--danger)' : 'var(--text-primary)',
                        }}
                    >
                        {config.title || 'Are you sure?'}
                    </h1>
                    <p
                        style={{
                            color: 'var(--text-secondary)',
                            lineHeight: '1.6',
                            marginBottom: '2rem',
                        }}
                    >
                        {config.message}
                    </p>

                    <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
                        <button
                            type="button"
                            className="btn-secondary"
                            autoFocus={isDestructive}
                            onClick={handleCancel}
                            style={{ flex: 1 }}
                        >
                            {config.cancelText || 'Cancel'}
                        </button>
                        <button
                            type="button"
                            className={config.type === 'danger' ? 'btn-primary danger' : 'btn-primary'}
                            autoFocus={!isDestructive}
                            onClick={handleConfirm}
                            style={{
                                flex: 1,
                                background: config.type === 'danger' ? 'var(--danger-solid)' : 'var(--accent-solid)',
                                borderColor: config.type === 'danger' ? 'var(--danger-solid)' : 'var(--accent-solid)',
                                color: '#f8fafc',
                                textShadow: 'none',
                            }}
                        >
                            {config.confirmText || 'Confirm'}
                        </button>
                    </div>
                </dialog>
            )}
        </ModalContext.Provider>
    );
}
