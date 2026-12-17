import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import {
    DnsApiError,
    applyPlan,
    createPlan,
    getPlan,
    getProviders,
    updateMailserverStack,
    verifyPlan,
} from '../api/dns';
import type { StoredPlan, VerifyCheck } from '../api/dns';
import CloudflareConnectForm from './CloudflareConnectForm';
import PlanPreviewDialog from './PlanPreviewDialog';

interface DnsSetupOfferProps {
    appId: string;
    /** 'host' plans plain A/AAAA records pointing the domain at this server (used by sites). */
    kind?: 'host';
    /** The domain the service was installed for. */
    domain: string;
    onClose: () => void;
    /** Milliseconds between progress polls. */
    pollMs?: number;
}

type Step =
    | { name: 'loading' }
    | { name: 'connect' }
    | { name: 'planning' }
    | { name: 'preview'; plan: StoredPlan }
    | { name: 'applying'; plan: StoredPlan }
    | { name: 'done'; plan: StoredPlan; checks: VerifyCheck[] }
    | { name: 'update_stack'; updating: boolean; updated: boolean }
    | { name: 'error'; message: string; fix?: string };

const STATUS_TEXT: Record<VerifyCheck['status'], string> = {
    ok: 'Done',
    pending: 'Waiting',
    manual: 'Needs you',
    warn: "Couldn't check",
};

function Shell({ title, children }: { title: string; children: ReactNode }) {
    return (
        <div
            role="dialog"
            aria-modal="true"
            aria-label={title}
            style={{
                position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', display: 'flex',
                alignItems: 'center', justifyContent: 'center', zIndex: 1000,
            }}
        >
            <div
                className="glass-panel"
                style={{ width: 'min(680px, 94vw)', maxHeight: '88vh', overflowY: 'auto', padding: '1.5rem', borderRadius: '12px' }}
            >
                <h3 style={{ marginTop: 0 }}>{title}</h3>
                {children}
            </div>
        </div>
    );
}

export default function DnsSetupOffer({ appId, kind, domain, onClose, pollMs = 1500 }: DnsSetupOfferProps) {
    const [step, setStep] = useState<Step>({ name: 'loading' });
    const alive = useRef(true);

    useEffect(() => {
        alive.current = true;
        return () => {
            alive.current = false;
        };
    }, []);

    const plan = useCallback(async () => {
        setStep({ name: 'planning' });
        try {
            const created = await createPlan(
                kind === 'host'
                    ? { kind: 'panel', domain }
                    : appId === 'mailserver'
                      ? { kind: 'mail', domain }
                      : { kind: 'app', app_id: appId, domain },
            );
            if (alive.current) setStep({ name: 'preview', plan: created });
        } catch (err) {
            if (!alive.current) return;
            if (err instanceof DnsApiError && err.fix === 'update_mailserver_stack') {
                setStep({ name: 'update_stack', updating: false, updated: false });
            } else if (err instanceof DnsApiError) {
                setStep({ name: 'error', message: err.message, fix: err.fix });
            } else {
                setStep({ name: 'error', message: 'Could not reach the WADM server', fix: 'Check your connection and try again.' });
            }
        }
    }, [appId, kind, domain]);

    useEffect(() => {
        let cancelled = false;
        getProviders()
            .then((list) => {
                if (cancelled) return;
                if (list.some((p) => p.provider === 'cloudflare' && p.connected)) void plan();
                else setStep({ name: 'connect' });
            })
            .catch(() => {
                if (!cancelled) setStep({ name: 'connect' });
            });
        return () => {
            cancelled = true;
        };
    }, [plan]);

    const checkAgain = useCallback(async (planId: string): Promise<VerifyCheck[]> => {
        try {
            return (await verifyPlan(planId)).checks;
        } catch {
            return [];
        }
    }, []);

    const apply = async (current: StoredPlan, overwrite: number[]) => {
        setStep({ name: 'applying', plan: current });
        try {
            await applyPlan(current.id, overwrite);
            let latest = current;
            do {
                await new Promise((r) => setTimeout(r, pollMs));
                if (!alive.current) return;
                latest = await getPlan(current.id);
                if (alive.current) setStep({ name: 'applying', plan: latest });
            } while (latest.status === 'applying');
            const checks = await checkAgain(current.id);
            if (alive.current) setStep({ name: 'done', plan: latest, checks });
        } catch (err) {
            if (!alive.current) return;
            const message = err instanceof DnsApiError ? err.message : 'Could not reach the WADM server';
            setStep({ name: 'error', message, fix: err instanceof DnsApiError ? err.fix : undefined });
        }
    };

    const updateStack = async () => {
        setStep({ name: 'update_stack', updating: true, updated: false });
        try {
            await updateMailserverStack();
            if (alive.current) setStep({ name: 'update_stack', updating: false, updated: true });
        } catch (err) {
            if (!alive.current) return;
            setStep({
                name: 'error',
                message: err instanceof DnsApiError ? err.message : 'Could not update the mail server',
                fix: err instanceof DnsApiError ? err.fix : undefined,
            });
        }
    };

    if (step.name === 'preview') {
        return <PlanPreviewDialog plan={step.plan} onApply={(o) => apply(step.plan, o)} onCancel={onClose} />;
    }

    const title =
        kind === 'host'
            ? `Set up DNS for ${domain}`
            : appId === 'mailserver'
              ? 'Set up DNS for your mail server'
              : `Set up DNS for ${appId}`;
    return (
        <Shell title={title}>
            {(step.name === 'loading' || step.name === 'planning') && <p>Preparing the DNS records for {domain}…</p>}

            {step.name === 'connect' && (
                <>
                    <CloudflareConnectForm onConnected={() => void plan()} onError={() => setStep({ name: 'connect' })} />
                    <div style={{ marginTop: '1rem', textAlign: 'right' }}>
                        <button type="button" className="btn" onClick={onClose}>Not now</button>
                    </div>
                </>
            )}

            {step.name === 'update_stack' && (
                <>
                    <p>
                        This mail server was installed by an older version of WADM and cannot keep its DKIM keys safe yet.
                        WADM can update it for you; the mail server restarts briefly.
                    </p>
                    {step.updated ? (
                        <>
                            <p>The update has started. Give the mail server a minute to come back, then continue.</p>
                            <button type="button" className="btn btn-primary" onClick={() => void plan()}>Continue</button>
                        </>
                    ) : (
                        <button type="button" className="btn btn-primary" disabled={step.updating} onClick={updateStack}>
                            Update the mail server
                        </button>
                    )}
                    <button type="button" className="btn" style={{ marginLeft: '0.75rem' }} onClick={onClose}>Not now</button>
                </>
            )}

            {step.name === 'applying' && (
                <>
                    <p>Creating DNS records…</p>
                    <ul>
                        {step.plan.items.map((item) => (
                            <li key={item.index}>
                                {item.desired.type} {item.desired.name}: {item.state.kind}
                            </li>
                        ))}
                    </ul>
                </>
            )}

            {step.name === 'done' && (
                <>
                    {step.plan.status !== 'applied' && (
                        <p role="alert">Some records could not be created. Open the DNS page to see which ones.</p>
                    )}
                    <ul style={{ listStyle: 'none', padding: 0, display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                        {step.checks.map((c) => (
                            <li key={c.id}>
                                <div>
                                    <strong>{c.link ? <a href={c.link}>{c.label}</a> : c.label}</strong>{' '}
                                    <small style={{ opacity: 0.75 }}>{STATUS_TEXT[c.status]}</small>
                                </div>
                                {c.fix && c.status !== 'ok' && <div style={{ fontSize: '0.85rem' }}>{c.fix}</div>}
                            </li>
                        ))}
                    </ul>
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '1rem' }}>
                        <button
                            type="button"
                            className="btn"
                            onClick={async () => {
                                const checks = await checkAgain(step.plan.id);
                                if (alive.current) setStep({ name: 'done', plan: step.plan, checks });
                            }}
                        >
                            Check again
                        </button>
                        <button type="button" className="btn btn-primary" onClick={onClose}>Done</button>
                    </div>
                </>
            )}

            {step.name === 'error' && (
                <>
                    <p><strong>{step.message}</strong></p>
                    {step.fix && <p>{step.fix}</p>}
                    <button type="button" className="btn" onClick={onClose}>Close</button>
                </>
            )}
        </Shell>
    );
}
