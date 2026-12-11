import { useEffect, useState } from 'react';
import { FaMagic } from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { applyPlan, createPlan, DnsApiError, getProviders } from '../api/dns';
import type { StoredPlan } from '../api/dns';
import PlanPreviewDialog from './PlanPreviewDialog';

interface DnsSetupButtonProps {
    /** Hostname the panel will be served from. */
    domain: string;
    /** Called with the job id once the changes were queued. */
    onApplied: (jobId: string) => void;
}

function explain(e: unknown): string {
    if (e instanceof DnsApiError) {
        return e.fix ? `${e.message}. ${e.fix}` : e.message;
    }
    return 'Something went wrong. Please try again.';
}

/** "Set up DNS for me": shows nothing unless Cloudflare is connected. */
export default function DnsSetupButton({ domain, onApplied }: DnsSetupButtonProps) {
    const { addToast } = useToast();
    const [connected, setConnected] = useState(false);
    const [busy, setBusy] = useState(false);
    const [plan, setPlan] = useState<StoredPlan | null>(null);

    useEffect(() => {
        let alive = true;
        getProviders()
            .then((list) => {
                if (alive) setConnected(list.some((p) => p.provider === 'cloudflare' && p.connected));
            })
            .catch(() => {
                if (alive) setConnected(false);
            });
        return () => {
            alive = false;
        };
    }, []);

    if (!connected) return null;

    const host = domain.trim();

    const preview = async () => {
        setBusy(true);
        try {
            setPlan(await createPlan({ kind: 'panel', domain: host }));
        } catch (e) {
            addToast(explain(e), 'error');
        } finally {
            setBusy(false);
        }
    };

    const apply = async (overwrite: number[]) => {
        if (!plan) return;
        setBusy(true);
        try {
            const { job_id } = await applyPlan(plan.id, overwrite);
            setPlan(null);
            onApplied(job_id);
        } catch (e) {
            addToast(explain(e), 'error');
        } finally {
            setBusy(false);
        }
    };

    return (
        <>
            <button
                type="button"
                className="btn"
                disabled={busy || host === ''}
                onClick={preview}
                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
            >
                <FaMagic /> Set up DNS for me
            </button>
            {plan && (
                <PlanPreviewDialog plan={plan} busy={busy} onApply={apply} onCancel={() => setPlan(null)} />
            )}
        </>
    );
}
