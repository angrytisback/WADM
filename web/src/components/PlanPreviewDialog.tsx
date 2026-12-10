import { useState } from 'react';
import type { StoredPlan } from '../api/dns';
import { describeItem } from '../utils/dnsPlan';

interface PlanPreviewDialogProps {
    plan: StoredPlan;
    onApply: (overwrite: number[]) => void;
    onCancel: () => void;
    busy?: boolean;
}

export default function PlanPreviewDialog({ plan, onApply, onCancel, busy = false }: PlanPreviewDialogProps) {
    const [replace, setReplace] = useState<Set<number>>(new Set());
    const actionable = plan.items.some((i) => i.action.kind !== 'unchanged');

    const toggle = (index: number) =>
        setReplace((prev) => {
            const next = new Set(prev);
            if (next.has(index)) next.delete(index);
            else next.add(index);
            return next;
        });

    return (
        <div
            role="dialog"
            aria-modal="true"
            aria-label="DNS changes"
            style={{
                position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', display: 'flex',
                alignItems: 'center', justifyContent: 'center', zIndex: 1000,
            }}
        >
            <div
                className="glass-panel"
                style={{ width: 'min(640px, 92vw)', maxHeight: '85vh', overflowY: 'auto', padding: '1.5rem', borderRadius: '12px' }}
            >
                <h3 style={{ marginTop: 0 }}>Changes for {plan.zone_name}</h3>

                {!actionable && (
                    <p>Everything is already set up. Nothing needs to change.</p>
                )}

                <ul style={{ listStyle: 'none', padding: 0, margin: '1rem 0', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    {plan.items.map((item) => (
                        <li key={item.index} style={{ borderBottom: '1px solid var(--border-color)', paddingBottom: '0.6rem' }}>
                            <div>{describeItem(item)}</div>
                            {item.action.kind === 'unchanged' && (
                                <small style={{ opacity: 0.7 }}>Already in place</small>
                            )}
                            {item.action.kind === 'conflict' && (
                                <div style={{ marginTop: '0.35rem' }}>
                                    <small style={{ display: 'block', opacity: 0.8 }}>
                                        {`Currently ${item.action.existing.map((r) => r.content).join(', ')}`}
                                    </small>
                                    <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginTop: '0.25rem' }}>
                                        <input
                                            type="checkbox"
                                            checked={replace.has(item.index)}
                                            onChange={() => toggle(item.index)}
                                        />
                                        Replace the existing record
                                    </label>
                                </div>
                            )}
                        </li>
                    ))}
                </ul>

                <details>
                    <summary>Technical details</summary>
                    <table style={{ width: '100%', fontSize: '0.8rem', marginTop: '0.5rem' }}>
                        <tbody>
                            {plan.items.map((item) => (
                                <tr key={item.index}>
                                    <td>{item.desired.type}</td>
                                    <td>{item.desired.name}</td>
                                    <td><code>{item.desired.content}</code></td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </details>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', marginTop: '1.25rem' }}>
                    <button type="button" className="btn" onClick={onCancel}>
                        {actionable ? 'Cancel' : 'Close'}
                    </button>
                    {actionable && (
                        <button
                            type="button"
                            className="btn btn-primary"
                            disabled={busy}
                            onClick={() => onApply([...replace].sort((a, b) => a - b))}
                        >
                            Apply changes
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
}
