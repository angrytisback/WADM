import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { PlanItemView, StoredPlan } from '../api/dns';
import PlanPreviewDialog from './PlanPreviewDialog';

function item(index: number, type: string, name: string, content: string, action: PlanItemView['action']): PlanItemView {
  return {
    index,
    desired: { type, name, content, ttl: 300, priority: null, proxied: false },
    action,
    state: { kind: 'pending' },
  };
}

function plan(items: PlanItemView[]): StoredPlan {
  return { id: 'p1', zone_id: 'z', zone_name: 'example.com', kind: 'panel', items, status: 'pending', expires_at: 1 };
}

const create = { kind: 'create' } as const;

describe('PlanPreviewDialog', () => {
  it('renders one sentence per item and hides the raw records by default', () => {
    render(
      <PlanPreviewDialog
        plan={plan([
          item(0, 'A', 'panel.example.com', '203.0.113.5', create),
          item(1, 'TXT', 'example.com', 'v=spf1 mx -all', create),
        ])}
        onApply={vi.fn()}
        onCancel={vi.fn()}
      />,
    );

    expect(screen.getByText('panel.example.com will point to 203.0.113.5')).toBeInTheDocument();
    expect(screen.getByText(/declare which servers may send its mail \(SPF\)/)).toBeInTheDocument();
    const details = screen.getByText('Technical details').closest('details')!;
    expect(details).not.toHaveAttribute('open');
    expect(within(details).getByText('v=spf1 mx -all')).toBeInTheDocument();
  });

  it('leaves a conflict unchecked so applying sends an empty overwrite list', async () => {
    const onApply = vi.fn();
    const existing = [{ id: 'r', type: 'A', name: 'panel.example.com', content: '198.51.100.9', ttl: 300, priority: null, proxied: false, managed: false }];
    render(
      <PlanPreviewDialog
        plan={plan([
          item(0, 'A', 'panel.example.com', '203.0.113.5', { kind: 'conflict', existing }),
          item(1, 'AAAA', 'panel.example.com', '2606:4700::1111', create),
        ])}
        onApply={onApply}
        onCancel={vi.fn()}
      />,
    );

    expect(screen.getByText(/currently 198\.51\.100\.9/i)).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /replace/i })).not.toBeChecked();
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));
    expect(onApply).toHaveBeenCalledWith([]);
  });

  it('sends the index of every conflict the user agreed to replace', async () => {
    const onApply = vi.fn();
    const existing = [{ id: 'r', type: 'A', name: 'panel.example.com', content: '198.51.100.9', ttl: 300, priority: null, proxied: false, managed: false }];
    render(
      <PlanPreviewDialog
        plan={plan([
          item(0, 'AAAA', 'panel.example.com', '2606:4700::1111', create),
          item(1, 'A', 'panel.example.com', '203.0.113.5', { kind: 'conflict', existing }),
        ])}
        onApply={onApply}
        onCancel={vi.fn()}
      />,
    );

    await userEvent.click(screen.getByRole('checkbox', { name: /replace/i }));
    await userEvent.click(screen.getByRole('button', { name: /apply/i }));
    expect(onApply).toHaveBeenCalledWith([1]);
  });

  it('says everything is already set up and offers no Apply button when nothing changes', async () => {
    const onCancel = vi.fn();
    render(
      <PlanPreviewDialog
        plan={plan([item(0, 'A', 'panel.example.com', '203.0.113.5', { kind: 'unchanged' })])}
        onApply={vi.fn()}
        onCancel={onCancel}
      />,
    );

    expect(screen.getByText(/already set up/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /apply/i })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /close/i }));
    expect(onCancel).toHaveBeenCalled();
  });
});
