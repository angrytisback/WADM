import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { SidebarNav } from './SidebarNav';
import { emptyLayout, resolveNavGroups, toggleHideNavItem, togglePinNavItem } from '../utils/layout';

const LABELS: Record<string, string> = { dashboard: 'Dashboard', docker: 'Docker', settings: 'Settings', logs: 'Logs' };
const AVAILABLE = new Set(Object.keys(LABELS));

function setup(opts: { editMode: boolean; layout?: ReturnType<typeof emptyLayout> }) {
  const layoutGroups = resolveNavGroups(opts.layout ?? emptyLayout());
  const visibleGroups = layoutGroups
    .map((g) => ({ ...g, items: g.items.filter((i) => AVAILABLE.has(i.id) && (opts.editMode || !i.hidden)) }))
    .filter((g) => g.items.length > 0);
  const handlers = { onMove: vi.fn(), onTogglePin: vi.fn(), onToggleHide: vi.fn() };
  render(
    <SidebarNav
      layoutGroups={layoutGroups}
      visibleGroups={visibleGroups}
      editMode={opts.editMode}
      labelOf={(id) => LABELS[id] ?? id}
      renderItem={(id) => <button type="button">{LABELS[id]}</button>}
      renderGroupFooter={(gid) => (gid === 'tools' ? <div>plugin-tab</div> : null)}
      {...handlers}
    />,
  );
  return handlers;
}

describe('SidebarNav', () => {
  it('renders plain navigation without edit controls in normal mode', () => {
    setup({ editMode: false });
    expect(screen.getByRole('button', { name: 'Docker' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Reorder/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Pin / })).not.toBeInTheDocument();
    expect(screen.getByText('plugin-tab')).toBeInTheDocument();
  });

  it('shows drag handles and pin/hide controls in Edit Mode', () => {
    setup({ editMode: true });
    expect(screen.getByRole('button', { name: 'Reorder Docker' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Pin Docker' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Hide Docker' })).toBeInTheDocument();
  });

  it('offers no hide control for protected entries', () => {
    setup({ editMode: true });
    expect(screen.queryByRole('button', { name: 'Hide Dashboard' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Hide Settings' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Pin Dashboard' })).toBeInTheDocument();
  });

  it('forwards pin and hide clicks', async () => {
    const h = setup({ editMode: true });
    await userEvent.click(screen.getByRole('button', { name: 'Pin Docker' }));
    await userEvent.click(screen.getByRole('button', { name: 'Hide Logs' }));
    expect(h.onTogglePin).toHaveBeenCalledWith('docker');
    expect(h.onToggleHide).toHaveBeenCalledWith('logs');
  });

  it('keeps hidden entries visible (and unhideable) in Edit Mode', async () => {
    const h = setup({ editMode: true, layout: toggleHideNavItem(emptyLayout(), 'docker') });
    await userEvent.click(screen.getByRole('button', { name: 'Show Docker' }));
    expect(h.onToggleHide).toHaveBeenCalledWith('docker');
  });

  it('does not render hidden entries in normal mode', () => {
    setup({ editMode: false, layout: toggleHideNavItem(emptyLayout(), 'docker') });
    expect(screen.queryByRole('button', { name: 'Docker' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Logs' })).toBeInTheDocument();
  });

  it('lists pinned entries first with an unpin control', () => {
    setup({ editMode: true, layout: togglePinNavItem(emptyLayout(), 'docker') });
    const pinned = screen.getByRole('region', { name: 'PINNED' });
    expect(within(pinned).getByRole('button', { name: 'Unpin Docker' })).toBeInTheDocument();
    expect(within(pinned).queryByRole('button', { name: /^Hide / })).not.toBeInTheDocument();
  });
});
