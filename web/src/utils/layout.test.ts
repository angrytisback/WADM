import { describe, expect, it } from 'vitest';
import {
  DEFAULT_NAV_GROUPS,
  DEFAULT_WIDGET_IDS,
  PINNED_GROUP_ID,
  emptyLayout,
  groupDropId,
  navSortableId,
  resolveNavDrop,
  moveNavItem,
  moveWidget,
  resolveNavGroups,
  resolveWidgets,
  sanitizeLayout,
  toggleHideNavItem,
  toggleHideWidget,
  togglePinNavItem,
} from './layout';

const ids = (g: { items: { id: string }[] }) => g.items.map((i) => i.id);
const group = (groups: ReturnType<typeof resolveNavGroups>, id: string) => {
  const g = groups.find((x) => x.id === id);
  if (!g) throw new Error(`missing group ${id}`);
  return g;
};

describe('resolveNavGroups', () => {
  it('returns the default registry for an empty layout', () => {
    const groups = resolveNavGroups(emptyLayout());
    expect(groups.map((g) => g.id)).toEqual(DEFAULT_NAV_GROUPS.map((g) => g.id));
    expect(ids(group(groups, 'main'))).toEqual(['dashboard', 'health-check', 'cluster', 'usage', 'gpu', 'info']);
  });

  it('appends registry entries that are missing from a saved layout', () => {
    const saved = {
      ...emptyLayout(),
      sidebar_order: ['main'],
      sidebar_groups: [{ id: 'main', items: ['info', 'dashboard'] }],
    };
    const main = group(resolveNavGroups(saved), 'main');
    // Saved order first, then entries added by a newer release.
    expect(ids(main)).toEqual(['info', 'dashboard', 'health-check', 'cluster', 'usage', 'gpu']);
  });

  it('drops unknown ids and groups from a stale layout', () => {
    const saved = {
      ...emptyLayout(),
      sidebar_order: ['ghost', 'tools'],
      sidebar_groups: [
        { id: 'ghost', items: ['x'] },
        { id: 'tools', items: ['removed-tab', 'logs'] },
      ],
      pinned_ids: ['removed-tab', 'docker'],
      hidden_nav_ids: ['removed-tab'],
    };
    const groups = resolveNavGroups(saved);
    expect(groups.some((g) => g.id === 'ghost')).toBe(false);
    expect(ids(groups[0])).toEqual(['docker']);
    expect(group(groups, 'tools').items.some((i) => i.id === 'removed-tab')).toBe(false);
    expect(ids(group(groups, 'tools'))[0]).toBe('logs');
  });

  it('keeps an entry that was moved to another group out of its default group', () => {
    const saved = moveNavItem(emptyLayout(), 'docker', 'main', 0);
    const groups = resolveNavGroups(saved);
    expect(ids(group(groups, 'main'))[0]).toBe('docker');
    expect(ids(group(groups, 'resources'))).not.toContain('docker');
  });

  it('renders pinned entries first and flags them', () => {
    const groups = resolveNavGroups(togglePinNavItem(emptyLayout(), 'docker'));
    expect(groups[0].id).toBe(PINNED_GROUP_ID);
    expect(ids(groups[0])).toEqual(['docker']);
    expect(group(groups, 'resources').items.find((i) => i.id === 'docker')?.pinned).toBe(true);
  });
});

describe('protected entries', () => {
  it('never hides dashboard or settings', () => {
    for (const id of ['dashboard', 'settings']) {
      const next = toggleHideNavItem(emptyLayout(), id);
      expect(next.hidden_nav_ids).not.toContain(id);
    }
  });

  it('ignores protected ids that arrive in a saved hidden list', () => {
    const saved = { ...emptyLayout(), hidden_nav_ids: ['dashboard', 'settings', 'docker'] };
    const flat = resolveNavGroups(saved).flatMap((g) => g.items);
    expect(flat.find((i) => i.id === 'dashboard')?.hidden).toBe(false);
    expect(flat.find((i) => i.id === 'settings')?.hidden).toBe(false);
    expect(flat.find((i) => i.id === 'docker')?.hidden).toBe(true);
  });

  it('toggles hide on and off', () => {
    const hidden = toggleHideNavItem(emptyLayout(), 'docker');
    expect(hidden.hidden_nav_ids).toEqual(['docker']);
    expect(toggleHideNavItem(hidden, 'docker').hidden_nav_ids).toEqual([]);
  });
});

describe('moveNavItem', () => {
  it('moves within a group', () => {
    const next = moveNavItem(emptyLayout(), 'info', 'main', 0);
    expect(ids(group(resolveNavGroups(next), 'main'))).toEqual(['info', 'dashboard', 'health-check', 'cluster', 'usage', 'gpu']);
  });

  it('moves across groups and clamps the index', () => {
    const next = moveNavItem(emptyLayout(), 'logs', 'main', 999);
    const groups = resolveNavGroups(next);
    expect(ids(group(groups, 'main')).at(-1)).toBe('logs');
    expect(ids(group(groups, 'tools'))).not.toContain('logs');
  });

  it('reorders pins when dropped in the pinned group', () => {
    let l = togglePinNavItem(emptyLayout(), 'docker');
    l = togglePinNavItem(l, 'logs');
    l = moveNavItem(l, 'logs', PINNED_GROUP_ID, 0);
    expect(l.pinned_ids).toEqual(['logs', 'docker']);
  });

  it('is a no-op for unknown ids or groups', () => {
    const l = emptyLayout();
    expect(moveNavItem(l, 'nope', 'main', 0)).toBe(l);
    expect(moveNavItem(l, 'docker', 'nope', 0)).toBe(l);
  });
});

describe('dashboard widgets', () => {
  it('resolves defaults, then appends widgets added later', () => {
    expect(resolveWidgets(emptyLayout()).map((w) => w.id)).toEqual([...DEFAULT_WIDGET_IDS]);
    const saved = { ...emptyLayout(), dashboard_widgets: ['package-updates', 'system-load'] };
    const order = resolveWidgets(saved).map((w) => w.id);
    expect(order.slice(0, 2)).toEqual(['package-updates', 'system-load']);
    expect(order).toHaveLength(DEFAULT_WIDGET_IDS.length);
  });

  it('moves and hides widgets', () => {
    const moved = moveWidget(emptyLayout(), 'sites-overview', 0);
    expect(resolveWidgets(moved)[0].id).toBe('sites-overview');
    const hidden = toggleHideWidget(moved, 'system-load');
    expect(resolveWidgets(hidden).find((w) => w.id === 'system-load')?.hidden).toBe(true);
    expect(toggleHideWidget(hidden, 'system-load').hidden_widget_ids).toEqual([]);
  });

  it('ignores unknown widget ids', () => {
    const l = emptyLayout();
    expect(moveWidget(l, 'ghost', 0)).toBe(l);
    expect(toggleHideWidget(l, 'ghost')).toBe(l);
  });
});

describe('sanitizeLayout', () => {
  it('tolerates garbage input', () => {
    expect(sanitizeLayout(null)).toEqual(emptyLayout());
    expect(sanitizeLayout('x')).toEqual(emptyLayout());
    expect(sanitizeLayout({ pinned_ids: [1, 'a', 'a'], sidebar_groups: [null, { id: 3 }, { id: 'g', items: ['x', 'x'] }] })).toEqual({
      ...emptyLayout(),
      pinned_ids: ['a'],
      sidebar_groups: [{ id: 'g', items: ['x'] }],
    });
  });
});

describe('resolveNavDrop', () => {
  it('maps a drop on another entry to that entry index in its group', () => {
    const groups = resolveNavGroups(emptyLayout());
    expect(resolveNavDrop(groups, 'info', 'dashboard')).toEqual({ id: 'info', toGroupId: 'main', toIndex: 0 });
    expect(resolveNavDrop(groups, 'logs', 'usage')).toEqual({ id: 'logs', toGroupId: 'main', toIndex: 3 });
  });

  it('appends when dropped on a group container', () => {
    const groups = resolveNavGroups(emptyLayout());
    expect(resolveNavDrop(groups, 'logs', groupDropId('account'))).toEqual({
      id: 'logs',
      toGroupId: 'account',
      toIndex: 1,
    });
  });

  it('pins by dropping into the pinned group and reorders pins by their prefixed ids', () => {
    let l = togglePinNavItem(emptyLayout(), 'docker');
    l = togglePinNavItem(l, 'logs');
    const groups = resolveNavGroups(l);
    const dockerPin = navSortableId('docker', PINNED_GROUP_ID);
    const logsPin = navSortableId('logs', PINNED_GROUP_ID);
    expect(resolveNavDrop(groups, logsPin, dockerPin)).toEqual({ id: 'logs', toGroupId: PINNED_GROUP_ID, toIndex: 0 });
    expect(resolveNavDrop(groups, 'info', dockerPin)).toEqual({ id: 'info', toGroupId: PINNED_GROUP_ID, toIndex: 0 });
  });

  it('ignores pinned shortcuts dropped outside the pinned group, self-drops and unknown targets', () => {
    const groups = resolveNavGroups(togglePinNavItem(emptyLayout(), 'docker'));
    expect(resolveNavDrop(groups, navSortableId('docker', PINNED_GROUP_ID), 'info')).toBeNull();
    expect(resolveNavDrop(groups, 'info', 'info')).toBeNull();
    expect(resolveNavDrop(groups, 'info', 'ghost')).toBeNull();
    expect(resolveNavDrop(groups, 'info', groupDropId('ghost'))).toBeNull();
  });

  it('applies end-to-end through moveNavItem', () => {
    const drop = resolveNavDrop(resolveNavGroups(emptyLayout()), 'info', 'dashboard');
    expect(drop).not.toBeNull();
    const next = moveNavItem(emptyLayout(), drop!.id, drop!.toGroupId, drop!.toIndex);
    expect(ids(group(resolveNavGroups(next), 'main'))[0]).toBe('info');
  });
});
