/**
 * Pure layout logic for the customizable sidebar and dashboard ("Edit Mode").
 *
 * The persisted shape mirrors the backend `UiLayoutPreferences` DTO (`src/api/ui.rs`):
 *  - `sidebar_order`   order of sidebar group ids
 *  - `sidebar_groups`  explicit membership/order of nav ids per group
 *  - `pinned_ids`      nav ids shown in the virtual "Pinned" group (pin order)
 *  - `hidden_nav_ids`  nav ids the user hid
 *  - `dashboard_widgets` order of dashboard widget ids
 *  - `hidden_widget_ids` widget ids the user hid
 *
 * Saved layouts are always *merged* with the registry below, so tabs or widgets added in a
 * later WADM release appear automatically instead of being lost behind an old saved layout.
 */

export interface SidebarGroupLayout {
  id: string;
  items: string[];
}

export interface UiLayoutPreferences {
  sidebar_order: string[];
  sidebar_groups: SidebarGroupLayout[];
  pinned_ids: string[];
  hidden_nav_ids: string[];
  dashboard_widgets: string[];
  hidden_widget_ids: string[];
}

export interface NavGroupDefault {
  id: string;
  label: string;
  items: string[];
}

export const PINNED_GROUP_ID = 'pinned';

/** Nav entries that can never be hidden, so a user cannot lock themselves out of the UI. */
export const PROTECTED_NAV_IDS: readonly string[] = ['dashboard', 'settings'];

/**
 * Default sidebar registry. Availability (RBAC, GPU present, Korgan session, ...) is applied by
 * the renderer; ids that are not available are simply skipped there. Dynamic `plugin-<id>` tabs
 * are intentionally not part of this registry and always render after the extensions group.
 */
export const DEFAULT_NAV_GROUPS: readonly NavGroupDefault[] = [
  { id: 'main', label: 'MAIN', items: ['dashboard', 'cluster', 'usage', 'gpu', 'info'] },
  {
    id: 'resources',
    label: 'RESOURCES',
    items: ['management', 'packages', 'services', 'firewall', 'docker', 'database', 'sites', 'appstore', 'files'],
  },
  { id: 'tools', label: 'TOOLS', items: ['terminal', 'logs', 'audit', 'users', 'dns', 'ssl', 'settings'] },
  { id: 'korgan', label: 'KORGAN IAM', items: ['iam-overview', 'korgan-users'] },
  { id: 'account', label: 'ACCOUNT', items: ['account-security'] },
  { id: 'extensions', label: 'EXTENSIONS', items: ['plugins'] },
];

export const DEFAULT_WIDGET_IDS: readonly string[] = [
  'system-load',
  'docker-containers',
  'package-updates',
  'active-services',
  'system-health',
  'sites-overview',
];

export function emptyLayout(): UiLayoutPreferences {
  return {
    sidebar_order: [],
    sidebar_groups: [],
    pinned_ids: [],
    hidden_nav_ids: [],
    dashboard_widgets: [],
    hidden_widget_ids: [],
  };
}

export interface ResolvedNavItem {
  id: string;
  hidden: boolean;
  pinned: boolean;
}

export interface ResolvedNavGroup {
  id: string;
  label: string;
  items: ResolvedNavItem[];
}

export interface ResolvedWidget {
  id: string;
  hidden: boolean;
}

function uniqueStrings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of value) {
    if (typeof v === 'string' && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

/** Coerces untrusted data (localStorage / server) into a well-formed layout. */
export function sanitizeLayout(raw: unknown): UiLayoutPreferences {
  const layout = emptyLayout();
  if (!raw || typeof raw !== 'object') return layout;
  const r = raw as Record<string, unknown>;
  layout.sidebar_order = uniqueStrings(r.sidebar_order);
  layout.pinned_ids = uniqueStrings(r.pinned_ids);
  layout.hidden_nav_ids = uniqueStrings(r.hidden_nav_ids);
  layout.dashboard_widgets = uniqueStrings(r.dashboard_widgets);
  layout.hidden_widget_ids = uniqueStrings(r.hidden_widget_ids);
  if (Array.isArray(r.sidebar_groups)) {
    const seenGroups = new Set<string>();
    for (const g of r.sidebar_groups) {
      if (!g || typeof g !== 'object') continue;
      const { id, items } = g as { id?: unknown; items?: unknown };
      if (typeof id !== 'string' || seenGroups.has(id)) continue;
      seenGroups.add(id);
      layout.sidebar_groups.push({ id, items: uniqueStrings(items) });
    }
  }
  return layout;
}

export function isLayoutEmpty(layout: UiLayoutPreferences): boolean {
  return (
    layout.sidebar_order.length === 0 &&
    layout.sidebar_groups.length === 0 &&
    layout.pinned_ids.length === 0 &&
    layout.hidden_nav_ids.length === 0 &&
    layout.dashboard_widgets.length === 0 &&
    layout.hidden_widget_ids.length === 0
  );
}

/**
 * Merges a saved layout with the default registry. Returns the real groups (without the virtual
 * pinned group) with the virtual pinned group prepended when any pin exists.
 */
export function resolveNavGroups(
  layout: UiLayoutPreferences,
  defaults: readonly NavGroupDefault[] = DEFAULT_NAV_GROUPS,
): ResolvedNavGroup[] {
  const known = new Set(defaults.flatMap((g) => g.items));
  const knownGroups = new Set(defaults.map((g) => g.id));
  const hidden = new Set(layout.hidden_nav_ids.filter((id) => known.has(id) && !PROTECTED_NAV_IDS.includes(id)));
  const pinnedIds = layout.pinned_ids.filter((id) => known.has(id));
  const pinned = new Set(pinnedIds);

  // Saved placement: first occurrence of an id across all saved groups wins.
  const placed = new Set<string>();
  const savedItems = new Map<string, string[]>();
  for (const g of layout.sidebar_groups) {
    if (!knownGroups.has(g.id)) continue;
    const items: string[] = [];
    for (const id of g.items) {
      if (known.has(id) && !placed.has(id)) {
        placed.add(id);
        items.push(id);
      }
    }
    savedItems.set(g.id, items);
  }

  const orderedGroupIds = [
    ...layout.sidebar_order.filter((id) => knownGroups.has(id)),
    ...defaults.map((g) => g.id).filter((id) => !layout.sidebar_order.includes(id)),
  ];
  const byId = new Map(defaults.map((g) => [g.id, g]));

  const toItem = (id: string): ResolvedNavItem => ({ id, hidden: hidden.has(id), pinned: pinned.has(id) });

  const groups: ResolvedNavGroup[] = orderedGroupIds.map((gid) => {
    const def = byId.get(gid) as NavGroupDefault;
    const items = [...(savedItems.get(gid) ?? [])];
    // New registry entries (not placed by the user anywhere) join their default group.
    for (const id of def.items) {
      if (!placed.has(id)) {
        placed.add(id);
        items.push(id);
      }
    }
    return { id: gid, label: def.label, items: items.map(toItem) };
  });

  if (pinnedIds.length === 0) return groups;
  return [{ id: PINNED_GROUP_ID, label: 'PINNED', items: pinnedIds.map(toItem) }, ...groups];
}

export function resolveWidgets(
  layout: UiLayoutPreferences,
  defaults: readonly string[] = DEFAULT_WIDGET_IDS,
): ResolvedWidget[] {
  const known = new Set(defaults);
  const hidden = new Set(layout.hidden_widget_ids.filter((id) => known.has(id)));
  const order = [
    ...layout.dashboard_widgets.filter((id) => known.has(id)),
    ...defaults.filter((id) => !layout.dashboard_widgets.includes(id)),
  ];
  return order.map((id) => ({ id, hidden: hidden.has(id) }));
}

function realGroups(resolved: ResolvedNavGroup[]): ResolvedNavGroup[] {
  return resolved.filter((g) => g.id !== PINNED_GROUP_ID);
}

function withGroups(layout: UiLayoutPreferences, groups: ResolvedNavGroup[]): UiLayoutPreferences {
  return {
    ...layout,
    sidebar_order: groups.map((g) => g.id),
    sidebar_groups: groups.map((g) => ({ id: g.id, items: g.items.map((i) => i.id) })),
  };
}

function clampIndex(index: number, length: number): number {
  if (!Number.isFinite(index)) return length;
  return Math.max(0, Math.min(length, Math.trunc(index)));
}

/**
 * Moves a nav entry to `toIndex` of `toGroupId`. Moving into the virtual pinned group pins the
 * entry (or reorders existing pins). Unknown ids/groups leave the layout unchanged.
 */
export function moveNavItem(
  layout: UiLayoutPreferences,
  id: string,
  toGroupId: string,
  toIndex: number,
  defaults: readonly NavGroupDefault[] = DEFAULT_NAV_GROUPS,
): UiLayoutPreferences {
  const known = defaults.some((g) => g.items.includes(id));
  if (!known) return layout;

  if (toGroupId === PINNED_GROUP_ID) {
    const pins = layout.pinned_ids.filter((p) => p !== id);
    pins.splice(clampIndex(toIndex, pins.length), 0, id);
    return { ...layout, pinned_ids: pins };
  }

  const groups = realGroups(resolveNavGroups(layout, defaults));
  const target = groups.find((g) => g.id === toGroupId);
  if (!target) return layout;

  const moved: ResolvedNavItem = { id, hidden: false, pinned: false };
  const next = groups.map((g) => ({ ...g, items: g.items.filter((i) => i.id !== id) }));
  const nextTarget = next.find((g) => g.id === toGroupId) as ResolvedNavGroup;
  nextTarget.items.splice(clampIndex(toIndex, nextTarget.items.length), 0, moved);
  return withGroups(layout, next);
}

export function togglePinNavItem(
  layout: UiLayoutPreferences,
  id: string,
  defaults: readonly NavGroupDefault[] = DEFAULT_NAV_GROUPS,
): UiLayoutPreferences {
  if (!defaults.some((g) => g.items.includes(id))) return layout;
  const pinned = layout.pinned_ids.includes(id)
    ? layout.pinned_ids.filter((p) => p !== id)
    : [...layout.pinned_ids, id];
  return { ...layout, pinned_ids: pinned };
}

export function toggleHideNavItem(layout: UiLayoutPreferences, id: string): UiLayoutPreferences {
  if (PROTECTED_NAV_IDS.includes(id)) return layout;
  const hidden = layout.hidden_nav_ids.includes(id)
    ? layout.hidden_nav_ids.filter((h) => h !== id)
    : [...layout.hidden_nav_ids, id];
  return { ...layout, hidden_nav_ids: hidden };
}

export function moveWidget(
  layout: UiLayoutPreferences,
  id: string,
  toIndex: number,
  defaults: readonly string[] = DEFAULT_WIDGET_IDS,
): UiLayoutPreferences {
  if (!defaults.includes(id)) return layout;
  const order = resolveWidgets(layout, defaults)
    .map((w) => w.id)
    .filter((w) => w !== id);
  order.splice(clampIndex(toIndex, order.length), 0, id);
  return { ...layout, dashboard_widgets: order };
}

export function toggleHideWidget(
  layout: UiLayoutPreferences,
  id: string,
  defaults: readonly string[] = DEFAULT_WIDGET_IDS,
): UiLayoutPreferences {
  if (!defaults.includes(id)) return layout;
  const hidden = layout.hidden_widget_ids.includes(id)
    ? layout.hidden_widget_ids.filter((h) => h !== id)
    : [...layout.hidden_widget_ids, id];
  return { ...layout, hidden_widget_ids: hidden };
}

const PINNED_SORTABLE_PREFIX = `${PINNED_GROUP_ID}:`;
const GROUP_DROP_PREFIX = 'group:';

/** Sortable id for a nav entry; pinned shortcuts get a prefix so ids stay unique in the DOM. */
export function navSortableId(id: string, groupId: string): string {
  return groupId === PINNED_GROUP_ID ? `${PINNED_SORTABLE_PREFIX}${id}` : id;
}

export function groupDropId(groupId: string): string {
  return `${GROUP_DROP_PREFIX}${groupId}`;
}

function parseSortableId(sid: string): { id: string; pinned: boolean } {
  return sid.startsWith(PINNED_SORTABLE_PREFIX)
    ? { id: sid.slice(PINNED_SORTABLE_PREFIX.length), pinned: true }
    : { id: sid, pinned: false };
}

export interface NavDrop {
  id: string;
  toGroupId: string;
  toIndex: number;
}

/**
 * Translates a drag-end event (active/over sortable ids) into a `moveNavItem` call. Indices refer
 * to the full resolved group (including entries the current user cannot see), so hidden/RBAC
 * filtered entries never shift the drop position. Pinned shortcuts only reorder inside the
 * pinned group; dropping one elsewhere is ignored (use the pin toggle to unpin).
 */
export function resolveNavDrop(groups: ResolvedNavGroup[], activeSid: string, overSid: string): NavDrop | null {
  if (activeSid === overSid) return null;
  const active = parseSortableId(activeSid);

  let toGroupId: string | undefined;
  let toIndex: number;
  if (overSid.startsWith(GROUP_DROP_PREFIX)) {
    toGroupId = overSid.slice(GROUP_DROP_PREFIX.length);
    const group = groups.find((g) => g.id === toGroupId);
    if (!group) return null;
    toIndex = group.items.filter((i) => i.id !== active.id).length;
  } else {
    const over = parseSortableId(overSid);
    toGroupId = over.pinned
      ? PINNED_GROUP_ID
      : groups.find((g) => g.id !== PINNED_GROUP_ID && g.items.some((i) => i.id === over.id))?.id;
    const group = groups.find((g) => g.id === toGroupId);
    if (!toGroupId || !group) return null;
    toIndex = group.items.findIndex((i) => i.id === over.id);
    if (toIndex < 0) return null;
  }

  if (active.pinned && toGroupId !== PINNED_GROUP_ID) return null;
  return { id: active.id, toGroupId, toIndex };
}
